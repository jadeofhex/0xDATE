"""External tool execution engine.

Hard rules:
  - subprocess argument ARRAYS only; never shell=True, never string commands
  - every invocation has a timeout; processes are killed on timeout
  - stdout/stderr are streamed to files under <scan_dir>/raw/ for evidence
  - missing tools are reported, never silently ignored
  - concurrency is bounded by a semaphore; every run is recorded in state
"""

from __future__ import annotations

import asyncio
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Sequence

from zeroxdate.logger import get_logger
from zeroxdate.models import ToolExecutionRecord

log = get_logger("executor")


@dataclass
class ExecResult:
    tool: str
    args: list[str] = field(default_factory=list)
    returncode: Optional[int] = None
    timed_out: bool = False
    duration_s: float = 0.0
    stdout_path: str = ""
    stderr_path: str = ""
    stdout: str = ""  # truncated copy for parsing (full output is on disk)
    stderr: str = ""
    error: str = ""  # "" when the tool actually ran
    started_at: float = field(default_factory=time.time)
    # Some tools use non-zero exits to signal "found something" (gitleaks
    # exit 1 = leaks detected; nikto similar). Callers widen this set.
    ok_returncodes: tuple[int, ...] = (0,)

    @property
    def ok(self) -> bool:
        if self.timed_out:
            return False
        if self.error.startswith(("tool not found", "failed to spawn")):
            return False
        return self.returncode in self.ok_returncodes

    def to_record(self) -> ToolExecutionRecord:
        from zeroxdate.models import utcnow

        return ToolExecutionRecord(
            tool=self.tool,
            args=self.args,
            returncode=self.returncode,
            timed_out=self.timed_out,
            duration_s=self.duration_s,
            stdout_path=self.stdout_path,
            stderr_path=self.stderr_path,
            error=self.error,
        )

    def record(self) -> ToolExecutionRecord:
        return self.to_record()


class ToolExecutor:
    def __init__(
        self,
        *,
        concurrency: int = 5,
        default_timeout_s: float = 300.0,
        scan_dir: Optional[Path] = None,
        env_extra: Optional[dict[str, str]] = None,
        on_execution: Optional[object] = None,  # callback(ExecResult) after run
        on_start: Optional[object] = None,  # callback(tool, args) when a run begins
    ):
        self.concurrency = max(1, concurrency)
        self.default_timeout_s = default_timeout_s
        self.scan_dir = scan_dir
        self.env_extra = env_extra or {}
        self._sem = asyncio.Semaphore(self.concurrency)
        self._counter = 0
        self._on_execution = on_execution
        self._on_start = on_start
        self.executions: list[ExecResult] = []

    # -- helpers ------------------------------------------------------------

    def _raw_dir(self) -> Path:
        # Scan-scoped executions preserve output under the scan dir; context-free
        # probes (help/version checks outside a scan) must NEVER write into the
        # project cwd — they go to the gitignored data/raw dir instead.
        if self.scan_dir:
            base = self.scan_dir / "raw"
        else:
            from zeroxdate.config import DATA_DIR

            base = DATA_DIR / "raw"
        base.mkdir(parents=True, exist_ok=True)
        return base

    def resolve_binary(self, binary: str) -> Optional[str]:
        """Resolve a tool binary on PATH. Returns absolute path or None."""
        return shutil.which(binary)

    def next_output_name(self, tool: str) -> tuple[str, str]:
        self._counter += 1
        safe_tool = "".join(c if c.isalnum() or c in "-_." else "_" for c in tool)
        stamp = time.strftime("%H%M%S")
        base = f"{stamp}-{self._counter:03d}-{safe_tool}"
        raw = self._raw_dir()
        return str(raw / f"{base}.out"), str(raw / f"{base}.err")

    # -- execution ----------------------------------------------------------

    async def run(
        self,
        binary: str,
        args: Sequence[str],
        *,
        timeout_s: Optional[float] = None,
        cwd: Optional[str] = None,
        stdin_data: Optional[bytes] = None,
        capture_stdout: bool = True,
        label: str = "",
        ok_returncodes: tuple[int, ...] = (0,),
    ) -> ExecResult:
        """Run a tool safely. Never raises for tool failures; inspect .ok/.error."""
        args_list = [str(a) for a in args]
        timeout = timeout_s if timeout_s is not None else self.default_timeout_s

        # Accept str or bytes for stdin; subprocess pipes require bytes.
        if isinstance(stdin_data, str):
            stdin_data = stdin_data.encode("utf-8")

        resolved = self.resolve_binary(binary)
        if resolved is None:
            result = ExecResult(
                tool=binary, args=args_list,
                error=f"tool not found on PATH: {binary}",
            )
            log.warning("%s", result.error)
            self.executions.append(result)
            if self._on_start:
                await _safe_callback(self._on_start, (binary, args_list))  # type: ignore[arg-type]
            if self._on_execution:
                await _safe_callback(self._on_execution, result)  # type: ignore[arg-type]
            return result

        # Live visibility: announce the tool BEFORE it runs.
        if self._on_start:
            await _safe_callback(self._on_start, (binary, args_list))  # type: ignore[arg-type]

        out_path, err_path = self.next_output_name(label or binary)
        env = None
        if self.env_extra:
            import os

            env = dict(os.environ)
            env.update(self.env_extra)

        async with self._sem:
            t0 = time.monotonic()
            try:
                proc = await asyncio.create_subprocess_exec(
                    resolved,
                    *args_list,
                    stdin=asyncio.subprocess.PIPE if stdin_data else None,
                    stdout=asyncio.subprocess.PIPE if capture_stdout else asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=cwd,
                    env=env,
                )
            except (OSError, ValueError) as exc:
                result = ExecResult(
                    tool=binary, args=args_list,
                    error=f"failed to spawn {binary}: {exc}",
                    duration_s=time.monotonic() - t0,
                )
                self.executions.append(result)
                return result

            timed_out = False
            try:
                stdout_b, stderr_b = await asyncio.wait_for(
                    proc.communicate(stdin_data), timeout=timeout
                )
            except asyncio.TimeoutError:
                timed_out = True
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=10)
                except (asyncio.TimeoutError, Exception):  # noqa: BLE001 - best effort
                    stdout_b, stderr_b = b"", b""

            duration = time.monotonic() - t0

        stdout_text = (stdout_b or b"").decode("utf-8", errors="replace")
        stderr_text = (stderr_b or b"").decode("utf-8", errors="replace")

        # Persist full outputs to disk (evidence).
        try:
            Path(out_path).write_text(stdout_text, encoding="utf-8")
            Path(err_path).write_text(stderr_text, encoding="utf-8")
        except OSError as exc:
            log.debug("could not persist tool output: %s", exc)

        error = ""
        if timed_out:
            error = f"timed out after {timeout}s (killed)"
        elif proc.returncode not in (0, None):
            error = f"exit code {proc.returncode}"

        result = ExecResult(
            tool=binary,
            args=args_list,
            returncode=proc.returncode,
            timed_out=timed_out,
            duration_s=duration,
            stdout_path=out_path,
            stderr_path=err_path,
            stdout=stdout_text[:200_000],  # truncated in-memory copy
            stderr=stderr_text[:50_000],
            error=error,
            started_at=t0,
            ok_returncodes=ok_returncodes,
        )
        self.executions.append(result)
        if not result.ok:
            log.debug(
                "tool %s %s -> %s",
                binary, " ".join(args_list[:6]), result.error or "ok",
            )
        if self._on_execution:
            await _safe_callback(self._on_execution, result)  # type: ignore[arg-type]
        return result


async def _safe_callback(cb: object, result: ExecResult) -> None:
    """Invoke an async dashboard callback without letting failures break execution."""
    try:
        if asyncio.iscoroutinefunction(cb):
            await cb(result)  # type: ignore[misc]
        else:
            cb(result)  # type: ignore[misc]
    except Exception as exc:  # noqa: BLE001 - dashboard must never break scans
        log.debug("dashboard callback failed: %s", exc)