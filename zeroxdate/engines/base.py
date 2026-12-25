"""Engine base: shared context, task tracking, resume support, safety helpers.

Every engine implements `_tasks()` returning an ordered list of (name, fn)
pairs. The base class handles:
  - task registration in SQLite (resume: completed tasks are skipped)
  - error isolation (one failed task never kills the scan)
  - stop conditions (budget, max duration, cancellation)
  - structured EngineResult for the orchestrator/dashboard
"""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from zeroxdate.core.adaptive_config import AdaptiveConfig
from zeroxdate.core.evidence_manager import EvidenceManager
from zeroxdate.core.executor import ToolExecutor
from zeroxdate.core.http_client import BudgetExceeded, ScopedHTTPClient
from zeroxdate.core.scope_manager import ScopeManager, ScopeViolation
from zeroxdate.core.state_manager import StateManager
from zeroxdate.core.tool_manager import ToolManager
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    EngineName,
    ScanStatus,
    TaskStatus,
    TechFingerprint,
    TestingProfile,
)

log = get_logger("engine")


@dataclass
class EngineContext:
    scan_id: str
    config: Any  # ScanConfig
    scope: ScopeManager
    state: StateManager
    executor: ToolExecutor
    http: ScopedHTTPClient
    tools: ToolManager
    adaptive: AdaptiveConfig
    evidence: EvidenceManager
    profile: TestingProfile
    target_url: str
    target_host: str
    fingerprint: TechFingerprint = field(default_factory=TechFingerprint)
    live_hosts: list[str] = field(default_factory=list)
    results: dict[str, Any] = field(default_factory=dict)
    stop_event: asyncio.Event = field(default_factory=asyncio.Event)
    started_at: float = field(default_factory=time.time)
    resume: bool = False
    ui: Any = None  # optional ConsoleUI for live terminal output

    @property
    def max_duration_s(self) -> float:
        return float(getattr(self.config, "max_duration_s", 0) or 0)

    def time_exceeded(self) -> bool:
        limit = self.max_duration_s
        return bool(limit) and (time.time() - self.started_at) > limit


@dataclass
class EngineResult:
    engine: str
    tasks_ok: list[str] = field(default_factory=list)
    tasks_failed: dict[str, str] = field(default_factory=dict)
    tasks_skipped: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


TaskFn = Callable[[], Awaitable[Any]]


class BuiltCommandStub:
    """Minimal stand-in for BuiltCommand when a tool is skipped by config."""

    def __init__(self, tool_id: str):
        self.tool_id = tool_id
        self.binary = tool_id
        self.args: list[str] = []
        self.used_flags: dict[str, str] = {}
        self.skipped_flags: dict[str, str] = {"*": "skipped by config"}
        self.available = False
        self.version = ""


class BaseEngine(ABC):
    name: EngineName = EngineName.WEB

    def __init__(self, ctx: EngineContext):
        self.ctx = ctx
        self.log = get_logger(f"engine.{self.name.value}")
        self._result = EngineResult(engine=self.name.value)

    # -- convenience accessors (single source of truth stays on ctx) -----------

    @property
    def http(self) -> ScopedHTTPClient:
        return self.ctx.http

    @property
    def executor(self) -> ToolExecutor:
        return self.ctx.executor

    @property
    def state(self) -> StateManager:
        return self.ctx.state

    @property
    def scope(self) -> ScopeManager:
        return self.ctx.scope

    @property
    def config(self) -> Any:
        return self.ctx.config

    @property
    def evidence(self) -> EvidenceManager:
        return self.ctx.evidence

    @property
    def tools(self) -> ToolManager:
        return self.ctx.tools

    @property
    def adaptive(self) -> AdaptiveConfig:
        return self.ctx.adaptive

    @property
    def profile(self) -> TestingProfile:
        return self.ctx.profile

    @property
    def target_url(self) -> str:
        return self.ctx.target_url

    @property
    def target_host(self) -> str:
        return self.ctx.target_host

    # -- public API -------------------------------------------------------------

    async def run(self) -> EngineResult:
        self.log.info("engine %s starting (profile=%s, resume=%s)",
                      self.name.value, self.ctx.profile.value, self.ctx.resume)
        try:
            tasks = self._tasks()
        except Exception as exc:  # noqa: BLE001 - task list construction must not crash
            self._result.errors.append(f"task list error: {exc}")
            self.log.error("engine %s task setup failed: %s", self.name.value, exc)
            return self._result

        for name, fn in tasks:
            if self.ctx.stop_event.is_set():
                self._result.tasks_skipped.append(name)
                self._result.notes.append(f"stopped before task '{name}' (cancel/stop condition)")
                break
            if self.ctx.time_exceeded():
                self.ctx.stop_event.set()
                self._result.tasks_skipped.append(name)
                self._result.notes.append(f"stopped before task '{name}' (max duration reached)")
                break

            status = self.ctx.state.task_status(self.ctx.scan_id, self.name.value, name)
            if self.ctx.resume and status == TaskStatus.COMPLETED.value:
                self._result.tasks_skipped.append(name)
                self._result.notes.append(f"resumed: task '{name}' already completed")
                self.log.info("skip completed task %s (resume)", name)
                continue

            self.ctx.state.ensure_task(self.ctx.scan_id, self.name.value, name)
            self.ctx.state.start_task(self.ctx.scan_id, self.name.value, name)
            try:
                outcome = await fn()
                self.ctx.state.finish_task(self.ctx.scan_id, self.name.value, name, TaskStatus.COMPLETED)
                self._result.tasks_ok.append(name)
                if isinstance(outcome, dict):
                    self._result.counts.update(outcome)
            except BudgetExceeded as exc:
                self.ctx.state.finish_task(self.ctx.scan_id, self.name.value, name,
                                           TaskStatus.FAILED, str(exc))
                self.ctx.state.add_event(self.ctx.scan_id, f"budget exceeded in {name}: {exc}", "warning")
                self._result.tasks_failed[name] = str(exc)
                self.ctx.stop_event.set()
                break
            except ScopeViolation as exc:
                # Scope violations are safety events: record and stop the engine.
                self.ctx.state.finish_task(self.ctx.scan_id, self.name.value, name,
                                           TaskStatus.FAILED, f"SCOPE: {exc}")
                self.ctx.state.add_event(self.ctx.scan_id, f"scope violation in {name}: {exc}", "error")
                self._result.errors.append(f"scope violation: {exc}")
                self.ctx.stop_event.set()
                break
            except Exception as exc:  # noqa: BLE001 - engines must survive task failures
                self.ctx.state.finish_task(self.ctx.scan_id, self.name.value, name,
                                           TaskStatus.FAILED, f"{type(exc).__name__}: {exc}")
                self._result.tasks_failed[name] = f"{type(exc).__name__}: {exc}"
                self._result.errors.append(f"{name}: {type(exc).__name__}: {exc}")
                self.log.warning("task %s failed: %s", name, exc, exc_info=True)
                continue

        self._finalize_counts()
        self.log.info("engine %s finished: ok=%d failed=%d skipped=%d",
                      self.name.value, len(self._result.tasks_ok),
                      len(self._result.tasks_failed), len(self._result.tasks_skipped))
        return self._result

    @abstractmethod
    def _tasks(self) -> list[tuple[str, TaskFn]]:
        """Ordered (task_name, coroutine_fn) pairs for this engine."""

    # -- helpers ------------------------------------------------------------------

    def _finalize_counts(self) -> None:
        stats = self.ctx.state.stats(self.ctx.scan_id)
        self._result.counts.setdefault("endpoints_total", stats.endpoints)
        self._result.counts.setdefault("leads_total", stats.leads)
        self._result.counts.setdefault("confirmed_total", stats.confirmed)

    async def guarded_get(self, url: str, **kwargs: Any):
        """Scope + budget checked GET via the shared client."""
        self.ctx.scope.check_url(url)
        return await self.http.get(url, **kwargs)

    async def run_tool(
        self,
        tool_id: str,
        *,
        base: Optional[list[str]] = None,
        options: Optional[dict[str, Any]] = None,
        subcommand: Optional[str] = None,
        extra_args: Optional[list[str]] = None,
        stdin_data: Optional[bytes | str] = None,
        timeout_s: Optional[float] = None,
        ok_returncodes: tuple[int, ...] = (0,),
    ):
        # ok_returncodes: exit codes that mean "tool worked" (e.g. gitleaks
        # exits 1 when it finds leaks — that is a successful scan).
        """Adaptive-build + execute a tool. Returns (BuiltCommand, ExecResult|None).

        When the tool is unavailable or flags unverifiable, returns the built
        command with available=False and None result - callers degrade gracefully.
        """
        skip_tools = set(getattr(self.ctx.config, "skip_tools", None) or [])
        if tool_id in skip_tools:
            cmd = BuiltCommandStub(tool_id=tool_id)
            self._result.notes.append(f"{tool_id} skipped (config.skip_tools)")
            if self.ctx.ui is not None:
                self.ctx.ui.tool_skipped(tool_id, "disabled by config (skip_tools)")
            return cmd, None
        cmd = await self.ctx.adaptive.build(
            tool_id, base=base, options=options, subcommand=subcommand, extra_args=extra_args,
        )
        if not cmd.available:
            reason = cmd.skipped_flags.get("*", "unknown")
            self._result.notes.append(f"{tool_id} unavailable: skipped ({reason})")
            self.log.info("tool %s unavailable: %s", tool_id, cmd.skipped_flags)
            if self.ctx.ui is not None:
                self.ctx.ui.tool_skipped(tool_id, reason)
            return cmd, None
        if cmd.skipped_flags:
            self._result.notes.append(f"{tool_id} flags skipped: {cmd.skipped_flags}")
        default_timeout = float(getattr(self.ctx.config, "tool_timeout", 300) or 300)
        result = await self.ctx.executor.run(
            cmd.binary, cmd.args,
            timeout_s=timeout_s if timeout_s is not None else default_timeout,
            stdin_data=stdin_data,
            label=f"{self.name.value}-{tool_id}",
            ok_returncodes=ok_returncodes,
        )
        # Some tools use non-zero exits to signal "found something" (e.g.
        # gitleaks exit 1 = leaks detected). Callers widen ok_returncodes;
        # ExecResult.ok already accounts for it.
        if not result.ok:
            # Surface tool failures loudly instead of letting tasks silently
            # degrade to empty results.
            detail = (result.stderr or result.stdout or "").strip().splitlines()
            tail = detail[-1][:160] if detail else ""
            self._result.notes.append(
                f"{tool_id} failed: {result.error}{' | ' + tail if tail else ''}"
            )
            self.log.warning("tool %s failed: %s (%s)", tool_id, result.error, tail)
        return cmd, result

    def in_scope_url(self, url: str) -> bool:
        try:
            self.ctx.scope.check_url(url)
            return True
        except ScopeViolation:
            return False

    def note(self, message: str) -> None:
        self._result.notes.append(message)
        self.ctx.state.add_event(self.ctx.scan_id, f"[{self.name.value}] {message}")

    def finding_count(self) -> int:
        return len(self.ctx.state.get_findings(self.ctx.scan_id))