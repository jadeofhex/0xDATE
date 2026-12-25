"""Tool manager: availability, versions, health checks, missing-tool reporting.

Missing tools are NEVER silently ignored: every consumer gets an explicit
ToolInfo with available=False and a reason.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from zeroxdate.config import DATA_DIR
from zeroxdate.core.executor import ToolExecutor
from zeroxdate.core.tool_registry import ToolRegistry, ToolSpec
from zeroxdate.logger import get_logger

log = get_logger("tools")

CACHE_TTL_S = 24 * 3600
VERSION_TIMEOUT_S = 10.0


@dataclass
class ToolInfo:
    tool_id: str
    binary: str
    available: bool
    path: str = ""
    version: str = ""
    version_error: str = ""
    checked_at: float = field(default_factory=time.time)
    from_cache: bool = False

    def describe(self) -> str:
        if not self.available:
            return f"{self.tool_id}: NOT INSTALLED ({self.binary})"
        ver = self.version.splitlines()[0] if self.version else "unknown version"
        return f"{self.tool_id}: {ver} ({self.path})"


class ToolManager:
    def __init__(self, registry: Optional[ToolRegistry] = None, *, cache_path: Optional[Path] = None):
        self.registry = registry or ToolRegistry()
        self.cache_path = cache_path or (DATA_DIR / "tool_cache.json")
        self._cache: dict[str, ToolInfo] = {}
        self._load_cache()

    # -- cache ---------------------------------------------------------------

    def _load_cache(self) -> None:
        venv_bins = self._venv_bin_dirs()
        try:
            if self.cache_path.exists():
                raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
                for tool_id, d in raw.items():
                    try:
                        info = ToolInfo(**d)
                    except TypeError:
                        continue  # schema drift: ignore the entry
                    if time.time() - info.checked_at >= CACHE_TTL_S:
                        continue
                    # Reject stale/broken entries so they get re-resolved:
                    #  - recorded version/binary failures (e.g. a venv-shadowed
                    #    httpx CLI cached from a broken resolution)
                    #  - cached paths inside the CURRENT venv's bin dir
                    #    (pre-fix resolutions; deprioritized by _resolve_binary)
                    if info.version_error:
                        continue
                    if info.path and venv_bins:
                        try:
                            if str(Path(info.path).parent.resolve()) in venv_bins:
                                continue
                        except OSError:
                            pass
                    self._cache[tool_id] = info
        except (OSError, ValueError, TypeError) as exc:
            log.debug("tool cache load failed: %s", exc)

    def _save_cache(self) -> None:
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            data = {tid: asdict(info) for tid, info in self._cache.items()}
            self.cache_path.write_text(json.dumps(data, indent=1), encoding="utf-8")
        except (OSError, TypeError) as exc:
            log.debug("tool cache save failed: %s", exc)

    # -- detection -----------------------------------------------------------

    def get_info(self, tool_id: str, *, refresh: bool = False) -> ToolInfo:
        if not refresh and tool_id in self._cache:
            return self._cache[tool_id]
        spec = self.registry.get(tool_id)
        if spec is None:
            info = ToolInfo(tool_id=tool_id, binary=tool_id, available=False,
                            version_error="not in tool registry")
            self._cache[tool_id] = info
            return info
        resolved = self._resolve_binary(spec)
        if resolved is None:
            info = ToolInfo(tool_id=tool_id, binary=spec.binary, available=False,
                            version_error=f"binary '{spec.binary}' not found on PATH")
            self._cache[tool_id] = info
            return info
        info = ToolInfo(tool_id=tool_id, binary=spec.binary, available=True, path=resolved)
        self._cache[tool_id] = info
        return info

    @staticmethod
    def _venv_bin_dirs() -> set[str]:
        """The current venv's bin dir (empty when not running inside a venv).

        The venv carries 0xDATE's OWN dependencies, whose console scripts can
        shadow same-named external tools (notably Python's `httpx` CLI
        shadowing projectdiscovery's `httpx`). Tool resolution deprioritizes
        the venv bin dir but still falls back to it when nothing else exists.
        """
        import sys
        from pathlib import Path as _Path

        dirs: set[str] = set()
        base = getattr(sys, "base_prefix", None) or getattr(sys, "real_prefix", None)
        if sys.prefix != base:  # inside a venv
            try:
                dirs.add(str(_Path(sys.prefix).resolve() / "bin"))
            except OSError:
                pass
        return dirs

    @staticmethod
    def _resolve_on_path(name: str, skip_dirs: Optional[set[str]] = None) -> Optional[str]:
        """PATH search with optional directory skip set (resolved paths)."""
        import os
        from pathlib import Path as _Path

        for directory in os.environ.get("PATH", "").split(os.pathsep):
            if not directory:
                continue
            if skip_dirs:
                try:
                    if str(_Path(directory).resolve()) in skip_dirs:
                        continue
                except OSError:
                    continue
            candidate = _Path(directory) / name
            try:
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return str(candidate)
            except OSError:
                continue
        return None

    @classmethod
    def _resolve_binary(cls, spec) -> Optional[str]:
        """Resolve the first available binary candidate.

        Two passes: (1) PATH with the current venv's bin dir deprioritized
        (fixes venv-shadowed tools like Python's httpx CLI), (2) unfiltered
        PATH + absolute candidate paths, so venv-installed tools still work
        when they are the only option.
        """
        from pathlib import Path as _Path

        candidates = getattr(spec, "binary_candidates", None) or [spec.binary]
        venv_bins = cls._venv_bin_dirs()

        # Pass 1: prefer non-venv PATH locations.
        if venv_bins:
            for candidate in candidates:
                if "/" in candidate:
                    continue
                found = cls._resolve_on_path(candidate, skip_dirs=venv_bins)
                if found:
                    return found
        # Pass 2: unfiltered PATH + absolute candidates.
        for candidate in candidates:
            if "/" in candidate:
                if _Path(candidate).exists():
                    return candidate
            else:
                found = shutil.which(candidate)
                if found:
                    return found
        return None

    async def get_version(self, tool_id: str, executor: Optional[ToolExecutor] = None) -> ToolInfo:
        info = self.get_info(tool_id)
        if not info.available:
            return info
        spec = self.registry.get(tool_id)
        if spec is None or not spec.version_args:
            info.version = "(version flag unknown)"
            return info
        if executor is None:
            executor = ToolExecutor(default_timeout_s=VERSION_TIMEOUT_S)
        result = await executor.run(info.path or spec.binary, spec.version_args,
                                    timeout_s=VERSION_TIMEOUT_S,
                                    label=f"version-{tool_id}")
        if result.ok:
            text = (result.stdout or result.stderr).strip()
            info.version = text.splitlines()[0][:200] if text else "(empty version output)"
        else:
            info.version_error = result.error or "version check failed"
        return info

    async def check_all(self, *, versions: bool = True) -> dict[str, ToolInfo]:
        """Check every registered tool. Returns tool_id -> ToolInfo."""
        infos: dict[str, ToolInfo] = {}
        executor = ToolExecutor(concurrency=8, default_timeout_s=VERSION_TIMEOUT_S)
        tasks = []
        for tool_id in self.registry.tools:
            tasks.append(self._check_one(tool_id, executor, versions))
        results = await asyncio.gather(*tasks)
        for info in results:
            infos[info.tool_id] = info
        self._save_cache()
        return infos

    async def _check_one(self, tool_id: str, executor: ToolExecutor, versions: bool) -> ToolInfo:
        info = self.get_info(tool_id)
        if versions and info.available:
            info = await self.get_version(tool_id, executor)
        return info

    # -- availability helpers --------------------------------------------------

    def is_available(self, tool_id: str) -> bool:
        return self.get_info(tool_id).available

    def missing(self) -> list[ToolInfo]:
        return [i for i in self._cache.values() if not i.available]

    def installed(self) -> list[ToolInfo]:
        return [i for i in self._cache.values() if i.available]

    # -- health / doctor --------------------------------------------------------

    def health_report(self) -> list[dict[str, str]]:
        rows = []
        for tool_id, spec in self.registry.tools.items():
            info = self.get_info(tool_id)
            rows.append({
                "tool": tool_id,
                "binary": spec.binary,
                "status": "installed" if info.available else "missing",
                "version": info.version or info.version_error,
                "install_hint": spec.install_hint,
            })
        return rows