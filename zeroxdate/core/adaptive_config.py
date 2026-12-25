"""Adaptive configuration engine.

Builds tool command lines from the registry, but ONLY using flags that are
verified present in the installed tool's real --help output:

  1. Identify installed tool + version (ToolManager).
  2. Fetch and cache the tool's help output (HelpVerifier).
  3. For each requested capability, resolve a candidate flag list and pick
     the first candidate that actually appears in help text.
  4. Drop unverifiable flags (logged), clamp concurrency/rate to policy,
     enforce profile gating and forbidden flags.

Nothing is guessed. If a flag cannot be verified, it is not passed.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from zeroxdate.config import DATA_DIR
from zeroxdate.core.executor import ToolExecutor
from zeroxdate.core.tool_manager import ToolManager
from zeroxdate.core.tool_registry import ToolRegistry, ToolSpec
from zeroxdate.logger import get_logger
from zeroxdate.models import TestingProfile

log = get_logger("adaptive")

HELP_CACHE_TTL_S = 7 * 24 * 3600
HELP_TIMEOUT_S = 20.0


@dataclass
class Limits:
    max_concurrency: int = 25
    rate_limit: float = 10.0
    tool_timeout_s: float = 300.0
    request_timeout_s: float = 15.0


@dataclass
class BuiltCommand:
    tool_id: str
    binary: str
    args: list[str] = field(default_factory=list)
    used_flags: dict[str, str] = field(default_factory=dict)   # capability -> flag
    skipped_flags: dict[str, str] = field(default_factory=dict)  # capability -> reason
    available: bool = True
    version: str = ""

    @property
    def command_line(self) -> str:
        return " ".join([self.binary, *self.args])


class HelpVerifier:
    """Fetches and caches tool help output; answers 'does this flag exist?'."""

    def __init__(self, executor: Optional[ToolExecutor] = None, *, cache_path: Optional[Path] = None):
        self.executor = executor or ToolExecutor(concurrency=4, default_timeout_s=HELP_TIMEOUT_S)
        self.cache_path = cache_path or (DATA_DIR / "help_cache.json")
        self._cache: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        try:
            if self.cache_path.exists():
                self._cache = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._cache = {}

    def _save(self) -> None:
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self._cache), encoding="utf-8")
        except (OSError, TypeError):
            pass

    def _key(self, binary: str, subcommand: Optional[list[str]]) -> str:
        return binary + "::" + (" ".join(subcommand) if subcommand else "")

    async def get_help(self, spec: ToolSpec, subcommand: Optional[list[str]] = None,
                       *, binary: Optional[str] = None, refresh: bool = False) -> str:
        binary = binary or spec.binary
        key = self._key(binary, subcommand)
        entry = self._cache.get(key)
        if entry and not refresh and time.time() - entry.get("ts", 0) < HELP_CACHE_TTL_S:
            return entry.get("text", "")

        help_args = list(spec.help_args or ["--help"])
        args = (list(subcommand) if subcommand else []) + help_args
        result = await self.executor.run(binary, args, timeout_s=HELP_TIMEOUT_S,
                                         label=f"help-{spec.tool_id}")
        text = ""
        if result.ok or (result.returncode not in (0, None)):
            # Some tools exit non-zero on --help; still capture the text.
            text = (result.stdout or "") + "\n" + (result.stderr or "")
        self._cache[key] = {"ts": time.time(), "text": text[:400_000]}
        self._save()
        return text

    @staticmethod
    def flag_present(help_text: str, flag: str) -> bool:
        """Check whether a flag token appears in help output.

        Handles: long flags (--timeout), short flags (-t), plus-opts (+short),
        and bare words used as subcommands/positional args (dir, url, s_client).
        """
        if not help_text or not flag:
            return False
        token = flag.strip()
        # Word-boundary search; escape regex metachars but keep the token intact.
        pattern = r"(?<![\w-])" + re.escape(token) + r"(?![\w-])"
        # For plus-options like +short, the boundary after may be '=' etc.
        return re.search(pattern, help_text) is not None


class AdaptiveConfig:
    def __init__(
        self,
        registry: Optional[ToolRegistry] = None,
        manager: Optional[ToolManager] = None,
        verifier: Optional[HelpVerifier] = None,
        profile: TestingProfile = TestingProfile.SAFE,
        limits: Optional[Limits] = None,
        *,
        refresh_help: bool = False,
    ):
        self.registry = registry or ToolRegistry()
        self.manager = manager or ToolManager(self.registry)
        if verifier is None:
            verifier = HelpVerifier(ToolExecutor(concurrency=4, default_timeout_s=HELP_TIMEOUT_S))
        self.verifier = verifier
        self.profile = profile
        self.limits = limits or Limits()
        self.refresh_help = refresh_help

    async def build(
        self,
        tool_id: str,
        *,
        base: Optional[list[str]] = None,
        options: Optional[dict[str, Any]] = None,
        subcommand: Optional[str] = None,
        extra_args: Optional[list[str]] = None,
    ) -> BuiltCommand:
        """Build a verified command line for a tool.

        options maps registry capability names -> values:
          - True  -> include the flag alone
          - value -> include flag + str(value)
          - False/None -> omit
        """
        spec = self.registry.get(tool_id)
        if spec is None:
            return BuiltCommand(tool_id=tool_id, binary=tool_id, available=False,
                                skipped_flags={"*": "tool not in registry"})

        info = self.manager.get_info(tool_id)
        if not info.available:
            return BuiltCommand(tool_id=tool_id, binary=spec.binary, available=False,
                                skipped_flags={"*": info.version_error or "not installed"})
        binary = info.path or spec.binary

        help_text = await self.verifier.get_help(spec, _sub_list(spec, subcommand),
                                                 binary=binary, refresh=self.refresh_help)

        args: list[str] = []
        used: dict[str, str] = {}
        skipped: dict[str, str] = {}

        if subcommand:
            sub_args = (spec.subcommands or {}).get(subcommand)
            if not sub_args:
                skipped[subcommand] = "unknown subcommand"
            else:
                args.extend(sub_args)

        args.extend(base or [])

        allowed_caps = self._allowed_capabilities(spec)

        gated_caps = self._gated_capabilities(spec)

        for cap, value in (options or {}).items():
            if value is None or value is False:
                continue
            # Profile gating applies only to capabilities that profiles explicitly
            # enumerate (risk capabilities). Operational capabilities (threads,
            # timeout, silent, ...) are never profile-gated by the registry map.
            if gated_caps is not None and cap in gated_caps and cap not in (allowed_caps or set()):
                skipped[cap] = f"capability not allowed in {self.profile.value} profile"
                continue
            candidates = spec.candidate_flags(cap)
            if not candidates:
                skipped[cap] = "no flag candidates in registry"
                continue
            if self._forbidden(spec, candidates):
                skipped[cap] = "flag is forbidden by registry policy"
                continue
            value = self._clamp(cap, value)
            chosen = ""
            for candidate in candidates:
                if self.verifier.flag_present(help_text, candidate):
                    chosen = candidate
                    break
            if not chosen:
                skipped[cap] = "flag not verified in tool help"
                continue
            args.append(chosen)
            if value is not True:
                args.append(str(value))
            used[cap] = chosen

        args.extend(extra_args or [])
        return BuiltCommand(
            tool_id=tool_id, binary=binary, args=args,
            used_flags=used, skipped_flags=skipped,
            available=True, version=info.version,
        )

    # -- internals -------------------------------------------------------------

    def _allowed_capabilities(self, spec: ToolSpec) -> Optional[set[str]]:
        """Capabilities allowed under the current profile (None = no profile map)."""
        if not spec.profiles:
            return None
        allowed = spec.profiles.get(self.profile.value)
        return set(allowed) if allowed else set()

    def _gated_capabilities(self, spec: ToolSpec) -> Optional[set[str]]:
        """Union of all capabilities enumerated across profiles.

        Only these are subject to profile gating; capabilities absent from the
        profile map entirely (e.g. threads, timeout) always pass.
        """
        if not spec.profiles:
            return None
        gated: set[str] = set()
        for caps in spec.profiles.values():
            gated.update(caps)
        return gated

    def _forbidden(self, spec: ToolSpec, candidates: list[str]) -> bool:
        forbidden = set(spec.forbidden_flags)
        if not forbidden:
            return False
        return any(c in forbidden for c in candidates)

    @staticmethod
    def _fmt_number(v: float) -> str:
        """Format clamped numbers, preserving int form when possible.

        Many Go CLIs (katana, httpx, ffuf) reject "10.0" for int flags, so
        integral values must be emitted without a decimal part.
        """
        if v == int(v):
            return str(int(v))
        return str(v)

    def _clamp(self, cap: str, value: Any) -> Any:
        if cap in ("concurrency", "threads"):
            try:
                return self._fmt_number(min(float(value), self.limits.max_concurrency))
            except (TypeError, ValueError):
                return value
        if cap in ("rate_limit", "rate"):
            try:
                return self._fmt_number(min(float(value), self.limits.rate_limit))
            except (TypeError, ValueError):
                return value
        if cap in ("timeout", "max_time"):
            try:
                return self._fmt_number(min(float(value), self.limits.tool_timeout_s))
            except (TypeError, ValueError):
                return value
        return value


def _sub_list(spec: ToolSpec, subcommand: Optional[str]) -> Optional[list[str]]:
    if not subcommand:
        return None
    return (spec.subcommands or {}).get(subcommand)