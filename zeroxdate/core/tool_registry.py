"""Tool registry: loads configs/tools.yaml and exposes typed tool metadata.

The registry is the single source of truth for what tools exist, what they
can do, and which CLI flags are *candidates*. Runtime verification against
actual --help output happens in adaptive_config.HelpVerifier - the registry
alone never authorizes a flag.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from zeroxdate.config import CONFIGS_DIR
from zeroxdate.logger import get_logger

log = get_logger("registry")

DEFAULT_TOOLS_PATH = CONFIGS_DIR / "tools.yaml"


@dataclass
class ToolSpec:
    tool_id: str
    binary: str
    binary_candidates: list[str] = field(default_factory=list)
    category: str = ""
    description: str = ""
    version_args: list[str] = field(default_factory=list)
    help_args: list[str] = field(default_factory=list)
    install_method: str = ""
    install_hint: str = ""
    capabilities: list[str] = field(default_factory=list)
    flags: dict[str, list[str]] = field(default_factory=dict)
    subcommands: dict[str, list[str]] = field(default_factory=dict)
    forbidden_flags: list[str] = field(default_factory=list)
    profiles: dict[str, list[str]] = field(default_factory=dict)
    notes: str = ""

    def candidate_flags(self, capability: str) -> list[str]:
        return self.flags.get(capability, [])


class ToolRegistry:
    def __init__(self, path: Optional[Path] = None):
        self.path = path or DEFAULT_TOOLS_PATH
        self.tools: dict[str, ToolSpec] = {}
        self.load()

    def load(self) -> None:
        self.tools.clear()
        if not self.path.exists():
            log.warning("tool registry file missing: %s", self.path)
            return
        with open(self.path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        for tool_id, raw in (data.get("tools") or {}).items():
            if not isinstance(raw, dict):
                continue
            install = raw.get("install") or {}
            self.tools[tool_id] = ToolSpec(
                tool_id=tool_id,
                binary=raw.get("binary", tool_id),
                binary_candidates=list(raw.get("binary_candidates") or []) or [raw.get("binary", tool_id)],
                category=raw.get("category", ""),
                description=raw.get("description", ""),
                version_args=list(raw.get("version_args") or []),
                help_args=list(raw.get("help_args") or ["--help"]),
                install_method=install.get("method", ""),
                install_hint=install.get("hint", ""),
                capabilities=list(raw.get("capabilities") or []),
                flags={k: list(v) for k, v in (raw.get("flags") or {}).items() if isinstance(v, list)},
                subcommands={k: list(v) for k, v in (raw.get("subcommands") or {}).items()},
                forbidden_flags=list(raw.get("forbidden_flags") or []),
                profiles={k: list(v) for k, v in (raw.get("profiles") or {}).items()},
                notes=raw.get("notes", ""),
            )
        log.debug("loaded %d tool specs from %s", len(self.tools), self.path)

    def get(self, tool_id: str) -> Optional[ToolSpec]:
        return self.tools.get(tool_id)

    def all(self) -> list[ToolSpec]:
        return list(self.tools.values())

    def by_capability(self, capability: str) -> list[ToolSpec]:
        return [t for t in self.tools.values() if capability in t.capabilities]

    def by_category_prefix(self, prefix: str) -> list[ToolSpec]:
        return [t for t in self.tools.values() if t.category.startswith(prefix)]