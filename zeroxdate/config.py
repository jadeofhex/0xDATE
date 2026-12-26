"""Configuration loading for 0xDATE.

Layering (later wins):
  1. Built-in defaults (this module)
  2. configs/default.yaml
  3. user config file (--config)
  4. environment variables: 0XDATE_OUTPUT_DIR, 0XDATE_CONCURRENCY, 0XDATE_RATE_LIMIT
  5. CLI overrides
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Optional

import yaml

from zeroxdate.models import TestingProfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIGS_DIR = PROJECT_ROOT / "configs"
RESULTS_DIR = PROJECT_ROOT / "results"
LOGS_DIR = PROJECT_ROOT / "logs"
DATA_DIR = PROJECT_ROOT / "data"


@dataclass
class EngineToggles:
    js: bool = True
    endpoint: bool = True
    api: bool = True
    web: bool = True


@dataclass
class ScanConfig:
    """Runtime scan configuration (serialized into scan state for resume).

    v0.3: 0xDATE runs RAW only — profile defaults to ACTIVE (full,
    non-destructive checking). The SAFE enum value remains for state-file
    compatibility with older scans but no longer changes behavior.
    """

    targets: list[str] = field(default_factory=list)
    profile: TestingProfile = TestingProfile.ACTIVE
    engines: EngineToggles = field(default_factory=EngineToggles)
    scope_in: list[str] = field(default_factory=list)
    scope_out: list[str] = field(default_factory=list)
    concurrency: int = 10
    rate_limit: float = 10.0  # requests per second cap (global, conservative default)
    request_timeout: float = 15.0
    tool_timeout: float = 300.0
    max_duration_s: float = 0.0  # 0 = no limit
    max_requests: int = 0  # 0 = no limit
    output_dir: str = str(RESULTS_DIR)
    browser: bool = True  # use playwright when available
    subdomain_scan: bool = True
    port_scan: bool = False  # nmap/naabu only when explicitly enabled
    allow_write_probes: bool = False  # any probe that could modify data
    allow_private_targets: bool = False  # permit private/loopback targets
    offline: bool = False  # skip all external advisory/network intelligence
    # Operator-supplied port-knocking sequences (NEVER guessed/enumerated).
    # List of dicts: {name, host, sequence: [{port, protocol, delay_ms}], expect_open, timeout_s}
    port_knocking: list[dict] = field(default_factory=list)
    # Optional external wordlists (explicit opt-in): [{name, url, expected_sha256}]
    wordlists_external: list[dict] = field(default_factory=list)
    # v0.4 wordlists: curated SecLists-grade lists (raft/DirBuster/Burp-params/
    # API). Resolution: local SecLists dir -> downloaded cache -> bundled.
    wordlists_deep: bool = False  # add DirBuster small/medium + deep API lists
    wordlists_max_entries: int = 40000  # merged route-discovery budget
    wordlists_seclists_dir: str = ""  # local SecLists checkout (default: auto ~/SecLists)
    # v0.4 payload-folder injection discovery (detection-only probes).
    payload_dir: str = ""  # default: auto-detect ~/Desktop/PayloadsAllTheThings
    injection_probe: bool = True
    injection_probe_budget: int = 300  # max probe requests per scan
    injection_probe_max_endpoints: int = 25
    probes_per_param: int = 6  # detection probes per parameter (across categories)
    patt_max_per_category: int = 12  # payload-folder payloads kept per category
    # v0.4 hidden-parameter fuzzing (ffuf + Burp parameter names).
    param_fuzz: bool = True
    param_fuzz_max_endpoints: int = 4
    param_fuzz_list_cap: int = 1200
    postman_collection: str = ""
    postman_environment: str = ""
    burp_report: str = ""
    zap_scan: bool = False
    zap_report: str = ""
    sbom_dir: str = ""  # local dir for syft/osv-scanner dependency analysis
    nuclei_tags: list[str] = field(default_factory=list)
    skip_tools: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["profile"] = self.profile.value
        d["engines"] = asdict(self.engines)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ScanConfig":
        engines = EngineToggles(**(d.get("engines") or {}))
        prof = d.get("profile", "safe")
        profile = TestingProfile(prof) if not isinstance(prof, TestingProfile) else prof
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        kwargs = {k: v for k, v in d.items() if k in known and k not in ("profile", "engines")}
        return cls(profile=profile, engines=engines, **kwargs)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_default_config() -> dict[str, Any]:
    """Load configs/default.yaml if present; else built-in defaults."""
    path = CONFIGS_DIR / "default.yaml"
    if path.exists():
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        if isinstance(data, dict):
            return data
    return {}


def load_user_config(path: Optional[str]) -> dict[str, Any]:
    if not path:
        return {}
    p = Path(path).expanduser()
    if not p.exists():
        raise FileNotFoundError(f"config file not found: {p}")
    with open(p, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(f"config file must be a YAML mapping: {p}")
    return data


def build_scan_config(
    config_path: Optional[str] = None,
    cli_overrides: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Merge all config layers and return a plain dict for ScanConfig."""
    merged = load_default_config()
    merged = _deep_merge(merged, load_user_config(config_path))

    # Environment overrides
    if os.environ.get("0XDATE_OUTPUT_DIR"):
        merged.setdefault("scan", {})["output_dir"] = os.environ["0XDATE_OUTPUT_DIR"]
    if os.environ.get("0XDATE_CONCURRENCY"):
        try:
            merged.setdefault("scan", {})["concurrency"] = int(os.environ["0XDATE_CONCURRENCY"])
        except ValueError:
            pass
    if os.environ.get("0XDATE_RATE_LIMIT"):
        try:
            merged.setdefault("scan", {})["rate_limit"] = float(os.environ["0XDATE_RATE_LIMIT"])
        except ValueError:
            pass

    if cli_overrides:
        cleaned = {k: v for k, v in cli_overrides.items() if v is not None}
        merged = _deep_merge(merged, cleaned)
    return merged


def scan_config_from_dict(d: dict[str, Any]) -> ScanConfig:
    scan_section = dict(d.get("scan") or {})
    return ScanConfig.from_dict(scan_section)