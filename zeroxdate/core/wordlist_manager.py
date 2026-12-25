"""Central wordlist manager.

Principles (from the 0xDATE spec):
  - curated, reputable, publicly available wordlists
  - NEVER download every wordlist for every scan: selection is driven by
    target fingerprinting + testing profile
  - every wordlist in use is recorded with source, version and hash
  - external wordlists (SecLists, Assetnote, FuzzDB, ...) are opt-in via
    explicit configuration; bundled lists are the default

Bundled lists live in data/wordlists/. External lists download to
data/wordlists/external/ with provenance recording and are verified
against an optional expected SHA-256.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from zeroxdate.config import DATA_DIR, PROJECT_ROOT
from zeroxdate.logger import get_logger
from zeroxdate.models import Severity, TechFingerprint, TestingProfile

log = get_logger("wordlists")

BUNDLED_DIR = PROJECT_ROOT / "data" / "wordlists"
EXTERNAL_DIR = DATA_DIR / "wordlists" / "external"

# Categories: name -> file stem in BUNDLED_DIR
BUNDLED_CATEGORIES = (
    "common-paths",
    "api-routes",
    "parameters",
    "backups",
    "sensitive-files",
)


@dataclass
class WordlistInfo:
    name: str
    path: Path
    source: str  # "bundled:0xDATE:<version>" or the external URL
    sha256: str = ""
    entries: int = 0
    selected_for: list[str] = field(default_factory=list)
    verified: bool = True

    def record(self) -> dict:
        return {
            "name": self.name,
            "path": str(self.path),
            "source": self.source,
            "sha256": self.sha256,
            "entries": self.entries,
            "selected_for": self.selected_for,
            "verified": self.verified,
        }


class WordlistManager:
    def __init__(self, bundled_dir: Optional[Path] = None, external_dir: Optional[Path] = None):
        self.bundled_dir = Path(bundled_dir) if bundled_dir else BUNDLED_DIR
        self.external_dir = Path(external_dir) if external_dir else EXTERNAL_DIR
        self._info_cache: dict[str, WordlistInfo] = {}

    # -- bundled -----------------------------------------------------------------

    def bundled_path(self, category: str) -> Path:
        return self.bundled_dir / f"{category}.txt"

    def has_bundled(self, category: str) -> bool:
        return self.bundled_path(category).exists()

    def info(self, category: str, *, reason: str = "") -> Optional[WordlistInfo]:
        """Provenance-recorded info for a bundled wordlist (hash + entry count)."""
        cache_key = f"bundled:{category}"
        if cache_key in self._info_cache:
            info = self._info_cache[cache_key]
            if reason and reason not in info.selected_for:
                info.selected_for.append(reason)
            return info
        path = self.bundled_path(category)
        if not path.exists():
            log.warning("bundled wordlist missing: %s", path)
            return None
        data = path.read_bytes()
        entries = sum(
            1 for line in data.decode("utf-8", errors="replace").splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
        info = WordlistInfo(
            name=category,
            path=path,
            source=f"bundled:0xDATE",
            sha256=hashlib.sha256(data).hexdigest(),
            entries=entries,
            selected_for=[reason] if reason else [],
        )
        self._info_cache[cache_key] = info
        return info

    # -- selection -------------------------------------------------------------------

    def select(self, fingerprint: Optional[TechFingerprint], profile: TestingProfile,
               *, extra: tuple[str, ...] = ()) -> list[WordlistInfo]:
        """Choose wordlists by profile + fingerprint. Never downloads anything."""
        from zeroxdate.version import __version__

        cats: list[str] = ["common-paths"]
        reasons = {"common-paths": "baseline directory/file discovery"}

        if profile == TestingProfile.ACTIVE:
            cats += ["api-routes", "parameters", "backups"]
            reasons["api-routes"] = "active profile: API surface mapping"
            reasons["parameters"] = "active profile: parameter fuzzing"
            reasons["backups"] = "active profile: backup/config exposure"
        else:
            cats.append("backups")
            reasons["backups"] = "safe profile: high-value exposure paths only"

        # Fingerprint-driven additions (notes, not guesses):
        fp_notes: list[str] = []
        if fingerprint is not None:
            cms = (fingerprint.cms or "").lower()
            jsf = (fingerprint.js_framework or "").lower()
            if "wordpress" in cms:
                fp_notes.append("CMS=WordPress: consider an external WordPress wordlist "
                                "(opt-in via wordlists.external config; not bundled)")
            if jsf:
                fp_notes.append(f"JS framework detected ({fingerprint.js_framework}): "
                                "api-routes list emphasizes SPA/API surfaces")
                if "api-routes" not in cats:
                    cats.append("api-routes")
                    reasons["api-routes"] = f"fingerprint: {fingerprint.js_framework}"
        for c in extra:
            if c not in cats:
                cats.append(c)
                reasons[c] = "explicit config"

        out: list[WordlistInfo] = []
        for c in cats:
            info = self.info(c, reason=reasons.get(c, ""))
            if info is not None:
                info.source = f"bundled:0xDATE:{__version__}"
                out.append(info)
        if fp_notes:
            log.info("wordlist selection notes: %s", "; ".join(fp_notes))
        return out

    # -- external (opt-in) ---------------------------------------------------------------

    def ensure_external(self, name: str, url: str, *, expected_sha256: str = "",
                        http_fetch=None) -> Optional[WordlistInfo]:
        """Download an external wordlist ONLY when explicitly configured.

        http_fetch: optional callable(url) -> bytes (defaults to urllib). Verified
        against expected_sha256 when provided; provenance always recorded.
        """
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            log.warning("refusing external wordlist with non-http(s) URL: %s", url)
            return None
        cache_key = f"external:{name}"
        if cache_key in self._info_cache:
            return self._info_cache[cache_key]

        # Sanitize the name: allow intentional internal subdirectories
        # ("lists/dirb") but reject traversal outside external_dir.
        safe_parts = [p for p in name.split("/") if p not in ("", ".", "..")]
        if not safe_parts:
            log.warning("refusing external wordlist with invalid name: %r", name)
            return None
        self.external_dir.mkdir(parents=True, exist_ok=True)
        dest = self.external_dir.joinpath(*[f"{p}.txt" if i == len(safe_parts) - 1 else p
                                            for i, p in enumerate(safe_parts)])
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not dest.exists():
            try:
                if http_fetch is not None:
                    data = http_fetch(url)
                else:
                    import urllib.request

                    req = urllib.request.Request(url, headers={"User-Agent": "0xDATE/0.2"})
                    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
                        data = resp.read()
                if not data:
                    log.warning("external wordlist empty: %s", url)
                    return None
                dest.write_bytes(data)
            except Exception as exc:  # noqa: BLE001 - network failures are non-fatal
                log.warning("external wordlist download failed (%s): %s", name, exc)
                return None
        else:
            data = dest.read_bytes()

        sha = hashlib.sha256(data).hexdigest()
        if expected_sha256 and sha.lower() != expected_sha256.lower():
            log.error("external wordlist %s hash MISMATCH (expected %s)", name, expected_sha256)
            dest.unlink(missing_ok=True)
            return None
        entries = sum(
            1 for line in data.decode("utf-8", errors="replace").splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
        info = WordlistInfo(
            name=name, path=dest, source=url, sha256=sha, entries=entries,
            selected_for=["external (explicit config)"],
            verified=bool(expected_sha256),
        )
        self._info_cache[cache_key] = info
        return info