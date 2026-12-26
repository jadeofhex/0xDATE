"""Central wordlist manager (v0.4).

Principles (from the 0xDATE spec):
  - curated, reputable, publicly available wordlists
  - NEVER download every wordlist for every scan: selection is driven by
    target fingerprinting + scan depth (``wordlists_deep``)
  - every wordlist in use is recorded with source, version and hash
  - lists resolve in priority order:
      1. a LOCAL SecLists checkout (auto-detected at ~/SecLists, or via
         ``wordlists_seclists_dir``) - richest, no network needed
      2. data/wordlists/external/ - curated lists downloaded from the
         official SecLists repository (SHA-256 verified, provenance kept)
      3. bundled 0xDATE lists (always present; the offline fallback)

Curated external lists (SecLists, CC BY-SA 3.0 - attribution in provenance):
  raft-small-directories / raft-small-files  (balanced dir/file discovery)
  burp-parameter-names                       (parameter enumeration)
  Common-DB-Backups                          (backup/config exposure)
  api-endpoints                              (API surface, balanced)
  DirBuster-2007 small/medium, api-endpoints-res, api-seen-in-wild (deep)

External downloads are a runtime cache (data/wordlists/external/, gitignored)
and are re-fetchable anywhere via ensure_curated(); nothing here is required
for the tool to run offline - bundled lists cover the baseline.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from zeroxdate.config import DATA_DIR, PROJECT_ROOT
from zeroxdate.logger import get_logger
from zeroxdate.models import Severity, TechFingerprint, TestingProfile

log = get_logger("wordlists")

BUNDLED_DIR = PROJECT_ROOT / "data" / "wordlists"
EXTERNAL_DIR = DATA_DIR / "wordlists" / "external"
PROVENANCE_FILE = EXTERNAL_DIR / "provenance.json"

SECLISTS_RAW_BASE = "https://raw.githubusercontent.com/danielmiessler/SecLists/master"

# Categories: name -> file stem in BUNDLED_DIR (offline fallback)
BUNDLED_CATEGORIES = (
    "common-paths",
    "api-routes",
    "parameters",
    "backups",
    "sensitive-files",
)


@dataclass(frozen=True)
class CuratedSpec:
    """A curated external wordlist (SecLists) with integrity metadata."""

    name: str
    relpath: str  # path inside the SecLists repository
    sha256: str
    role: str  # dirs | files | params | backups | api
    tier: str  # balanced | deep
    lines: int
    license: str = "CC-BY-SA-3.0 (SecLists)"

    @property
    def url(self) -> str:
        return f"{SECLISTS_RAW_BASE}/{self.relpath}"


CURATED: tuple[CuratedSpec, ...] = (
    CuratedSpec("raft-small-directories",
                "Discovery/Web-Content/raft-small-directories.txt",
                "06e1ac7b390c17eb9e0da416d0599c785a1541813daa95b01c676bc92d55185f",
                "dirs", "balanced", 20115),
    CuratedSpec("raft-small-files",
                "Discovery/Web-Content/raft-small-files.txt",
                "226eaa23b54107ba5eb4c0c0bc415b6c8ce7289109b05591908d695757c019a2",
                "files", "balanced", 11424),
    CuratedSpec("burp-parameter-names",
                "Discovery/Web-Content/burp-parameter-names.txt",
                "91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f",
                "params", "balanced", 6453),
    CuratedSpec("Common-DB-Backups",
                "Discovery/Web-Content/Common-DB-Backups.txt",
                "73b188a88f7515874bfadb25c2d20afc6328f0a38b073d7258498aaca598b778",
                "backups", "balanced", 336),
    CuratedSpec("api-endpoints",
                "Discovery/Web-Content/api/api-endpoints.txt",
                "7860e451bec345a022018a4f76c820d2e7e130df480e31b80dc35dda06762a46",
                "api", "balanced", 295),
    CuratedSpec("DirBuster-2007-directory-list-2.3-small",
                "Discovery/Web-Content/DirBuster-2007_directory-list-2.3-small.txt",
                "2e58212afcc76205e1274e47e22e2550a8ae8a6bd40b893716d9279aca817b60",
                "dirs", "deep", 87663),
    CuratedSpec("DirBuster-2007-directory-list-2.3-medium",
                "Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt",
                "d7619fe257485f3be56316c888e7392b2a0b1d4fce3593d298e8ab604118eaa7",
                "dirs", "deep", 220559),
    CuratedSpec("api-endpoints-res",
                "Discovery/Web-Content/api/api-endpoints-res.txt",
                "2b4e9afb0212260e64eae30fb0a7160e229c071f1bb5702676dcc6527e05b725",
                "api", "deep", 10879),
    CuratedSpec("api-seen-in-wild",
                "Discovery/Web-Content/api/api-seen-in-wild.txt",
                "6a99a4ad2a774c61298deab5c158e7847da06c387ad8c2c2aaf2022ff2fcf861",
                "api", "deep", 7615),
)

# Role -> bundled fallback category (offline baseline).
BUNDLED_FALLBACK = {
    "dirs": "common-paths",
    "files": "common-paths",
    "params": "parameters",
    "backups": "backups",
    "api": "api-routes",
    "sensitive": "sensitive-files",
    "common": "common-paths",
}


@dataclass
class WordlistInfo:
    name: str
    path: Path
    source: str  # "bundled:0xDATE:<v>" | "seclists-local:<path>" | SecLists URL
    sha256: str = ""
    entries: int = 0
    selected_for: list[str] = field(default_factory=list)
    verified: bool = True
    role: str = ""  # dirs | files | params | backups | api | sensitive | common

    def record(self) -> dict:
        return {
            "name": self.name,
            "path": str(self.path),
            "source": self.source,
            "sha256": self.sha256,
            "entries": self.entries,
            "selected_for": self.selected_for,
            "verified": self.verified,
            "role": self.role,
        }


class WordlistManager:
    def __init__(self, bundled_dir: Optional[Path] = None,
                 external_dir: Optional[Path] = None,
                 seclists_dir: Optional[str] = None):
        self.bundled_dir = Path(bundled_dir) if bundled_dir else BUNDLED_DIR
        self.external_dir = Path(external_dir) if external_dir else EXTERNAL_DIR
        self.provenance_file = self.external_dir / "provenance.json"
        self.seclists_dir = self._resolve_seclists(seclists_dir)
        self._info_cache: dict[str, WordlistInfo] = {}

    @staticmethod
    def _resolve_seclists(configured: Optional[str]) -> Optional[Path]:
        if configured:
            p = Path(str(configured)).expanduser()
            if (p / "Discovery" / "Web-Content").is_dir():
                return p
            log.warning("configured seclists dir lacks Discovery/Web-Content: %s", p)
            return None
        auto = Path.home() / "SecLists"
        if (auto / "Discovery" / "Web-Content").is_dir():
            return auto
        return None

    # -- bundled -----------------------------------------------------------------

    def bundled_path(self, category: str) -> Path:
        return self.bundled_dir / f"{category}.txt"

    def has_bundled(self, category: str) -> bool:
        return self.bundled_path(category).exists()

    def info(self, category: str, *, reason: str = "") -> Optional[WordlistInfo]:
        """Provenance-recorded info for a bundled wordlist (hash + entry count)."""
        cache_key = f"bundled:{category}"
        if cache_key in self._info_cache:
            winfo = self._info_cache[cache_key]
            if reason and reason not in winfo.selected_for:
                winfo.selected_for.append(reason)
            return winfo
        path = self.bundled_path(category)
        if not path.exists():
            log.warning("bundled wordlist missing: %s", path)
            return None
        data = path.read_bytes()
        winfo = WordlistInfo(
            name=category,
            path=path,
            source="bundled:0xDATE",
            sha256=hashlib.sha256(data).hexdigest(),
            entries=_count_entries(data),
            selected_for=[reason] if reason else [],
            role=BUNDLED_FALLBACK.get(category, "common"),
        )
        self._info_cache[cache_key] = winfo
        return winfo

    # -- curated resolution (seclists-local -> external -> bundled) -----------------

    def resolve_spec(self, spec: CuratedSpec, *, reason: str = "",
                     offline: bool = False,
                     http_fetch=None) -> Optional[WordlistInfo]:
        """Resolve one curated spec; optionally downloads it when missing."""
        cache_key = f"curated:{spec.name}"
        if cache_key in self._info_cache:
            winfo = self._info_cache[cache_key]
            if reason and reason not in winfo.selected_for:
                winfo.selected_for.append(reason)
            return winfo

        data: Optional[bytes] = None
        source = ""
        verified = False

        # 1. local SecLists checkout
        if self.seclists_dir is not None:
            local = self.seclists_dir / spec.relpath
            if local.is_file():
                data = local.read_bytes()
                source = f"seclists-local:{local}"

        # 2. external download cache
        if data is None:
            cached = self.external_dir / f"{spec.name}.txt"
            if cached.is_file():
                data = cached.read_bytes()
                source = f"cache:{self.external_dir}"

        # 3. download (best effort; hash-verified against the manifest)
        if data is None and not offline:
            try:
                data = _fetch(spec.url, http_fetch)
                source = spec.url
            except Exception as exc:  # noqa: BLE001 - network is best-effort
                log.warning("curated wordlist download failed (%s): %s", spec.name, exc)
                data = None

        if data is None:
            # 4. bundled fallback
            fb_cat = BUNDLED_FALLBACK.get(spec.role, "")
            fb = self.info(fb_cat, reason=reason or f"fallback for {spec.name}") if fb_cat else None
            if fb is not None:
                fb.selected_for.append(f"{spec.role}:{spec.name} (bundled fallback)")
            return fb

        sha = hashlib.sha256(data).hexdigest()
        if sha.lower() != spec.sha256.lower():
            log.error("wordlist %s hash MISMATCH (manifest %s) - refusing to use",
                      spec.name, spec.sha256[:12])
            return None
        verified = True

        # Persist a verified copy into the external cache (for offline reruns).
        if source != f"cache:{self.external_dir}" and not str(source).startswith("seclists-local"):
            try:
                self.external_dir.mkdir(parents=True, exist_ok=True)
                (self.external_dir / f"{spec.name}.txt").write_bytes(data)
                self._record_provenance(spec, source, sha)
            except OSError as exc:
                log.debug("could not cache %s: %s", spec.name, exc)

        winfo = WordlistInfo(
            name=spec.name,
            path=(self.seclists_dir / spec.relpath) if source.startswith("seclists-local")
            else (self.external_dir / f"{spec.name}.txt") if source.startswith("cache")
            else (self.external_dir / f"{spec.name}.txt"),
            source=source,
            sha256=sha,
            entries=_count_entries(data),
            selected_for=[reason] if reason else [],
            verified=verified,
            role=spec.role,
        )
        self._info_cache[cache_key] = winfo
        return winfo

    def resolve_role(self, role: str, *, reason: str = "", offline: bool = False,
                     tier: str = "balanced", http_fetch=None) -> Optional[WordlistInfo]:
        """Resolve the best available list for a role (curated first)."""
        specs = [s for s in CURATED if s.role == role
                 and (tier == "deep" or s.tier == "balanced")]
        if tier == "deep":
            specs = [s for s in CURATED if s.role == role]
        for spec in specs:
            winfo = self.resolve_spec(spec, reason=reason, offline=offline,
                                      http_fetch=http_fetch)
            if winfo is not None:
                return winfo
        fb_cat = BUNDLED_FALLBACK.get(role, "")
        return self.info(fb_cat, reason=reason) if fb_cat else None

    # -- selection -------------------------------------------------------------------

    def select(self, fingerprint: Optional[TechFingerprint], profile: TestingProfile,
               *, extra: tuple[str, ...] = (), deep: bool = False,
               offline: bool = False, http_fetch=None) -> list[WordlistInfo]:
        """Choose wordlists by profile + fingerprint + depth.

        Returns WordlistInfo entries with ``role`` set; the engine merges
        path-role lists (common/dirs/files/backups/sensitive/api) within the
        configured entry budget. Never downloads when offline=True.
        """
        from zeroxdate.version import __version__

        out: list[WordlistInfo] = []
        seen: set[str] = set()

        def add(winfo: Optional[WordlistInfo], why: str) -> None:
            if winfo is None:
                return
            key = str(winfo.path)
            if key in seen:
                return
            seen.add(key)
            if why and why not in winfo.selected_for:
                winfo.selected_for.append(why)
            if winfo.source.startswith("bundled"):
                winfo.source = f"bundled:0xDATE:{__version__}"
            out.append(winfo)

        tier = "deep" if deep else "balanced"
        offline_eff = offline

        # Baseline bundled list (always first in merge order).
        add(self.info("common-paths", reason="baseline directory/file discovery"),
            "baseline")
        # Curated directory/file discovery.
        add(self.resolve_role("dirs", reason="directory enumeration (raft/DirBuster)",
                              offline=offline_eff, tier=tier, http_fetch=http_fetch),
            "dirs")
        add(self.resolve_role("files", reason="file enumeration (raft)",
                              offline=offline_eff, tier=tier, http_fetch=http_fetch),
            "files")
        if deep:
            # Second dirs list (DirBuster small) in deep mode.
            for spec in CURATED:
                if spec.role == "dirs" and spec.tier == "deep":
                    add(self.resolve_spec(spec, reason="deep: DirBuster enumeration",
                                          offline=offline_eff, http_fetch=http_fetch),
                        "deep-dirs")
        # Backups + sensitive (bundled and/or curated).
        add(self.resolve_role("backups", reason="backup/config exposure",
                              offline=offline_eff, tier=tier, http_fetch=http_fetch),
            "backups")
        add(self.info("backups", reason="bundled backup paths"), "backups-bundled")
        add(self.info("sensitive-files", reason="sensitive file paths"), "sensitive")
        # API surface lists.
        add(self.resolve_role("api", reason="API surface enumeration",
                              offline=offline_eff, tier=tier, http_fetch=http_fetch),
            "api")
        add(self.info("api-routes", reason="bundled API routes"), "api-bundled")
        if deep:
            for spec in CURATED:
                if spec.role == "api" and spec.tier == "deep":
                    add(self.resolve_spec(spec, reason="deep: API enumeration",
                                          offline=offline_eff, http_fetch=http_fetch),
                        "deep-api")
        # Parameter enumeration list (used by the param_fuzz task, not merged
        # into route discovery).
        add(self.resolve_role("params", reason="parameter enumeration (Burp names)",
                              offline=offline_eff, tier=tier, http_fetch=http_fetch),
            "params")

        # Fingerprint-driven additions (notes, not guesses).
        fp_notes: list[str] = []
        if fingerprint is not None:
            cms = (fingerprint.cms or "").lower()
            jsf = (fingerprint.js_framework or "").lower()
            if "wordpress" in cms:
                fp_notes.append("CMS=WordPress: consider an external WordPress wordlist "
                                "(opt-in via wordlists_external config)")
            if jsf:
                fp_notes.append(f"JS framework detected ({fingerprint.js_framework}): "
                                "API lists emphasized")
        for c in extra:
            spec = next((s for s in CURATED if s.name == c), None)
            if spec is not None:
                add(self.resolve_spec(spec, reason="explicit config",
                                      offline=offline_eff, http_fetch=http_fetch),
                    "extra")
            else:
                add(self.info(c, reason="explicit config"), "extra")
        if fp_notes:
            log.info("wordlist selection notes: %s", "; ".join(fp_notes))
        return out

    # -- merged list helpers (engine-facing) ------------------------------------------

    PATH_ROLES = ("common", "dirs", "files", "backups", "sensitive", "api")

    def merge_path_lists(self, selected: list[WordlistInfo], out_path: Path,
                         budget: int = 40000) -> tuple[Optional[WordlistInfo], int, bool]:
        """Merge path-shaped lists (dedup, budget-capped) into one ffuf list.

        Priority order follows PATH_ROLES; truncation drops the lowest-priority
        tail. Returns (merged_info_or_None, entries_written, truncated).
        """
        ordered: list[WordlistInfo] = []
        for role in self.PATH_ROLES:
            ordered.extend(w for w in selected if w.role == role)
        seen_lines: set[str] = set()
        written = 0
        truncated = False
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            for winfo in ordered:
                try:
                    text = winfo.path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for line in text.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line in seen_lines:
                        continue
                    if written >= budget:
                        truncated = True
                        break
                    fh.write(line + "\n")
                    seen_lines.add(line)
                    written += 1
                if truncated:
                    break
        if written == 0:
            return None, 0, False
        merged = WordlistInfo(
            name="merged",
            path=out_path,
            source="merged:" + "+".join(w.name for w in ordered),
            entries=written,
            selected_for=["merged path-role lists"],
            role="common",
        )
        return merged, written, truncated

    def capped_copy(self, winfo: WordlistInfo, out_path: Path, cap: int) -> Path:
        """Write a capped copy of a list (e.g. param names) for ffuf."""
        out_path.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with open(out_path, "w", encoding="utf-8") as fh:
            for line in winfo.path.read_text(encoding="utf-8",
                                             errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                fh.write(line + "\n")
                written += 1
                if written >= cap:
                    break
        return out_path

    # -- external (explicit opt-in) ------------------------------------------------------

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
                data = _fetch(url, http_fetch)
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
        winfo = WordlistInfo(
            name=name, path=dest, source=url, sha256=sha,
            entries=_count_entries(data),
            selected_for=["external (explicit config)"],
            verified=bool(expected_sha256),
        )
        self._info_cache[cache_key] = winfo
        return winfo

    # -- provenance ------------------------------------------------------------------------

    def _record_provenance(self, spec: CuratedSpec, source: str, sha: str) -> None:
        try:
            doc: dict = {}
            if self.provenance_file.is_file():
                doc = json.loads(self.provenance_file.read_text(encoding="utf-8"))
            doc[spec.name] = {
                "url": spec.url,
                "source_used": source,
                "sha256": sha,
                "lines": spec.lines,
                "role": spec.role,
                "tier": spec.tier,
                "license": spec.license,
                "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            self.provenance_file.parent.mkdir(parents=True, exist_ok=True)
            self.provenance_file.write_text(json.dumps(doc, indent=1), encoding="utf-8")
        except (OSError, json.JSONDecodeError) as exc:
            log.debug("provenance write failed: %s", exc)


def _count_entries(data: bytes) -> int:
    return sum(
        1 for line in data.decode("utf-8", errors="replace").splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def _fetch(url: str, http_fetch=None) -> bytes:
    if http_fetch is not None:
        return http_fetch(url)
    import urllib.request

    req = urllib.request.Request(url, headers={"User-Agent": "0xDATE/0.4"})
    with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310
        return resp.read()