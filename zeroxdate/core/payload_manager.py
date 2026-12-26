"""Payload sourcing for injection-point discovery (v0.4).

Sources, in priority order:
  1. The operator's payload folder (default: auto-detected
     ``~/Desktop/PayloadsAllTheThings``; configurable via ``payload_dir``).
     PATT stores payloads in markdown catalogs and ``Intruder(s)`` lists;
     we extract single-line candidates and hard-filter them (below).
  2. Bundled safe detection canaries (always available; the fallback and
     the primary detector for deterministic markers).

SAFETY (non-negotiable, from the 0xDATE spec):
  - Detection-only. Payloads are single-request probes (error markers,
    unique canary tokens, harmless echoes). We never load or send
    weaponized / exploitation / evasion payloads:
      * only known probe categories are mapped (sqli, nosql, xss, cmd,
        lfi, ssti, open_redirect, crlf); every other PATT directory is
        ignored outright (no Web-Shells, DoS, CVE exploits, brute force,
        privilege escalation, RCE weaponization, ...)
      * filenames/topics about WAF / filter / CSP bypass, evasion,
        obfuscation or encoding transformations are excluded (xss family)
      * a destructive/weaponized token blocklist drops dangerous lines
        (data modification, time-based DoS, file writes, OS shells,
        reverse connections, template-escalation dunder chains, ...)
      * multi-line, binary, oversized, placeholder-only or non-printable
        candidates are dropped
  - The blocklist is defense-in-depth, not a guarantee: 0xDATE probes are
    detection probes only, and every probe still goes through the scoped,
    rate-limited, budgeted HTTP client.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from zeroxdate.logger import get_logger

log = get_logger("payloads")

# PATT top-level directory -> internal probe category. Anything not listed
# here is ignored (see SAFETY above).
PATT_CATEGORY_MAP: dict[str, str] = {
    "sql injection": "sqli",
    "nosql injection": "nosql",
    "xss injection": "xss",
    "command injection": "cmd",
    "directory traversal": "lfi",
    "file inclusion": "lfi",
    "server side template injection": "ssti",
    "open redirect": "open_redirect",
    "crlf injection": "crlf",
    "http header injection": "crlf",
}

# File/dir name tokens excluded for EVERY category (weaponized material).
DANGEROUS_NAME_TOKENS = (
    "web shell", "webshell", "backdoor", "ransom", "antivirus", "brute",
    "dos", "reverse shell", "malware",
)

# Evasion/bypass tokens - applied to the xss family only (SQLi "auth
# bypass" style inert probes are legitimate detection payloads; XSS bypass
# material is evasion, which the spec forbids).
EVASION_NAME_TOKENS = (
    "bypass", "waf", "evade", "evasion", "polyglot", "csp", "obfuscat",
    "encoding transformation", "sanitize", "xss protector",
)

# Categories where the evasion filename exclusion applies.
EVASION_FILTERED_CATEGORIES = frozenset({"xss"})

# Destructive / weaponized token blocklist (case-insensitive). Defense in
# depth: probes are detection-only, but a payload matching any of these is
# never loaded even if it sits in an included category.
DESTRUCTIVE_RE = re.compile(
    r"""(?ix)(
        drop\s+table | delete\s+from | truncate\s+table | insert\s+into |
        update\s+\w+\s+set | into\s+outfile | into\s+dumpfile | load_file |
        xp_cmdshell | xp_regwrite | sp_oacreate | sp_makecab | sp_sendmail |
        waitfor\s+delay | sleep\s*\( | benchmark\s*\( | pg_sleep |
        dbms_pipe | dbms_lock | utl_http | utl_inaddr | httpuritype |
        extractvalue | updatexml |
        rm\s+-(r|f|rf|fr) | mkfifo | /dev/tcp | /dev/udp | /dev/null\s*[&|>]?\s*(ba)?sh |
        bash\s+-i | sh\s+-i | nc\s+-e | ncat | netcat |
        powershell | pwsh | certutil | msfvenom | metasploit | meterpreter |
        wget\s | curl\s[^|]*\|\s*(ba)?sh | curl\s.*-o\s |
        \|\s*(ba)?sh\b | \|\s*python | \|\s*perl | \|\s*node |
        base64\s+(-d|--decode) |
        eval\s*\( | assert\s*\( | exec\s*\( | system\s*\( | passthru |
        shell_exec | popen | proc_open | pcntl_exec | expect\s |
        perl\s+-e | python\s+-c | ruby\s+-e | node\s+-e | php\s+-r |
        os\.popen | subprocess | __class__ | __subclasses__ | __globals__ |
        __builtins__ | __mro__ | __bases__ | __init__ \| |
        file_get_contents | phpinfo | highlight_file | show_source |
        etc/shadow | %00 | log\s+into\s+outfile |
        chmod | chown | crontab | /etc/init | systemctl | schtasks |
        reg\s+add | net\s+user | net\s+localgroup | vssadmin | wmic |
        taskkill | pkill | kill\s+-9 | shutdown | reboot | mkfs | fdisk |
        dd\s+if= | >\s*/dev/ | \bid\s*>\s*/ | reverse\s+shell
    )"""
)

# Placeholder substitution for PATT templates like ../{FILE} or |{CMD}.
PLACEHOLDER_MAP: dict[str, str] = {
    "{FILE}": "etc/passwd",
    "{FILE_NAME}": "etc/passwd",
    "{FILENAME}": "etc/passwd",
    "{PATH}": "etc/passwd",
    "{DIR}": "etc",
    "{DIRECTORY}": "etc",
    "{CMD}": "id",
    "{COMMAND}": "id",
    "{USER}": "user",
    "{USERNAME}": "user",
    "{URL}": "http://127.0.0.1",
    "{TARGET}": "127.0.0.1",
    "{IP}": "127.0.0.1",
    "{HOST}": "127.0.0.1",
    "{DOMAIN}": "example.invalid",
    "{PORT}": "80",
    "{X}": "1",
    "{Y}": "2",
    "{Z}": "3",
    "{NUM}": "1",
    "{N}": "1",
    "{RAND}": "1",
    "{RANDOM}": "1",
    "{STRING}": "abc",
    "{PAYLOAD}": "abc",
    "{VALUE}": "1",
    "{PARAM}": "id",
}

UNRESOLVED_PLACEHOLDER_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")

MAX_PAYLOAD_LEN = 300
MIN_PAYLOAD_LEN = 1  # single-char probes are legitimate (', ", |, `, ;)
MAX_LINES_PER_FILE = 4000
MAX_FILES_PER_CATEGORY = 60

# Category-specific contamination filters: payloads from one category that
# clearly belong to another (or to evasion) are dropped.
_CATEGORY_DROP_RE: dict[str, re.Pattern] = {
    "sqli": re.compile(r"(?i)(<script|onerror\s*=|onload\s*=)"),
    "nosql": re.compile(r"(?i)(<script|onerror\s*=|onload\s*=)"),
    "lfi": re.compile(r"(?i)(<script|onerror\s*=|https?://|\.\./\.\./\.\./proc/self)"),
    "ssti": re.compile(r"(?i)(<script|onerror\s*=)"),
    "cmd": re.compile(r"(?i)(<script|onerror\s*=|onload\s*=)"),
    "open_redirect": re.compile(r"(?i)(<script|onerror\s*=|onload\s*=|\.\./)"),
    "crlf": re.compile(r"(?i)(<script|onerror\s*=)"),
}


@dataclass
class Payload:
    value: str
    category: str
    source: str  # "builtin" or "patt:<relative path>"
    note: str = ""


@dataclass
class PayloadIndex:
    """Per-category payload lists with provenance."""

    by_category: dict[str, list[Payload]] = field(default_factory=dict)
    patt_root: Optional[Path] = None
    patt_files_read: int = 0
    patt_candidates_raw: int = 0
    patt_candidates_kept: int = 0

    def stats(self) -> dict:
        return {
            "patt_root": str(self.patt_root) if self.patt_root else "",
            "patt_files_read": self.patt_files_read,
            "patt_candidates_raw": self.patt_candidates_raw,
            "patt_candidates_kept": self.patt_candidates_kept,
            "categories": {c: len(v) for c, v in sorted(self.by_category.items())},
        }


class PayloadManager:
    """Loads detection-only payloads from the operator's payload folder.

    ``payload_dir`` defaults to auto-detection (~/Desktop/PayloadsAllTheThings).
    Missing/empty folders are fine: built-in canaries always remain available.
    """

    def __init__(self, payload_dir: str | Path | None = None,
                 *, max_per_category: int = 12):
        self.payload_dir = self._resolve_dir(payload_dir)
        self.max_per_category = max(1, int(max_per_category))
        self._index: Optional[PayloadIndex] = None

    @staticmethod
    def _resolve_dir(payload_dir: str | Path | None) -> Optional[Path]:
        if payload_dir:
            p = Path(str(payload_dir)).expanduser()
            return p if p.is_dir() else None
        for candidate in (
            Path.home() / "Desktop" / "PayloadsAllTheThings",
            Path.home() / "Desktop" / "payload",
            Path.home() / "PayloadsAllTheThings",
        ):
            if candidate.is_dir():
                return candidate
        return None

    # -- public API ---------------------------------------------------------------

    def build(self) -> PayloadIndex:
        """(Re)build the payload index. Cheap enough to call once per scan."""
        index = PayloadIndex(patt_root=self.payload_dir)
        if self.payload_dir is not None:
            self._scan_patt(index)
        self._index = index
        log.info("payload index built: %s", index.stats())
        return index

    def payloads_for(self, category: str, index: Optional[PayloadIndex] = None,
                     *, limit: int = 4) -> list[Payload]:
        """Up to ``limit`` PATT-sourced payloads for a category (may be empty)."""
        idx = index or self._index
        if idx is None:
            idx = self.build()
        return list(idx.by_category.get(category, []))[:limit]

    # -- PATT extraction ----------------------------------------------------------

    def _scan_patt(self, index: PayloadIndex) -> None:
        assert self.payload_dir is not None
        root = self.payload_dir
        for top in sorted(p for p in root.iterdir() if p.is_dir()):
            cat = PATT_CATEGORY_MAP.get(top.name.strip().lower())
            if not cat:
                continue  # unknown category -> never loaded (safety)
            files = self._category_files(top, cat)
            seen: set[str] = set()
            for f in files[:MAX_FILES_PER_CATEGORY]:
                bucket = index.by_category.setdefault(cat, [])
                if len(bucket) >= self.max_per_category:
                    break  # category total cap (shared across source dirs)
                for cand in self._candidates_from_file(f, cat, root):
                    index.patt_candidates_raw += 1
                    value = self._sanitize(cand, cat)
                    if value is None or value in seen:
                        continue
                    seen.add(value)
                    bucket.append(
                        Payload(value=value, category=cat,
                                source=f"patt:{f.relative_to(root)}"))
                    index.patt_candidates_kept += 1
                    if len(bucket) >= self.max_per_category:
                        break
            if cat in index.by_category:
                log.debug("payloads[%s]: %d from %s", cat, len(index.by_category[cat]), top.name)

    @staticmethod
    def _category_files(top: Path, cat: str) -> list[Path]:
        """Intruder lists first (highest signal), then markdown catalogs."""
        intruder: list[Path] = []
        markdown: list[Path] = []
        evasion_tokens = EVASION_NAME_TOKENS if cat in EVASION_FILTERED_CATEGORIES else ()
        for p in sorted(top.rglob("*")):
            if not p.is_file():
                continue
            if p.suffix.lower() not in (".txt", ".list", ".md", ""):
                continue
            parts_lower = [q.lower() for q in p.parts]
            name_scope = (p.name.lower(),) + tuple(parts_lower[-2:])
            if any(tok in part for part in name_scope for tok in DANGEROUS_NAME_TOKENS):
                continue  # weaponized material - never loaded
            if any(tok in part for part in name_scope for tok in evasion_tokens):
                continue  # evasion/bypass material - spec-forbidden
            if "intruder" in parts_lower or "intruders" in parts_lower:
                intruder.append(p)
            elif p.suffix.lower() in (".md", ".txt", ".list", ""):
                markdown.append(p)
        return intruder + markdown

    @staticmethod
    def _candidates_from_file(path: Path, cat: str, root: Path) -> Iterable[str]:
        """Yield raw single-line candidates from an Intruder list or md fences."""
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        lines = text.splitlines()[:MAX_LINES_PER_FILE]
        if path.suffix.lower() in (".txt", ".list", "") or "intruder" in str(path).lower():
            # Raw payload list: every line is a candidate.
            for line in lines:
                stripped = line.strip()
                if stripped:
                    yield stripped
            return
        # Markdown: extract fenced code blocks and list-item inline code.
        in_fence = False
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence and stripped:
                yield stripped
                continue
            m = re.match(r"^(?:[-*]|\d+\.)\s+`([^`]{2,%d})`" % MAX_PAYLOAD_LEN, stripped)
            if m:
                yield m.group(1).strip()

    def _sanitize(self, raw: str, cat: str) -> Optional[str]:
        """Filter one raw candidate. Returns the safe payload or None."""
        # NOTE: no quote/backtick stripping - in raw Intruder lists the
        # wrapping characters ARE the payload (e.g. `cmd substitution`).
        value = html.unescape(raw).strip()
        if not (MIN_PAYLOAD_LEN <= len(value) <= MAX_PAYLOAD_LEN):
            return None
        if any(ch in value for ch in "\r\n\x00"):
            return None
        if not all(32 <= ord(c) < 127 or c == "\t" for c in value):
            return None  # non-printable / binary
        for k, v in PLACEHOLDER_MAP.items():
            value = value.replace(k, v)
        if UNRESOLVED_PLACEHOLDER_RE.search(value):
            return None  # template we cannot resolve safely
        if DESTRUCTIVE_RE.search(value):
            return None
        drop_re = _CATEGORY_DROP_RE.get(cat)
        if drop_re is not None and drop_re.search(value):
            return None
        if cat == "open_redirect" and not re.search(r"(?i)(//|https?:|\\/|\\\\)", value):
            return None  # redirect probes must carry a URL-ish shape
        return value