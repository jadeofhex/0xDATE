"""Payload-driven injection-point discovery (v0.4).

For every discovered endpoint parameter this module:
  1. maps the parameter name to likely injection categories (sqli, xss,
     ssti, lfi, cmd, nosql, open_redirect, crlf),
  2. sends a small number of DETECTION-ONLY probes per category:
       - built-in unique canaries (deterministic markers: SQL error
         strings, reflected unencoded markup, 7*7 evaluation, root:x:,
         harmless ``echo`` canaries, Location/Header canaries), then
       - filtered payloads from the operator's payload folder
         (PayloadManager - PATT-style catalogs),
  3. diffs each probe response against the endpoint baseline and records
       a rich LEAD finding (what / where / how to access / exploitation
       potential) with request-response evidence.

Safety envelope (spec-mandated, enforced here):
  - single-request, non-destructive detection probes only; no time-based,
    no write/modify payloads, no OOB callbacks, no evasion material
    (PayloadManager filters weaponized content before it is ever loaded);
  - every request goes through ScopedHTTPClient -> scope + rate + budget;
  - global probe budget and per-endpoint caps bound the request volume;
  - findings are always LEADs; a human confirms before anything is
    promoted or acted upon.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from zeroxdate.core.http_client import BudgetExceeded, HTTPResult, ScopedHTTPClient
from zeroxdate.core.payload_manager import Payload, PayloadIndex
from zeroxdate.core.scope_manager import ScopeViolation
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    Confidence, Endpoint, Finding, FindingStatus, Severity, SourceTool,
)

log = get_logger("injection")

# ---------------------------------------------------------------------------
# Built-in detection probes (always available; deterministic detectors).
# Canary tokens are per-scan random and category-specific so detectors never
# confuse categories (e.g. an XSS reflection is not a command-output hit).
# ---------------------------------------------------------------------------

BUILTIN_PROBES: dict[str, list[str]] = {
    # inert SQL syntax characters: they trigger DB error messages on
    # vulnerable parameters without altering query semantics destructively
    "sqli": ["'", '"', "''", "'", "\\", "';", "')", "'--", "\"--"],
    # harmless script markers; detector requires RAW (unencoded) reflection
    "xss": ["<script>var {TOK}='{TOK}';</script>", "'><b>{TOK}</b>", "\"};</script><script>var {TOK}='{TOK}';</script>\""],
    # arithmetic canaries: 49 / 77 must appear (and not be in baseline)
    "ssti": ["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{{7*'7'}}"],
    # read-only local file markers
    "lfi": ["../../../../etc/passwd", "....//....//....//etc/passwd",
            "..%2f..%2f..%2fetc%2fpasswd", "/etc/passwd",
            "..\\..\\..\\windows\\win.ini", "....\\\\....\\\\....\\\\windows\\\\win.ini"],
    # harmless echo canaries (command output = bare token, no markup)
    "cmd": ["|echo {TOK}", ";echo {TOK}", "`echo {TOK}`", "$(echo {TOK})",
            "&&echo {TOK}", "%0aecho {TOK}"],
    # canary hosts that must never resolve; detector watches Location
    "open_redirect": ["//{TOK}.invalid", "https://{TOK}.invalid", "/\\{TOK}.invalid"],
    # header-injection canaries (raw CRLF is URL-encoded by the builder)
    "crlf": ["%0d%0aX-{TOK}: 1", "%0a%0dX-{TOK}: 1", "%0d%0a%0d%0aX-{TOK}: 1"],
    # operator-injection shapes for JSON/query-object backends
    "nosql": ['{"$ne": "x"}', '{"$gt": ""}', "[$ne] 1", '{"$where": "1==1"}'],
}

# Parameter-name -> category heuristics (ordered; a param may match several).
PARAM_CATEGORY_PATTERNS: dict[str, re.Pattern] = {
    "sqli": re.compile(
        r"(?i)(^id$|_id$|id_|cat|categ|item|prod|order|sort|filter|search|^q$|^s$"
        r"|query|keyword|type|genre|year|week|month|day|page|^p$|num|^n$|limit"
        r"|offset|start|date|time|user|name|email|title|text|txt|content|body"
        r"|comment|msg|message|status|tag|lang|language|dir$|direction|ref$"
        r"|view|key$|val$|value|amount|price|cost|total|qty|count|level|role"
        r"|admin|flag|debug|test|group|branch|repo|version|ver$|code|sku)"),
    "xss": re.compile(
        r"(?i)(search|^q$|^s$|query|keyword|name|title|subject|comment|msg"
        r"|message|text|body|content|input|data|tag|email|user|username"
        r"|note|desc|description|label|field|param|txt|greeting|welcome"
        r"|bio|profile|address|city|location|search_term|term|keyword$)"),
    "lfi": re.compile(
        r"(?i)(file|path|folder|dir$|directory|^pg$|style|php_path|document"
        r"|root$|include|locate|location|action$|board|opens|doc$|download"
        r"|filename|filepath|src$|source|site$|page$|load|read|fetch|template"
        r"|tpl$|view$|theme|skin|module|conf|config|ini|lang|language)"),
    "ssti": re.compile(
        r"(?i)(template|tpl$|render|view$|page$|include|file$|filename|name$"
        r"|email|subject|content|body|msg|message|text|title|greet|welcome"
        r"|hello|nick|user$|username|comment|description|label|value$)"),
    "cmd": re.compile(
        r"(?i)(cmd|exec|command|execute|run$|ping|host$|hostname|^ip$|site$"
        r"|domain|nslookup|lookup|resolve|do$|proc|process|shell|eval|query"
        r"|func|function|target$|server$|addr|address)"),
    "nosql": re.compile(
        r"(?i)(user|username|email|pass|password|login|auth|token|session"
        r"|^id$|_id$|filter|query|^q$|search|\$|mongo|doc|document|obj)"),
    "open_redirect": re.compile(
        r"(?i)(url|uri$|redirect|redirect_uri|redirect_url|next|target|dest"
        r"|destination|return|returnto|return_to|goto|continue|window|rurl"
        r"|^u$|link|callback|out$|view$|ref$|navigation|nav$|forward|login_url"
        r"|next_url|nexturl|image_url|img$|src$)"),
    "crlf": re.compile(
        r"(?i)(header|redirect|url|next|target|email|^to$|subject|body|param"
        r"|data|value|^id$|user|name|path|file|location|set-cookie|cookie)"),
}

# Category probe order (most deterministic/valuable first).
CATEGORY_ORDER = ("sqli", "xss", "lfi", "ssti", "cmd", "nosql", "open_redirect", "crlf")

CATEGORY_LABELS = {
    "sqli": "SQL injection",
    "xss": "cross-site scripting",
    "ssti": "server-side template injection",
    "lfi": "local file disclosure / traversal",
    "cmd": "OS command injection",
    "nosql": "NoSQL operator injection",
    "open_redirect": "open redirect",
    "crlf": "CRLF / header injection",
}

SQL_ERROR_RE = re.compile(
    r"(?i)(sql syntax|mysql_(?:fetch|result|num|free|connect|error|close)"
    r"|ora-\d{4,5}|post(?:gre)?sql query|sqlite3::|unclosed quotation"
    r"|unterminated quotation|quoted string not|odbc sql server|sqlserver"
    r"|pdo(?:statement|sqlite|exception)|mysqli|sqlstate|syntax error has"
    r"|warning: mysqli|hibernate\.exception|spring jdbc|badsqlgrammarexception"
    r"|sqlexception|sql.*error.*near|you have an error in your sql syntax"
    r"|microsoft ole db provider|postgresql.*error|psqlexception)"
)

MONGO_ERROR_RE = re.compile(
    r"(?i)(mongo(?:error|db).*(?:error|exception)|bsonerror|casterrorto"
    r"|mongoerror|notok\$|operationfailed)"
)

LFI_MARKERS = ("root:x:", "root:*:", "[extensions]", "[fonts]", "[mail list]")

# Characters percent-encoded before insertion so the payload survives URL
# parsing byte-faithfully while existing %XX sequences are preserved.
_ENCODE_CHARS = {
    "&": "%26", "+": "%2B", "#": "%23", " ": "%20", "\t": "%09",
    "<": "%3C", ">": "%3E", '"': "%22", "`": "%60", "|": "%7C",
    ";": "%3B", "'": "%27", "\\": "%5C", "{": "%7B", "}": "%7D",
    "^": "%5E", "[": "%5B", "]": "%5D",
}


_HEXCHARS = set("0123456789abcdefABCDEF")


def encode_payload(payload: str) -> str:
    """Percent-encode unsafe query characters, preserving existing %XX."""
    out: list[str] = []
    i = 0
    n = len(payload)
    while i < n:
        c = payload[i]
        if (c == "%" and i + 3 <= n
                and payload[i + 1] in _HEXCHARS and payload[i + 2] in _HEXCHARS):
            out.append(payload[i:i + 3])  # preserve an existing %XX sequence
            i += 3
            continue
        out.append(_ENCODE_CHARS.get(c, c))
        i += 1
    return "".join(out)


def build_probe_url(base_url: str, param: str, encoded_payload: str) -> str:
    """Replace (or append) one query parameter, keeping the rest intact."""
    parts = urlsplit(base_url)
    existing = parse_qsl(parts.query, keep_blank_values=True)
    out: list[str] = []
    replaced = False
    for k, v in existing:
        if k == param and not replaced:
            out.append(f"{k}={encoded_payload}")
            replaced = True
        else:
            out.append(f"{k}={quote(v, safe='')}")
    if not replaced:
        out.append(f"{param}={encoded_payload}")
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       "&".join(out), parts.fragment))


@dataclass
class ProbeHit:
    """One detector hit, ready to become a finding + evidence."""

    finding: Finding
    evidence_text: str
    category: str
    param: str
    payload: str
    payload_source: str
    probe_url: str
    detector: str


@dataclass
class _Baseline:
    status: Optional[int]
    length: int
    text: str
    headers: dict = field(default_factory=dict)
    url: str = ""


class InjectionProber:
    """Detection-only parameter probing. Stateless apart from the token/budget."""

    def __init__(self, index: Optional[PayloadIndex], *,
                 probes_per_param: int = 6,
                 budget: int = 300,
                 max_endpoints: int = 25,
                 patt_per_category: int = 2):
        self.index = index
        self.probes_per_param = max(2, int(probes_per_param))
        self.budget = max(1, int(budget))
        self.max_endpoints = max(1, int(max_endpoints))
        self.patt_per_category = max(0, int(patt_per_category))
        self.requests_used = 0
        self.hits: list[ProbeHit] = []
        self._tokens: dict[str, str] = {}

    # -- tokens ------------------------------------------------------------------

    def token(self, cat: str) -> str:
        if cat not in self._tokens:
            self._tokens[cat] = f"0D{cat[:3].upper()}{secrets.token_hex(3).upper()}"
        return self._tokens[cat]

    # -- payload assembly ----------------------------------------------------------

    # Categories whose detectors rely on the unique per-scan canary token
    # (reflection/header/output based). Folder payloads carry no token, so
    # they could never be detected reliably -> built-in canaries only.
    BUILTIN_ONLY_CATEGORIES = frozenset({"xss", "cmd", "crlf"})

    def probes_for(self, cat: str) -> list[Payload]:
        """Built-in canaries first, then filtered folder payloads (when the
        detector is marker-based and can evaluate arbitrary payloads)."""
        tok = self.token(cat)
        out: list[Payload] = []
        for tmpl in BUILTIN_PROBES.get(cat, ()):
            out.append(Payload(value=tmpl.replace("{TOK}", tok), category=cat,
                               source="builtin:canary"))
        if self.index is not None and cat not in self.BUILTIN_ONLY_CATEGORIES:
            out.extend(self.index.by_category.get(cat, [])[: self.patt_per_category])
        return out

    # -- parameter categorization ----------------------------------------------------

    @staticmethod
    def categorize_param(name: str) -> list[str]:
        cats = [c for c in CATEGORY_ORDER
                if PARAM_CATEGORY_PATTERNS[c].search(name)]
        return cats or ["sqli"]  # default: SQLi probe is the safest baseline

    # -- endpoint probing ---------------------------------------------------------------

    async def probe_endpoint(self, http: ScopedHTTPClient,
                             ep: Endpoint) -> list[ProbeHit]:
        """Probe one endpoint's query parameters. Never raises for probe
        failures; returns hits (may be empty). Stops on budget/scope limits."""
        params = dict(ep.params or {})
        # Also harvest query params present in the URL but not in ep.params.
        q = urlsplit(ep.url).query
        if q:
            for k, v in parse_qsl(q, keep_blank_values=True):
                params.setdefault(k, v)
        if not params:
            return []

        try:
            baseline_res = await http.request("GET", ep.url, follow_redirects=False)
        except (BudgetExceeded, ScopeViolation):
            raise  # safety/budget events propagate; the base engine halts
        except Exception as exc:  # noqa: BLE001 - transient errors only
            log.debug("baseline failed for %s: %s", ep.url, exc)
            return []
        self.requests_used += 1
        if baseline_res.error:
            return []
        baseline = _Baseline(
            status=baseline_res.status,
            length=len(baseline_res.body or b""),
            text=_decode(baseline_res.body),
            headers=baseline_res.headers or {},
            url=ep.url,
        )

        hits: list[ProbeHit] = []
        seen: set[tuple[str, str]] = set()  # (param, category) - one finding each
        for pname, _pval in sorted(params.items()):
            if self.requests_used >= self.budget:
                return hits
            cats = self.categorize_param(pname)
            per_cat = max(2, self.probes_per_param // max(1, len(cats)))
            for cat in cats:
                if self.requests_used >= self.budget:
                    return hits
                if (pname, cat) in seen:
                    continue
                seen.add((pname, cat))
                probes = self.probes_for(cat)[: min(per_cat, 5)]
                for payload in probes:
                    if self.requests_used >= self.budget:
                        return hits
                    hit = await self._probe_one(
                        http, ep, baseline, pname, cat, payload)
                    if hit is not None:
                        hits.append(hit)
                        self.hits.append(hit)
        return hits

    async def _probe_one(self, http: ScopedHTTPClient, ep: Endpoint,
                         baseline: _Baseline, pname: str, cat: str,
                         payload: Payload) -> Optional[ProbeHit]:
        encoded = encode_payload(payload.value)
        probe_url = build_probe_url(ep.url, pname, encoded)
        try:
            res = await http.request("GET", probe_url, follow_redirects=False)
        except (BudgetExceeded, ScopeViolation):
            raise  # safety/budget events propagate; the base engine halts
        except Exception as exc:  # noqa: BLE001 - transient errors only
            log.debug("probe failed %s: %s", probe_url, exc)
            return None
        self.requests_used += 1
        if res.error:
            return None

        detector = self._detect(cat, baseline, res, payload, probe_url)
        if detector is None:
            return None
        desc, confidence, severity = detector
        tok = self.token(cat)
        label = CATEGORY_LABELS.get(cat, cat)
        host = urlsplit(ep.url).hostname or ""
        path = urlsplit(ep.url).path or "/"

        finding = Finding(
            title=f"Potential {label} - parameter '{pname}' at {path}",
            category=f"injection_probe_{cat}",
            severity=severity,
            confidence=confidence,
            status=FindingStatus.LEAD,  # probes are indicators; human confirms
            asset=host,
            endpoint=ep.url,
            location=(f"{ep.url} -> query parameter '{pname}'"
                      + (f" (payload source: {payload.source})"
                         if not payload.source.startswith("builtin") else "")),
            access_method=(f"curl -s '{probe_url}'  "
                           f"# replace value of '{pname}' with the detection payload"),
            description=(f"A {label} detection probe against parameter '{pname}' produced "
                         f"a response materially different from the baseline. "
                         f"Marker: {desc}"),
            technical_details=(
                f"payload:    {payload.value!r}\n"
                f"payload source: {payload.source}\n"
                f"detector:   {desc}\n"
                f"baseline:   status={baseline.status} length={baseline.length}\n"
                f"probe:      status={res.status} length={len(res.body or b'')}\n"
                f"probe url:  {probe_url}\n"
                f"canary:     {tok}"
            ),
            repro_steps=[
                f"Baseline: curl -s -i '{ep.url}'  (record status + body)",
                f"Probe:    curl -s -i '{probe_url}'",
                "Diff the two responses; the marker described above is the indicator.",
                f"Manually confirm the {label} context before reporting - "
                "0xDATE probes are detection-only and this is a LEAD.",
            ],
            expected_behavior=(
                "Input is treated as data: no error markers, no evaluation, "
                "no unencoded reflection, no filesystem/OS side effects."),
            observed_behavior=desc,
            source_tool=SourceTool.BUILT_IN,
        )
        evidence_text = (
            f"=== injection probe ({cat}) ===\n"
            f"endpoint:   {ep.url}\n"
            f"parameter:  {pname}\n"
            f"payload:    {payload.value}\n"
            f"encoded:    {encoded}\n"
            f"source:     {payload.source}\n"
            f"probe url:  {probe_url}\n"
            f"baseline:   status={baseline.status} length={baseline.length}\n"
            f"probe:      status={res.status} length={len(res.body or b'')}\n"
            f"detector:   {desc}\n"
            f"--- probe response headers (first 15) ---\n"
            + "\n".join(f"{k}: {v}" for k, v in list((res.headers or {}).items())[:15])
            + "\n--- probe response body excerpt (<=2000 chars) ---\n"
            + _decode(res.body)[:2000]
            + "\n--- baseline body excerpt (<=500 chars) ---\n"
            + baseline.text[:500]
        )
        return ProbeHit(finding=finding, evidence_text=evidence_text,
                        category=cat, param=pname, payload=payload.value,
                        payload_source=payload.source, probe_url=probe_url,
                        detector=desc)

    # -- detectors ---------------------------------------------------------------------

    def _detect(self, cat: str, base: _Baseline, res: HTTPResult,
                payload: Payload, probe_url: str):
        """Return (description, confidence, severity) on a hit, else None."""
        text = _decode(res.body)
        tok = self.token(cat)

        if cat == "sqli":
            m = SQL_ERROR_RE.search(text)
            if m:
                return (f"SQL error marker in response: '{m.group(0)[:80]}' "
                        f"(status {res.status})", Confidence.HIGH, Severity.HIGH)
            if (base.status is not None and res.status is not None
                    and base.status < 500 and res.status >= 500
                    and abs(len(res.body or b"") - base.length) > 100):
                return (f"error-state transition: baseline {base.status} -> probe "
                        f"{res.status} with body size change", Confidence.LOW,
                        Severity.MEDIUM)
            return None

        if cat == "xss":
            raw_variants = [payload.value]
            encoded_variant = encode_payload(payload.value)
            if (tok in text and any(
                    v in text for v in raw_variants
                    if "<" in v)) or \
                    (tok in text and ("<script" in text or "<b>" in text)
                     and "&lt;" not in text[max(0, text.find(tok) - 60):
                                            text.find(tok) + 60]):
                return (f"canary '{tok}' reflected UNENCODED into the response "
                        f"(markup characters preserved)", Confidence.HIGH,
                        Severity.MEDIUM)
            if encoded_variant and encoded_variant in text:
                return (f"encoded payload reflected verbatim (context may re-decode)",
                        Confidence.LOW, Severity.MEDIUM)
            return None

        if cat == "ssti":
            if payload.value in ("{{7*'7'}}",):
                marker, why = "77", "string-concatenation evaluation result"
            else:
                marker, why = "49", "7*7 evaluation result"
            if marker in text and marker not in base.text:
                return (f"template evaluation artifact '{marker}' present "
                        f"({why}); absent from baseline", Confidence.MEDIUM,
                        Severity.MEDIUM)
            return None

        if cat == "lfi":
            for marker in LFI_MARKERS:
                if marker in text and marker not in base.text:
                    return (f"local file marker '{marker}' present in response; "
                            f"absent from baseline", Confidence.HIGH,
                            Severity.HIGH)
            return None

        if cat == "cmd":
            # Command OUTPUT is the bare token; the reflected input always
            # contains 'echo <token>' adjacent to the metacharacter.
            if (tok in text and tok not in base.text
                    and f"echo {tok}" not in text
                    and f"echo%20{tok}" not in text
                    and f"echo%2520{tok}" not in text):
                return (f"command-output canary '{tok}' appears as standalone "
                        f"output (not reflected input)", Confidence.HIGH,
                        Severity.HIGH)
            return None

        if cat == "nosql":
            if MONGO_ERROR_RE.search(text):
                m = MONGO_ERROR_RE.search(text)
                return (f"NoSQL/database error marker: '{m.group(0)[:60]}'",
                        Confidence.MEDIUM, Severity.MEDIUM)
            if (base.status in (401, 403) and res.status == 200
                    and len(res.body or b"") > base.length + 50):
                return ("auth-gated response opened by operator-injection shape "
                        "(status + body-size change)", Confidence.LOW,
                        Severity.MEDIUM)
            return None

        if cat == "open_redirect":
            loc = (res.headers or {}).get("location", "")
            meta = (re.search(r"(?i)url=([^\"'>\s]+)", text[:2000])
                    if res.status is not None and 200 <= res.status < 400 else None)
            if tok in loc:
                return (f"redirect Location contains canary host '{tok}.invalid': "
                        f"'{loc[:120]}'", Confidence.HIGH, Severity.MEDIUM)
            if meta and tok in meta.group(1):
                return (f"meta-refresh target contains canary host '{tok}.invalid'",
                        Confidence.MEDIUM, Severity.MEDIUM)
            # Folder payloads carry real hosts: a Location reflecting the
            # payload's own host is an open-redirect indicator too.
            phost = _payload_host(payload.value)
            if phost and phost in loc and phost not in base.url:
                return (f"redirect Location reflects payload host '{phost}': "
                        f"'{loc[:120]}'", Confidence.MEDIUM, Severity.MEDIUM)
            return None

        if cat == "crlf":
            tl = tok.lower()
            for k, v in (res.headers or {}).items():
                if tl in str(k).lower() or tl in str(v).lower():
                    return (f"injected response header containing canary "
                            f"'{tok}': '{k}: {str(v)[:60]}'", Confidence.HIGH,
                            Severity.MEDIUM)
            if f"X-{tok}:" in text:
                return (f"canary header 'X-{tok}:' reflected into the body "
                        f"(response splitting)", Confidence.MEDIUM,
                        Severity.MEDIUM)
            return None

        return None

    # -- candidate selection -----------------------------------------------------------

    @staticmethod
    def candidate_endpoints(endpoints: list[Endpoint],
                            max_endpoints: int) -> list[Endpoint]:
        """GET endpoints with parameters, stable priority order."""
        out: list[Endpoint] = []
        for ep in endpoints:
            if ep.method != "GET":
                continue
            if ep.status in (404, 405, 400):
                continue
            if not (ep.params or urlsplit(ep.url).query):
                continue
            out.append(ep)
        out.sort(key=lambda e: -e.priority)
        return out[:max_endpoints]


def _decode(body: Optional[bytes]) -> str:
    if not body:
        return ""
    return body.decode("utf-8", errors="replace")


_REDIRECT_HOST_RE = re.compile(r"(?i)(?:https?:)?//([a-z0-9._-]+\.[a-z]{2,})")


def _payload_host(payload: str) -> str:
    """Extract the hostname a redirect-style payload points at (if any)."""
    m = _REDIRECT_HOST_RE.search(payload)
    return m.group(1).lower() if m else ""