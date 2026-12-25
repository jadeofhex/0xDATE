"""Pure-Python JavaScript static analysis.

This is the always-available baseline extractor (no external tools required).
When jsluice/gitleaks/retire are installed they run IN ADDITION and their
results are merged - never instead - so analysis depth improves with tooling
without ever depending on it.

Everything extracted here is a LEAD: endpoints, params, secrets, dependencies,
source/sink observations. None of it is a confirmed vulnerability.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Optional
from urllib.parse import urlsplit, urljoin

from zeroxdate.models import (
    Confidence,
    DependencyLead,
    JSAnalysis,
    SecretLead,
    SourceSinkObservation,
    SourceTool,
)

# ---------------------------------------------------------------------------
# Entropy
# ---------------------------------------------------------------------------


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ---------------------------------------------------------------------------
# Endpoint / URL extraction
# ---------------------------------------------------------------------------

# fetch("/api/x"), axios.get('/api/x'), xhr.open("GET", "/api/x"), url: "/api/x"
_JS_CALL_URL_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|delete|patch|head|options)|\$\.ajax|\.open|request|get|post|put|delete|patch)\s*\(
        \s*['"`](/[^'"`\s]{1,300}|https?://[^'"`\s]{1,300})['"`]""",
    re.X | re.I,
)
# Object-literal style: endpoint: "/api/x", url: "/api/x", path: "/x"
_JS_PROP_URL_RE = re.compile(
    r"""(?:endpoint|url|uri|path|route|href|api_?url|base_?url|apiPath|api_?path)\s*[:=]\s*
        ['"`](/[^'"`\s]{1,300}|https?://[^'"`\s]{1,300})['"`]""",
    re.X | re.I,
)
# Bare absolute URLs anywhere (api.example.com/v1/...)
_JS_ABS_URL_RE = re.compile(r"""['"`](https?://[^'"`\s<>]{4,300})['"`]""")
# Path-like strings that look like routes: "/api/v1/users"
_JS_ROUTE_RE = re.compile(r"""['"`](/(?:api|v\d+|graphql|admin|auth|login|oauth|internal|private|manage|console|dashboard|webhooks?|callbacks?|upload|files?|download|users?|accounts?|billing|payments?|search|health|status|metrics|debug|swagger|openapi|docs)[^'"`\s]{0,250})['"`]""", re.I)

# Query parameter names in JS: params.id, data["user_id"], ?key=value literals
_JS_PARAM_RE = re.compile(r"""[?&]([a-zA-Z_][a-zA-Z0-9_\-]{0,40})=""")
_JS_QUERY_OBJ_RE = re.compile(r"""(?:params|query|searchParams|qs)\s*[\.\[]\s*['"`]?([a-zA-Z_][a-zA-Z0-9_\-]{0,40})""")

_GRAPHQL_RE = re.compile(r"""(/graphql[a-z0-9/_-]*|gql\s*`[^`]{0,200}|graphql\s*\(\s*['"`])""", re.I)
_WEBSOCKET_RE = re.compile(r"""(['"`])(wss?://[^'"`\s]{4,300})\1""", re.I)
_SOURCEMAP_RE = re.compile(r"""//[#@]\s*sourceMappingURL=(\S+)""")
_CONFIG_KEY_RE = re.compile(
    r"""(['"]?)(apiKey|api_key|API_KEY|apiSecret|api_secret|secret|token|accessToken|access_token|
        refreshToken|refresh_token|clientId|client_id|clientSecret|client_secret|privateKey|private_key|
        publicKey|public_key|authToken|auth_token|sessionKey|encryptionKey|signingKey|BASE_URL|baseUrl|
        API_URL|apiUrl|ENDPOINT|endPoint|DATABASE_URL|dbUrl|SENDGRID|MAILCHIMP|STRIPE|TWILIO|OPENAI|
        AWS_|GITHUB_|SLACK_)(['"]?)\s*[:=]\s*(['"`])([^'"`\n]{4,200})\4""",
    re.X,
)


def extract_endpoints(js_text: str, base_url: str = "") -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        value = value.strip()
        if not value or value in seen:
            return
        # Skip obvious non-routes.
        if value.startswith(("data:", "javascript:", "mailto:", "#")):
            return
        if re.search(r"\.(png|jpg|jpeg|gif|svg|ico|css|woff2?|ttf|eot|map)$", value, re.I):
            return
        seen.add(value)
        found.append(value)

    base_host = (urlsplit(base_url).hostname or "").lower() if base_url else ""

    def same_origin_or_relative(url: str) -> bool:
        if not url.startswith(("http://", "https://")):
            return True  # relative path
        if not base_host:
            return True  # no base: keep (caller scope-filters later)
        return (urlsplit(url).hostname or "").lower() == base_host

    for regex in (_JS_CALL_URL_RE, _JS_PROP_URL_RE, _JS_ROUTE_RE):
        for m in regex.finditer(js_text):
            value = m.group(1)
            if same_origin_or_relative(value):
                add(value)
    if base_url:
        for m in _JS_ABS_URL_RE.finditer(js_text):
            url = m.group(1)
            if same_origin_or_relative(url):
                add(url)
    return found


def extract_params(js_text: str) -> list[str]:
    found: set[str] = set()
    for m in _JS_PARAM_RE.finditer(js_text):
        found.add(m.group(1))
    for m in _JS_QUERY_OBJ_RE.finditer(js_text):
        found.add(m.group(1))
    return sorted(found)


def extract_graphql(js_text: str) -> list[str]:
    out: list[str] = []
    for m in _GRAPHQL_RE.finditer(js_text):
        token = m.group(0)[:200]
        if token not in out:
            out.append(token)
    return out[:50]


def extract_websockets(js_text: str) -> list[str]:
    return sorted({m.group(2) for m in _WEBSOCKET_RE.finditer(js_text)})[:50]


def extract_sourcemaps(js_text: str, base_url: str = "") -> list[str]:
    urls: list[str] = []
    for m in _SOURCEMAP_RE.finditer(js_text):
        ref = m.group(1).strip()
        if base_url:
            ref = urljoin(base_url, ref)
        if ref not in urls:
            urls.append(ref)
    return urls


def extract_config_objects(js_text: str) -> list[str]:
    """Return config key names only (never values)."""
    keys: list[str] = []
    for m in _CONFIG_KEY_RE.finditer(js_text):
        key = m.group(2)
        if key not in keys:
            keys.append(key)
    return keys[:100]


# ---------------------------------------------------------------------------
# Secret leads
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    # (kind, regex, min_entropy_of_secret_part)
    ("aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), 3.2),
    ("aws_secret_key", re.compile(r"""(?i)aws[^'"\s]{0,20}(?:secret|private)[^'"\s]{0,10}['"`]([A-Za-z0-9/+=]{40})['"`]"""), 3.8),
    ("google_api_key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), 3.5),
    ("slack_token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,70})\b"), 3.0),
    ("github_token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,250})\b"), 3.0),
    ("stripe_key", re.compile(r"\b((?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,240})\b"), 3.0),
    ("sendgrid_key", re.compile(r"\b(SG\.[0-9A-Za-z_\-]{20,70})\b"), 3.0),
    ("npm_token", re.compile(r"\b(npm_[0-9A-Za-z]{36})\b"), 3.2),
    ("twilio_key", re.compile(r"\b(SK[0-9a-fA-F]{32})\b"), 3.2),
    ("openai_key", re.compile(r"\b(sk-[A-Za-z0-9_\-]{20,200})\b"), 3.2),
    ("jwt", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,})\b"), 3.0),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), 0.0),
    ("generic_assignment", re.compile(
        r"""(?i)(?:api[_-]?key|apikey|secret|token|password|passwd|pwd|auth)[_'"]?\s*[:=]\s*
            ['"`]([A-Za-z0-9\-_ .]{8,120})['"`]"""), 2.8),
]

# Values that look like secrets but are almost always placeholders/fixtures.
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(example|test|dummy|sample|placeholder|your[-_]|xxx+|todo|changeme|none|null|"
    r"false|true|undefined|[a-z]+_[a-z]+_here|lorem|foo|bar|abc123|123456|password1?|"
    r"<[^>]+>|\{\{.*\}\}|\$\{.*\}|process\.env|import\.meta)"
)


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}****{value[-4:]}"


def extract_secrets(js_text: str, js_url: str = "", local_path: str = "",
                    tool: SourceTool = SourceTool.BUILT_IN) -> list[SecretLead]:
    from zeroxdate.models import sha256_text

    leads: list[SecretLead] = []
    seen_hashes: set[str] = set()
    lines = js_text.splitlines()

    def line_of(pos: int) -> int:
        return js_text.count("\n", 0, pos) + 1

    for kind, pattern, min_entropy in _SECRET_PATTERNS:
        for m in pattern.finditer(js_text):
            secret = m.group(1) if m.groups() else m.group(0)
            if not secret:
                continue
            if _PLACEHOLDER_RE.search(secret):
                continue
            if min_entropy and kind not in ("private_key",) and shannon_entropy(secret) < min_entropy:
                continue
            h = sha256_text(secret)
            if h in seen_hashes:
                continue
            seen_hashes.add(h)
            # Context snippet with the secret stripped.
            start = max(0, m.start() - 60)
            end = min(len(js_text), m.end() + 60)
            context = js_text[start:end].replace(secret, "[REDACTED]")
            context = re.sub(r"\s+", " ", context)[:200]
            confidence = Confidence.MEDIUM if kind not in ("generic_assignment",) else Confidence.LOW
            leads.append(SecretLead(
                kind=kind,
                file_url=js_url,
                local_path=local_path,
                line=line_of(m.start()),
                value_hash=h,
                value_redacted=_redact(secret),
                confidence=confidence,
                tool=tool,
                context=context,
            ))
    return leads[:200]


# ---------------------------------------------------------------------------
# Source/sink (DOM XSS) leads
# ---------------------------------------------------------------------------

_SINK_PATTERNS = [
    ("dom_xss_innerhtml", re.compile(r"\.innerHTML\s*(?:=|\+=)")),
    ("dom_xss_outerhtml", re.compile(r"\.outerHTML\s*(?:=|\+=)")),
    ("dom_xss_document_write", re.compile(r"document\.write(?:ln)?\s*\(")),
    ("dom_xss_jquery_html", re.compile(r"""\$\(\s*['"`][^'"`)]*['"`]\s*\)\s*\.html\s*\(""")),
    ("eval", re.compile(r"(?<!\.)\beval\s*\(")),
    ("set_timeout_string", re.compile(r"""s(?:et|a)(?:Timeout|Interval)\s*\(\s*['"`]""")),
    ("function_constructor", re.compile(r"""(?:new\s+)?Function\s*\(\s*['"`]""")),
    ("insert_adjacent_html", re.compile(r"\.insertAdjacentHTML\s*\(")),
]

_SOURCE_PATTERNS = [
    ("location_hash", re.compile(r"location\.hash")),
    ("location_search", re.compile(r"location\.search")),
    ("location_href", re.compile(r"location\.href(?!\s*=)")),
    ("document_url", re.compile(r"document\.URL")),
    ("document_referrer", re.compile(r"document\.referrer")),
    ("window_name", re.compile(r"window\.name")),
    ("url_params", re.compile(r"URLSearchParams")),
    ("query_string", re.compile(r"(?:parse|get)Query(?:String)?\s*\(")),
    ("postmessage", re.compile(r"""addEventListener\s*\(\s*['"`]message['"`]""")),
    ("form_input", re.compile(r"(?:\.value|input\[|textarea)")),
]


def extract_source_sink(js_text: str, js_url: str = "", local_path: str = "",
                        tool: SourceTool = SourceTool.BUILT_IN) -> list[SourceSinkObservation]:
    """Correlate sources and sinks within a proximity window (heuristic lead)."""
    observations: list[SourceSinkObservation] = []
    sources = []
    for name, pattern in _SOURCE_PATTERNS:
        for m in pattern.finditer(js_text):
            sources.append((name, m.start()))
    if not sources:
        return observations

    for sink_name, sink_pattern in _SINK_PATTERNS:
        for sm in sink_pattern.finditer(js_text):
            # Find nearest source within 1500 chars before the sink (taint-ish window).
            best = None
            for s_name, s_pos in sources:
                if 0 <= sm.start() - s_pos <= 1500:
                    if best is None or s_pos > best[1]:
                        best = (s_name, s_pos)
            if best is None:
                continue
            line = js_text.count("\n", 0, sm.start()) + 1
            snippet = re.sub(r"\s+", " ", js_text[max(0, sm.start() - 40): sm.end() + 80])[:200]
            observations.append(SourceSinkObservation(
                kind=sink_name,
                file_url=js_url,
                local_path=local_path,
                line=line,
                source=best[0],
                sink=sink_name,
                snippet=snippet,
                tool=tool,
            ))
            if len(observations) >= 100:
                return observations
    return observations


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------

_DEP_COMMENT_RE = re.compile(
    r"/[!*][@]?\s*(license|version|v?@license|[A-Za-z .-]*v?(\d+\.\d+[\d.]*))[^*]{0,120}\*+/",
)
_KNOWN_LIB_RE = re.compile(
    r"""(?i)(jquery|lodash|underscore|backbone|angular(?:js)?|react|vue|ember|moment|axios|
        bootstrap|handlebars|mustache|d3|three|socket\.io|firebase|stripe|sentry|
        react-dom|react-router|redux|webpack|babel|core-js|rxjs|zone\.js|
        jquery-[ui]?|tether|popper|clipboard|marked|dompurify|xss|crypto-js|
        jsencrypt|node-forge|moment-timezone|chart\.js|echarts|antd|element-ui|
        nuxt|next|svelte|solid-js|preact|qrcode|jspdf|file-saver|swiper|
        jquery\.validate|select2|datatables|fullcalendar|slick|ion\.slide)
        (?:\.js)?[^'"`\n]{0,40}?v?(\d+\.\d+(?:\.\d+)?)""",
    re.X,
)


def extract_dependencies(js_text: str, js_url: str = "", tool: SourceTool = SourceTool.BUILT_IN) -> list[DependencyLead]:
    leads: dict[str, DependencyLead] = {}
    for m in _KNOWN_LIB_RE.finditer(js_text):
        name = m.group(1).lower().strip()
        version = m.group(2)
        if not name or not version:
            continue
        key = f"{name}@{version}"
        if key in leads:
            continue
        leads[key] = DependencyLead(name=name, version=version, file_url=js_url, tool=tool)
    return list(leads.values())[:100]


# ---------------------------------------------------------------------------
# Orchestrator: full analysis of one JS text
# ---------------------------------------------------------------------------


def analyze_js(js_text: str, js_url: str = "", local_path: str = "",
               base_url: str = "", tools_used: Optional[list[SourceTool]] = None,
               extra_endpoints: Optional[list[str]] = None,
               extra_secrets: Optional[list[SecretLead]] = None,
               extra_deps: Optional[list[DependencyLead]] = None,
               extra_source_sink: Optional[list[SourceSinkObservation]] = None) -> JSAnalysis:
    tools = list(tools_used or [SourceTool.BUILT_IN])
    endpoints = extract_endpoints(js_text, base_url)
    if extra_endpoints:
        for e in extra_endpoints:
            if e and e not in endpoints:
                endpoints.append(e)
    params = extract_params(js_text)
    secrets = extract_secrets(js_text, js_url, local_path)
    if extra_secrets:
        secrets.extend(extra_secrets)
    deps = extract_dependencies(js_text, js_url)
    if extra_deps:
        deps.extend(extra_deps)
    source_sink = extract_source_sink(js_text, js_url, local_path)
    if extra_source_sink:
        source_sink.extend(extra_source_sink)

    confidence = Confidence.LOW
    signal_count = len(endpoints) + len(secrets) + len(deps)
    if signal_count >= 10:
        confidence = Confidence.MEDIUM
    if signal_count >= 30:
        confidence = Confidence.HIGH

    return JSAnalysis(
        js_url=js_url,
        local_path=local_path,
        endpoints=endpoints[:500],
        params=params[:200],
        graphql=extract_graphql(js_text),
        websockets=extract_websockets(js_text),
        auth_routes=[e for e in endpoints if re.search(r"(?i)(login|auth|oauth|token|signin|session|logout|register|signup|password|2fa|mfa)", e)][:100],
        config_objects=extract_config_objects(js_text),
        secrets=secrets,
        dependencies=deps,
        source_sink=source_sink,
        tools_used=tools,
        confidence=confidence,
    )