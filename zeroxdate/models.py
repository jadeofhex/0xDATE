"""Normalized data models shared by all 0xDATE engines, state, correlation and reporting.

Every engine MUST emit records of these types (or persist them through the
state manager). Raw tool output is preserved separately by the evidence
manager; these models are the normalized, deduplicated, correlated view.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def normalize_url(url: str) -> str:
    """Canonical URL used for deduplication and scope keys.

    Lowercases scheme/host, drops the fragment, removes the default port and
    a single trailing slash on the path. Query parameters are NOT reordered
    here (endpoint keys may want stable ordering; see endpoint_key).
    """
    if not url:
        return ""
    url = url.strip()
    parts = urlsplit(url)
    scheme = (parts.scheme or "https").lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = host if port is None else f"{host}:{port}"
    path = parts.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    query = parts.query
    return urlunsplit((scheme, netloc, path, query, ""))


def endpoint_key(method: str, url: str) -> str:
    """Stable dedup key for an endpoint: uppercase method + normalized URL."""
    parts = urlsplit(normalize_url(url))
    # Sort query params for stability.
    params = sorted(parts.query.split("&")) if parts.query else []
    query = "&".join(params)
    return f"{method.upper()}|{urlunsplit((parts.scheme, parts.netloc, parts.path, query, ''))}"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    NONE = "none"


SEVERITY_ORDER = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.NONE: 0,
}


class FindingStatus(str, Enum):
    LEAD = "lead"                # potential indicator, not yet validated
    CONFIRMED = "confirmed"      # reproduced with evidence
    MANUAL_REVIEW = "manual_review"
    FALSE_POSITIVE = "false_positive"
    DISCARDED = "discarded"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"  # resumable


class TaskStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class TestingProfile(str, Enum):
    SAFE = "safe"
    ACTIVE = "active"


class EngineName(str, Enum):
    JS = "js"
    ENDPOINT = "endpoint"
    API = "api"
    WEB = "web"


class SourceTool(str, Enum):
    BUILT_IN = "built-in"
    SUBFINDER = "subfinder"
    HTTPX = "httpx"
    KATANA = "katana"
    GAU = "gau"
    WAYMORE = "waymore"
    WAYBACKURLS = "waybackurls"
    DNSX = "dnsx"
    FFUF = "ffuf"
    NUCLEI = "nuclei"
    SQLMAP = "sqlmap"
    DALFOX = "dalfox"
    WAFW00F = "wafw00f"
    JSLUICE = "jsluice"
    GITLEAKS = "gitleaks"
    RETIRE = "retire"
    SEMGREP = "semgrep"
    OSV = "osv-scanner"
    TRIVY = "trivy"
    SYFT = "syft"
    TLSX = "tlsx"
    NMAP = "nmap"
    ARJUN = "arjun"
    NEWMAN = "newman"
    POSTMAN = "postman"
    ZAP = "zap"
    BURP = "burp"
    PLAYWRIGHT = "playwright"
    CURL = "curl"
    DIG = "dig"
    OPENSSL = "openssl"


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------


class EvidenceKind(str, Enum):
    REQUEST_RESPONSE = "request_response"
    FILE = "file"
    LOG = "log"
    COMMAND = "command"
    SCREENSHOT = "screenshot"
    NOTE = "note"


class Evidence(BaseModel):
    """A pointer to preserved raw material backing an observation or finding."""

    id: str
    scan_id: str = ""
    kind: EvidenceKind = EvidenceKind.NOTE
    title: str = ""
    path: str = ""  # path relative to scan results dir, when stored on disk
    content: str = ""  # small inline content (redacted)
    created_at: datetime = Field(default_factory=utcnow)

    @field_validator("content")
    @classmethod
    def _redact_secrets(cls, v: str) -> str:
        # Never persist obviously-secret material verbatim in evidence content.
        if not v:
            return v
        v = re.sub(
            r"(?i)(api[_-]?key|token|secret|password|authorization)\s*[:=]\s*\S+",
            r"\1=[REDACTED]",
            v,
        )
        return v


# ---------------------------------------------------------------------------
# Assets & HTTP observations
# ---------------------------------------------------------------------------


class AssetKind(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    HOST = "host"
    IP = "ip"
    URL = "url"


class Asset(BaseModel):
    kind: AssetKind
    value: str
    source: SourceTool = SourceTool.BUILT_IN
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)
    notes: str = ""


class HTTPObservation(BaseModel):
    """A single probe result for a URL (live-host detection, header capture...)."""

    url: str
    host: str = ""
    status: Optional[int] = None
    content_type: str = ""
    content_length: Optional[int] = None
    server: str = ""
    location: str = ""  # redirect target when 3xx
    headers: dict[str, str] = Field(default_factory=dict)
    body_hash: str = ""
    title: str = ""
    source: SourceTool = SourceTool.BUILT_IN
    observed_at: datetime = Field(default_factory=utcnow)
    error: str = ""

    def model_post_init(self, __context: Any) -> None:
        if not self.host and self.url:
            self.host = (urlsplit(self.url).hostname or "").lower()


class HTTPExchange(BaseModel):
    """Raw request/response pair captured as evidence."""

    method: str = "GET"
    url: str = ""
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body: str = ""
    status: Optional[int] = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body_snippet: str = ""
    captured_at: datetime = Field(default_factory=utcnow)

    def render(self) -> str:
        lines = [f"{self.method} {self.url}"]
        for k, v in self.request_headers.items():
            lines.append(f"{k}: {v}")
        if self.request_body:
            lines.append("")
            lines.append(self.request_body[:2000])
        lines.append("")
        lines.append(f"HTTP/1.1 {self.status}")
        for k, v in self.response_headers.items():
            lines.append(f"{k}: {v}")
        if self.response_body_snippet:
            lines.append("")
            lines.append(self.response_body_snippet[:2000])
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# JavaScript intelligence
# ---------------------------------------------------------------------------


class JSDiscoveryMethod(str, Enum):
    HTML_PARSE = "html_parse"
    CRAWL = "crawl"
    HISTORICAL = "historical"
    BROWSER_NETWORK = "browser_network"
    SOURCEMAP = "sourcemap"
    MANUAL = "manual"


class JSFileRecord(BaseModel):
    url: str
    local_path: str = ""
    sha256: str = ""
    status: Optional[int] = None
    content_type: str = ""
    size_bytes: int = 0
    source_url: str = ""  # page that referenced it
    discovery: JSDiscoveryMethod = JSDiscoveryMethod.HTML_PARSE
    observed_at: datetime = Field(default_factory=utcnow)
    error: str = ""

    @property
    def normalized_url(self) -> str:
        return normalize_url(self.url)


class SecretLead(BaseModel):
    """A *potential* secret. Never treat as confirmed credential without validation."""

    kind: str = "generic"  # api_key | token | private_key | password | aws | generic
    file_url: str = ""
    local_path: str = ""
    line: int = 0
    value_hash: str = ""  # hash of the secret, never the secret itself
    value_redacted: str = ""  # e.g. "AKIA****...****4" or "[REDACTED:64 chars]"
    confidence: Confidence = Confidence.LOW
    tool: SourceTool = SourceTool.BUILT_IN
    context: str = ""  # short surrounding code, secret-stripped


class DependencyLead(BaseModel):
    name: str = ""
    version: str = ""
    file_url: str = ""
    tool: SourceTool = SourceTool.BUILT_IN
    vulnerable: Optional[bool] = None  # True only when a CVE source confirmed it
    cve: list[str] = Field(default_factory=list)


class SourceSinkObservation(BaseModel):
    """DOM / taint-style lead. These are leads, never confirmed vulnerabilities."""

    kind: str = "dom_lead"  # dom_xss | postmessage | eval | innerhtml | ...
    file_url: str = ""
    local_path: str = ""
    line: int = 0
    source: str = ""  # e.g. location.hash
    sink: str = ""  # e.g. element.innerHTML
    snippet: str = ""
    tool: SourceTool = SourceTool.BUILT_IN


class JSAnalysis(BaseModel):
    """Normalized static/dynamic analysis result for one JS file."""

    js_url: str
    local_path: str = ""
    endpoints: list[str] = Field(default_factory=list)
    params: list[str] = Field(default_factory=list)
    graphql: list[str] = Field(default_factory=list)
    websockets: list[str] = Field(default_factory=list)
    auth_routes: list[str] = Field(default_factory=list)
    config_objects: list[str] = Field(default_factory=list)
    secrets: list[SecretLead] = Field(default_factory=list)
    dependencies: list[DependencyLead] = Field(default_factory=list)
    source_sink: list[SourceSinkObservation] = Field(default_factory=list)
    analyzed_at: datetime = Field(default_factory=utcnow)
    tools_used: list[SourceTool] = Field(default_factory=list)
    confidence: Confidence = Confidence.LOW
    notes: str = ""


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


class EndpointClass(str, Enum):
    SUCCESS = "2xx"
    REDIRECT = "3xx"
    AUTH_REQUIRED = "401"
    FORBIDDEN = "403"
    NOT_FOUND = "404"
    METHOD_NOT_ALLOWED = "405"
    RATE_LIMITED = "429"
    SERVER_ERROR = "5xx"
    CLIENT_ERROR = "4xx"
    UNKNOWN = "unknown"


def classify_status(status: Optional[int]) -> EndpointClass:
    if status is None:
        return EndpointClass.UNKNOWN
    if 200 <= status < 300:
        return EndpointClass.SUCCESS
    if 300 <= status < 400:
        return EndpointClass.REDIRECT
    if status == 401:
        return EndpointClass.AUTH_REQUIRED
    if status == 403:
        return EndpointClass.FORBIDDEN
    if status == 404:
        return EndpointClass.NOT_FOUND
    if status == 405:
        return EndpointClass.METHOD_NOT_ALLOWED
    if status == 429:
        return EndpointClass.RATE_LIMITED
    if 500 <= status < 600:
        return EndpointClass.SERVER_ERROR
    if 400 <= status < 500:
        return EndpointClass.CLIENT_ERROR
    return EndpointClass.UNKNOWN


SENSITIVE_PATH_RE = re.compile(
    r"(?i)(admin|login|signin|auth|oauth|token|api[-_]?key|secret|upload|file|"
    r"download|backup|config|internal|private|debug|actuator|graphql|swagger|"
    r"openapi|\.git|\.env|wp-admin|phpmyadmin|console|dashboard|account|profile|"
    r"password|reset|register|signup|user|member|billing|payment|webhook|callback)"
)


class Endpoint(BaseModel):
    url: str
    host: str = ""
    path: str = ""
    method: str = "GET"
    params: dict[str, str] = Field(default_factory=dict)
    status: Optional[int] = None
    content_type: str = ""
    content_length: Optional[int] = None
    redirect: str = ""
    auth_indicators: list[str] = Field(default_factory=list)
    classification: EndpointClass = EndpointClass.UNKNOWN
    sources: list[SourceTool] = Field(default_factory=list)
    discovery_notes: str = ""
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)
    confidence: Confidence = Confidence.MEDIUM
    priority: float = 0.0  # higher = more interesting for follow-up testing
    is_api: bool = False

    def model_post_init(self, __context: Any) -> None:
        if self.url:
            parts = urlsplit(self.url)
            if not self.host:
                self.host = (parts.hostname or "").lower()
            if not self.path:
                self.path = parts.path or "/"
            if not self.classification or self.classification == EndpointClass.UNKNOWN:
                self.classification = classify_status(self.status)
        self.priority = self._compute_priority()

    def _compute_priority(self) -> float:
        score = 0.0
        path = (self.path or "").lower()
        if SENSITIVE_PATH_RE.search(path):
            score += 3.0
        if self.is_api or path.startswith("/api") or "/v1/" in path or "/v2/" in path:
            score += 2.0
        if self.params:
            score += 1.0
        if self.status is not None and self.status < 400:
            score += 0.5
        if any(s in (SourceTool.KATANA, SourceTool.GAU, SourceTool.WAYMORE,
                     SourceTool.BUILT_IN) for s in self.sources):
            score += 0.5
        return score

    @property
    def key(self) -> str:
        return endpoint_key(self.method, self.url)


# ---------------------------------------------------------------------------
# Fingerprinting & infrastructure
# ---------------------------------------------------------------------------


class TechFingerprint(BaseModel):
    host: str = ""
    url: str = ""
    server: str = ""
    cdn: str = ""
    waf: str = ""
    framework: str = ""
    language: str = ""
    cms: str = ""
    js_framework: str = ""
    api_type: str = ""  # rest | graphql | soap | unknown
    auth_indicators: list[str] = Field(default_factory=list)
    exposed_services: list[str] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    observed_at: datetime = Field(default_factory=utcnow)
    confidence: Confidence = Confidence.LOW

    def summary(self) -> str:
        bits = [f"{k}={v}" for k, v in {
            "server": self.server, "cdn": self.cdn, "waf": self.waf,
            "framework": self.framework, "language": self.language,
            "cms": self.cms, "js_framework": self.js_framework,
            "api_type": self.api_type,
        }.items() if v]
        return ", ".join(bits) or "unknown"


class DNSRecord(BaseModel):
    host: str
    rtype: str  # A | AAAA | CNAME | MX | TXT | NS
    value: str
    dangling: bool = False  # CNAME target does not resolve
    observed_at: datetime = Field(default_factory=utcnow)


class TLSInfo(BaseModel):
    host: str
    port: int = 443
    subject: str = ""
    issuer: str = ""
    not_after: str = ""
    not_before: str = ""
    san: list[str] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    verified: Optional[bool] = None
    observed_at: datetime = Field(default_factory=utcnow)


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    """A security finding. status=lead until validated; never auto-promote."""

    id: str = ""
    scan_id: str = ""
    title: str
    category: str  # e.g. cors_misconfiguration, missing_hsts, sqli_indicator
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.LOW
    status: FindingStatus = FindingStatus.LEAD
    asset: str = ""  # host or base url
    endpoint: str = ""  # specific url when applicable
    # v0.4 rich-detail fields: what was found, where, how to access it, and
    # how it could be exploited (analysis for the report - the human confirms).
    location: str = ""  # where it was found: endpoint/js file/param/dir/header/path
    access_method: str = ""  # how to reach it: method+url+headers/auth+repro command
    exploitation_notes: str = ""  # short analysis of how it could be abused
    description: str = ""
    technical_details: str = ""
    repro_steps: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    raw_request: str = ""
    raw_response: str = ""
    expected_behavior: str = ""
    observed_behavior: str = ""
    impact: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    cvss_vector: str = ""  # only when justified; empty otherwise
    validated: bool = False
    validator_notes: str = ""
    source_tool: SourceTool = SourceTool.BUILT_IN
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            seed = f"{self.category}|{normalize_url(self.asset or self.endpoint)}|{self.title}"
            self.id = "F-" + sha256_text(seed)[:16]


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------


class CorrelationNode(BaseModel):
    kind: str  # host | js_file | endpoint | param | tech | secret | finding | dependency
    ref: str  # normalized identifier
    label: str = ""


class CorrelationRecord(BaseModel):
    """One investigation thread linking related observations (e.g. JS -> endpoint -> finding)."""

    id: str = ""
    scan_id: str = ""
    summary: str = ""
    chain: list[CorrelationNode] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            self.id = "C-" + sha256_text(self.scan_id + self.summary)[:12]


class ToolExecutionRecord(BaseModel):
    tool: str
    args: list[str] = Field(default_factory=list)
    returncode: Optional[int] = None
    timed_out: bool = False
    duration_s: float = 0.0
    stdout_path: str = ""
    stderr_path: str = ""
    error: str = ""
    started_at: datetime = Field(default_factory=utcnow)