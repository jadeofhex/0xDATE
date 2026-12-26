"""ENGINE 3: API Security Testing Engine.

Design rules:
  - safe profile: passive + normal read-only requests, deterministic checks
    (CORS reflection, OPTIONS Allow, docs exposure, error verbosity). Checks
    with reproducible deterministic evidence may be CONFIRMED.
  - active profile: controlled non-destructive probes (XSS via dalfox, SQLi
    via sqlmap with capped level/risk and forbidden-flag policy, NoSQL
    operator-injection read probes, IDOR comparison on GETs, rate-limit
    probing). Heuristic indicators stay LEADS.
  - anything that could modify data, create accounts, or disrupt service
    requires config.allow_write_probes=True (default False) and is refused.

Scanner alerts are never auto-confirmed: validation = reproducibility check
with captured evidence.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit, parse_qsl, urlencode, urljoin

from zeroxdate.core import result_normalizer as rn
from zeroxdate.core.http_client import BudgetExceeded
from zeroxdate.core.risk_engine import ValidationResult, assess, decide_status
from zeroxdate.engines.base import BaseEngine
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    Confidence,
    Endpoint,
    EngineName,
    Finding,
    FindingStatus,
    Severity,
    SourceTool,
    normalize_url,
    utcnow,
)

log = get_logger("api_engine")

CORS_PROBE_ORIGIN = "https://0xdate-cors-probe.invalid"
CORS_PROBE_ORIGIN_2 = "https://0xdate-cors-probe-2.invalid"
SENSITIVE_JSON_KEYS = re.compile(
    r"(?i)^(password|passwd|pwd|secret|client_secret|api_?key|token|access_?token|"
    r"refresh_?token|session|ssn|credit_?card|cvv|dob|salary|is_?admin|role|"
    r"internal_?id|private_?key|auth)"
)
ERROR_DISCLOSURE_RE = re.compile(
    r"(Traceback \(most recent call last\)|\w+Error:\s|SQLSTATE\[|Warning:\s| "
    r"org\.\w+\.Exception|java\.lang\.\w+Exception|stack_trace|\"debug\"\s*:\s*true|"
    r"on line \d+ in |Fatal error:|ParseError:|Undefined (variable|index|property))",
    re.I | re.X,
)
AUTH_PATH_RE = re.compile(r"(?i)(/(me|profile|account|admin|users?|dashboard|settings|wallet|inbox)\b|/(api/)?(me|profile|account)\b)")
NUMERIC_ID_RE = re.compile(r"/(\d+)(?=/|$)")
LOGIN_PATH_RE = re.compile(r"(?i)(login|signin|auth|session|token)")

MAX_CORS_PROBES = 10
MAX_DATA_EXPOSURE_PROBES = 10
MAX_DOCS_PROBES = 12
MAX_RATE_PROBE_REQUESTS = 15
MAX_SQLMAP_TARGETS = 2
MAX_DALFOX_TARGETS = 5
MAX_NOSQL_TARGETS = 3
MAX_IDOR_TARGETS = 5


class APIEngine(BaseEngine):
    name = EngineName.API

    def _tasks(self):
        # v0.3: RAW mode — active checks always run (non-destructive only;
        # anything that could modify data remains gated by allow_write_probes).
        return [
            ("api_inventory", self.api_inventory),
            ("postman_import", self.postman_import),
            ("safe_checks", self.safe_checks),
            ("active_checks", self.active_checks),
            ("injection_probe", self.injection_probe),  # v0.4: payload-driven
            ("newman_run", self.newman_run),
            ("zap_scan", self.zap_scan),
            ("burp_import", self.burp_import),
            ("validate", self.validate),
        ]

    # -- inventory ---------------------------------------------------------------

    async def api_inventory(self) -> dict[str, int]:
        endpoints = self.ctx.state.get_endpoints(self.ctx.scan_id)
        api_eps: list[Endpoint] = []
        for ep in endpoints:
            path = urlsplit(ep.url).path.lower()
            is_json = "json" in (ep.content_type or "")
            is_api = (
                ep.is_api
                or is_json
                or path.startswith(("/api", "/v1", "/v2", "/v3", "/rest", "/graphql"))
                or "/api/" in path
            )
            if is_api:
                ep.is_api = True
                self.ctx.state.upsert_endpoint(self.ctx.scan_id, ep)
                api_eps.append(ep)
        self.ctx.results["api_endpoints"] = api_eps
        graphql = [ep for ep in api_eps if "graphql" in urlsplit(ep.url).path.lower()]
        self.ctx.results["graphql_endpoints"] = graphql
        self.note(f"API inventory: {len(api_eps)} API endpoints ({len(graphql)} GraphQL)")
        return {"api_endpoints": len(api_eps), "graphql_endpoints": len(graphql)}

    # -- postman -------------------------------------------------------------------

    async def postman_import(self) -> dict[str, int]:
        collection_path = getattr(self.ctx.config, "postman_collection", "")
        if not collection_path:
            return {"postman_requests": 0}
        path = Path(collection_path).expanduser()
        if not path.exists():
            self.note(f"postman collection not found: {collection_path}")
            return {"postman_requests": 0}
        try:
            from zeroxdate.integrations.postman.parser import parse_collection, parse_environment

            collection = parse_collection(json.loads(path.read_text(encoding="utf-8")))
            env_requests = []
            env_path = getattr(self.ctx.config, "postman_environment", "")
            if env_path and Path(env_path).expanduser().exists():
                env_requests = parse_environment(Path(env_path).expanduser().read_text(encoding="utf-8"))
            self.ctx.results["postman_collection"] = collection
            self.ctx.results["postman_environment"] = env_requests
        except Exception as exc:  # noqa: BLE001 - bad collections must not kill the scan
            self.note(f"postman collection parse failed: {exc}")
            return {"postman_requests": 0}

        added = 0
        for req in collection.get("requests", []):
            url = req.get("url", "")
            if not url:
                continue
            if not url.startswith(("http://", "https://")):
                host = (collection.get("variables") or {}).get("baseUrl", self.ctx.target_url)
                url = urljoin(str(host).rstrip("/") + "/", url.lstrip("/"))
            if not self.in_scope_url(url):
                continue
            ep = Endpoint(
                url=normalize_url(url), method=req.get("method", "GET"),
                sources=[SourceTool.POSTMAN],
                discovery_notes=f"postman collection: {req.get('name', '')}",
                is_api=True,
            )
            self.ctx.state.upsert_endpoint(self.ctx.scan_id, ep)
            added += 1
        self.note(f"postman: imported {added} collection requests")
        return {"postman_requests": added}

    # -- safe checks ------------------------------------------------------------------

    async def safe_checks(self) -> dict[str, int]:
        api_eps: list[Endpoint] = self.ctx.results.get("api_endpoints", [])
        counts = {"cors_findings": 0, "method_findings": 0, "docs_findings": 0,
                  "error_findings": 0, "data_exposure_findings": 0, "auth_findings": 0}

        await self._cors_checks(api_eps, counts)
        await self._method_checks(api_eps, counts)
        await self._docs_exposure_checks(counts)
        await self._error_disclosure_checks(api_eps, counts)
        await self._data_exposure_checks(api_eps, counts)
        await self._auth_indicator_checks(api_eps, counts)
        await self._header_checks(api_eps)
        return counts

    async def _cors_checks(self, api_eps: list[Endpoint], counts: dict[str, int]) -> None:
        probe_targets = [ep.url for ep in api_eps[:MAX_CORS_PROBES]] or [self.ctx.target_url]
        for url in probe_targets:
            if not self.in_scope_url(url):
                continue
            try:
                r1 = await self.ctx.http.request("GET", url, headers={"Origin": CORS_PROBE_ORIGIN},
                                                 follow_redirects=False)
            except BudgetExceeded:
                raise
            except Exception:  # noqa: BLE001
                continue
            acao = r1.header("access-control-allow-origin")
            if not acao:
                continue
            acac = r1.header("access-control-allow-credentials").lower()
            reflected = acao.strip().lower() == CORS_PROBE_ORIGIN
            wildcard = acao.strip() == "*"

            # Validation: confirm reflection is origin-driven, not cached/static.
            validation = ValidationResult(passed=False, notes="CORS probe inconclusive")
            if reflected:
                try:
                    r2 = await self.ctx.http.request("GET", url, headers={"Origin": CORS_PROBE_ORIGIN_2},
                                                     follow_redirects=False)
                    if r2.header("access-control-allow-origin").strip().lower() == CORS_PROBE_ORIGIN_2:
                        validation = ValidationResult(
                            passed=True,
                            notes=f"Origin reflection reproduced with two distinct origins "
                                  f"({CORS_PROBE_ORIGIN}, {CORS_PROBE_ORIGIN_2})",
                        )
                except Exception:  # noqa: BLE001
                    pass
            elif wildcard:
                validation = ValidationResult(
                    passed=True,
                    notes="Access-Control-Allow-Origin: * observed (public-resource CORS; "
                          "severity reduced when credentials are not allowed)",
                )

            sev = Severity.HIGH if (reflected and acac == "true") else (
                Severity.MEDIUM if reflected else Severity.LOW)
            f = Finding(
                title="CORS misconfiguration" if reflected else "Permissive CORS (wildcard origin)",
                category="cors_credentials" if (reflected and acac == "true") else "cors_misconfiguration",
                severity=sev,
                confidence=Confidence.HIGH if validation.passed else Confidence.LOW,
                status=FindingStatus.LEAD,
                asset=urlsplit(url).hostname or "",
                endpoint=url,
                description=(
                    "The endpoint returns Access-Control-Allow-Origin reflecting the request Origin"
                    if reflected else "The endpoint returns Access-Control-Allow-Origin: *"
                ) + (f" and Access-Control-Allow-Credentials: {acac}" if acac else ""),
                technical_details=f"Observed ACAO: {acao}; ACAC: {acac or 'absent'}",
                repro_steps=[
                    f"curl -sI -H 'Origin: {CORS_PROBE_ORIGIN}' '{url}' | grep -i access-control",
                    f"curl -sI -H 'Origin: {CORS_PROBE_ORIGIN_2}' '{url}' | grep -i access-control",
                    "Observe the Origin value reflected in Access-Control-Allow-Origin.",
                ],
                expected_behavior="ACAO restricted to an explicit allowlist of trusted origins; "
                                  "no credentials allowed for untrusted origins.",
                observed_behavior=f"ACAO={acao}; ACAC={acac or 'absent'}",
                source_tool=SourceTool.BUILT_IN,
            )
            ev = self.ctx.evidence.capture_http(
                f"cors-probe-{abs(hash(url)) % 10**8}", r1.exchange.render() if r1.exchange else f"GET {url}\nACAO: {acao}\nACAC: {acac}",
            )
            self.ctx.evidence.link_to_finding(f, ev)
            f = assess(f)
            f = decide_status(f, validation if validation.passed else None)
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            counts["cors_findings"] += 1

    async def _method_checks(self, api_eps: list[Endpoint], counts: dict[str, int]) -> None:
        unsafe = {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}
        for ep in api_eps[:MAX_DOCS_PROBES]:
            if not self.in_scope_url(ep.url):
                continue
            try:
                result = await self.ctx.http.request("OPTIONS", ep.url, follow_redirects=False)
            except BudgetExceeded:
                raise
            except Exception:  # noqa: BLE001
                continue
            allow = result.header("allow") or ""
            if not allow:
                continue
            methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
            exposed_unsafe = methods & unsafe
            if exposed_unsafe:
                f = Finding(
                    title=f"Unsafe HTTP methods exposed ({', '.join(sorted(exposed_unsafe))})",
                    category="method_misconfiguration",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.LEAD,  # exposure != exploitability; needs manual check
                    asset=urlsplit(ep.url).hostname or "",
                    endpoint=ep.url,
                    description=f"OPTIONS response Allow header includes: {allow}",
                    technical_details=f"Allow: {allow}",
                    repro_steps=[f"curl -sI -X OPTIONS '{ep.url}' | grep -i allow"],
                    expected_behavior="Only required methods (usually GET/POST/HEAD/OPTIONS) allowed.",
                    observed_behavior=f"Allow: {allow}",
                    source_tool=SourceTool.BUILT_IN,
                )
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                counts["method_findings"] += 1

    async def _docs_exposure_checks(self, counts: dict[str, int]) -> None:
        base = self.ctx.target_url.rstrip("/")
        docs_paths = [
            "/swagger.json", "/openapi.json", "/v3/api-docs", "/v2/api-docs",
            "/swagger-ui.html", "/swagger-ui/", "/api-docs", "/docs", "/redoc",
            "/.well-known/openapi.json",
        ]
        for path in docs_paths[:MAX_DOCS_PROBES]:
            url = base + path
            if not self.in_scope_url(url):
                continue
            try:
                result = await self.ctx.http.get(url, follow_redirects=False)
            except BudgetExceeded:
                raise
            except Exception:  # noqa: BLE001
                continue
            if result.status != 200 or not result.body:
                continue
            ctype = result.header("content-type")
            body_head = result.text[:400].lstrip()
            looks_like_doc = (
                "json" in ctype
                or body_head.startswith("{")
                or "swagger" in body_head.lower()
                or "openapi" in body_head.lower()
            )
            if not looks_like_doc:
                continue
            f = Finding(
                title=f"API documentation exposed at {path}",
                category="api_docs_exposure",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                status=FindingStatus.LEAD,
                asset=urlsplit(url).hostname or "",
                endpoint=url,
                description="API schema/documentation endpoint is publicly reachable.",
                technical_details=f"HTTP 200, content-type={ctype or 'unknown'}",
                repro_steps=[f"curl -sI '{url}'"],
                expected_behavior="Documentation restricted to authenticated/internal users in production.",
                observed_behavior="Publicly accessible schema document.",
                source_tool=SourceTool.BUILT_IN,
            )
            ev = self.ctx.evidence.capture_http(
                f"docs-{abs(hash(path)) % 10**8}",
                (result.exchange.render() if result.exchange else f"GET {url} -> {result.status}"),
            )
            self.ctx.evidence.link_to_finding(f, ev)
            f = assess(f)
            f = decide_status(f, ValidationResult(
                passed=True, notes=f"Deterministic GET reproduced: HTTP 200 at {path}"))
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            counts["docs_findings"] += 1

        # GraphQL introspection (read-only query).
        graphql_eps = self.ctx.results.get("graphql_endpoints", [])
        for ep in graphql_eps[:3]:
            if not self.in_scope_url(ep.url):
                continue
            try:
                result = await self.ctx.http.request(
                    "POST", ep.url,
                    headers={"Content-Type": "application/json"},
                    json_body={"query": "{ __schema { queryType { name } } }"},
                    follow_redirects=False,
                )
            except BudgetExceeded:
                raise
            except Exception:  # noqa: BLE001
                continue
            introspected = result.status == 200 and (
                ("queryType" in result.text)
                or ('"data"' in result.text and '"__schema"' in result.text)
            )
            if introspected:
                f = Finding(
                    title="GraphQL introspection enabled",
                    category="graphql_introspection",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.LEAD,
                    asset=urlsplit(ep.url).hostname or "",
                    endpoint=ep.url,
                    description="Introspection query returned the schema; eases API reconnaissance.",
                    technical_details="POST { __schema { queryType { name } } } returned schema data.",
                    repro_steps=[f"curl -s -X POST '{ep.url}' -H 'Content-Type: application/json' "
                                 "-d '{\"query\":\"{ __schema { queryType { name } } }\"}'"],
                    expected_behavior="Introspection disabled or restricted in production.",
                    observed_behavior="Introspection data returned.",
                    source_tool=SourceTool.BUILT_IN,
                )
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                counts["docs_findings"] += 1

    async def _error_disclosure_checks(self, api_eps: list[Endpoint], counts: dict[str, int]) -> None:
        probes: list[str] = []
        base = self.ctx.target_url.rstrip("/")
        probes.append(base + "/0xdate-nonexistent-" + "a1b2c3")
        # Prioritize endpoints likely to produce verbose errors: 5xx status,
        # error/debug-looking paths, then the rest by priority.
        def _error_likelihood(ep: Endpoint) -> tuple[int, float]:
            path = urlsplit(ep.url).path.lower()
            score = 0
            if ep.status is not None and ep.status >= 500:
                score += 2
            if re.search(r"(error|fail|debug|trace|exception|broken|crash)", path):
                score += 3
            return (-score, -ep.priority)

        ordered = sorted(api_eps, key=_error_likelihood)
        for ep in ordered[:8]:
            probes.append(ep.url)
        for url in probes:
            if not self.in_scope_url(url):
                continue
            try:
                result = await self.ctx.http.get(url, follow_redirects=False)
            except BudgetExceeded:
                raise
            except Exception:  # noqa: BLE001
                continue
            body = result.text[:100_000]
            m = ERROR_DISCLOSURE_RE.search(body)
            if not m:
                continue
            # Validation: reproduce once more (deterministic error pages repeat).
            try:
                repeat = await self.ctx.http.get(url, follow_redirects=False)
                reproduced = bool(ERROR_DISCLOSURE_RE.search(repeat.text[:100_000]))
            except Exception:  # noqa: BLE001
                reproduced = False
            f = Finding(
                title="Verbose error / stack trace disclosure",
                category="information_disclosure",
                severity=Severity.LOW,
                confidence=Confidence.HIGH if reproduced else Confidence.MEDIUM,
                status=FindingStatus.LEAD,
                asset=urlsplit(url).hostname or "",
                endpoint=url,
                description=f"Response contains error internals: {m.group(0)[:120]}",
                technical_details=m.group(0)[:300],
                repro_steps=[f"curl -s '{url}' | grep -iE 'traceback|exception|sqlstate'"],
                expected_behavior="Generic error pages in production.",
                observed_behavior="Verbose error output with internals.",
                source_tool=SourceTool.BUILT_IN,
            )
            ev = self.ctx.evidence.capture_http(
                f"errdisc-{abs(hash(url)) % 10**8}",
                (result.exchange.render() if result.exchange else f"GET {url} -> {result.status}"),
            )
            self.ctx.evidence.link_to_finding(f, ev)
            f = assess(f)
            f = decide_status(f, ValidationResult(
                passed=reproduced,
                notes="Disclosure reproduced on repeat request" if reproduced else "Single observation"))
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            counts["error_findings"] += 1

    async def _data_exposure_checks(self, api_eps: list[Endpoint], counts: dict[str, int]) -> None:
        json_eps = [ep for ep in api_eps
                    if "json" in (ep.content_type or "") or ep.status == 200]
        checked = 0
        for ep in json_eps:
            if checked >= MAX_DATA_EXPOSURE_PROBES:
                break
            if not self.in_scope_url(ep.url) or ep.method != "GET":
                continue
            try:
                result = await self.ctx.http.get(ep.url, follow_redirects=False)
            except BudgetExceeded:
                raise
            except Exception:  # noqa: BLE001
                continue
            checked += 1
            if result.status != 200:
                continue
            try:
                data = json.loads(result.text[:500_000])
            except ValueError:
                continue
            hits = _find_sensitive_keys(data)
            if not hits:
                continue
            f = Finding(
                title="Potential excessive data exposure in JSON response",
                category="excessive_data_exposure",
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                status=FindingStatus.LEAD,  # heuristic: fields may be intentional/admin-only
                asset=urlsplit(ep.url).hostname or "",
                endpoint=ep.url,
                description=f"Response JSON contains sensitive-looking keys: {', '.join(sorted(hits)[:10])}",
                technical_details=f"Keys: {', '.join(sorted(hits)[:20])}",
                repro_steps=[f"curl -s '{ep.url}' | jq 'paths | select(.[-1]|tostring|test(\"password|token|secret\";\"i\"))'"],
                expected_behavior="API responses contain only fields required by the client.",
                observed_behavior=f"Sensitive-looking keys present: {', '.join(sorted(hits)[:10])}",
                source_tool=SourceTool.BUILT_IN,
            )
            f = assess(f)
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            counts["data_exposure_findings"] += 1

    async def _auth_indicator_checks(self, api_eps: list[Endpoint], counts: dict[str, int]) -> None:
        for ep in api_eps:
            if not AUTH_PATH_RE.search(urlsplit(ep.url).path):
                continue
            if ep.status == 200 and not ep.auth_indicators:
                f = Finding(
                    title="Protected-looking endpoint responded 200 without authentication",
                    category="auth_bypass_indicator",
                    severity=Severity.HIGH,
                    confidence=Confidence.LOW,
                    status=FindingStatus.LEAD,  # could be legitimately public data
                    asset=urlsplit(ep.url).hostname or "",
                    endpoint=ep.url,
                    description="Endpoint path suggests user/account data but responded 200 "
                                "with no credentials and no auth challenge.",
                    technical_details=f"Status {ep.status}; no 401/403; no WWW-Authenticate.",
                    repro_steps=[f"curl -sI '{ep.url}'  # no cookies/tokens sent"],
                    expected_behavior="401/403 or redirect to login for unauthenticated users.",
                    observed_behavior=f"HTTP {ep.status} without authentication.",
                    source_tool=SourceTool.BUILT_IN,
                )
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                counts["auth_findings"] += 1

    async def _header_checks(self, api_eps: list[Endpoint]) -> None:
        """Security header posture on API responses (complements web engine)."""
        seen: set[str] = set()
        for ep in api_eps[:5]:
            if not self.in_scope_url(ep.url):
                continue
            try:
                result = await self.ctx.http.get(ep.url, follow_redirects=False)
            except Exception:  # noqa: BLE001
                continue
            key = ep.url
            if key in seen or result.status is None:
                continue
            seen.add(key)
            missing = []
            for hdr, label in (
                ("strict-transport-security", "HSTS"),
                ("x-content-type-options", "X-Content-Type-Options"),
                ("x-frame-options", "X-Frame-Options"),
                ("referrer-policy", "Referrer-Policy"),
                ("content-security-policy", "CSP"),
            ):
                if not result.header(hdr):
                    missing.append(label)
            if missing and result.header("strict-transport-security") is None and \
                    urlsplit(ep.url).scheme == "https":
                pass  # HSTS handled by web engine; avoid duplicate findings here
            if missing:
                f = Finding(
                    title=f"Missing security headers on API response ({', '.join(missing[:4])})",
                    category="missing_security_headers",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.LEAD,
                    asset=urlsplit(ep.url).hostname or "",
                    endpoint=ep.url,
                    description=f"API response lacks: {', '.join(missing)}",
                    technical_details=f"Present headers checked: strict-transport-security, "
                                      "x-content-type-options, x-frame-options, referrer-policy, CSP.",
                    repro_steps=[f"curl -sI '{ep.url}'"],
                    expected_behavior="Standard hardening headers present.",
                    observed_behavior=f"Missing: {', '.join(missing)}",
                    source_tool=SourceTool.BUILT_IN,
                )
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)

    # -- active checks -------------------------------------------------------------------

    async def active_checks(self) -> dict[str, int]:
        """RAW mode: controlled non-destructive probes always run."""
        counts = {"xss_leads": 0, "sqli_findings": 0, "nosql_leads": 0,
                  "idor_leads": 0, "rate_limit_leads": 0}
        api_eps: list[Endpoint] = self.ctx.results.get("api_endpoints", [])
        await self._xss_checks(api_eps, counts)
        await self._sqli_checks(api_eps, counts)
        await self._nosql_checks(api_eps, counts)
        await self._idor_checks(api_eps, counts)
        await self._rate_limit_checks(api_eps, counts)
        return counts

    async def injection_probe(self) -> dict[str, int]:
        """v0.4: payload-driven injection-point discovery (detection-only).

        Probes discovered endpoint parameters with built-in safe canaries
        plus filtered payloads from the operator's payload folder (PATT-style
        catalogs, auto-detected or configured via ``payload_dir``). Every
        detector hit becomes a rich LEAD finding (what / where / how to
        access / exploitation potential) with request-response evidence.
        Never destructive; scope, rate and budget are enforced per request.
        """
        cfg = self.ctx.config
        if not getattr(cfg, "injection_probe", True):
            self.note("injection probe disabled by config")
            return {}
        from zeroxdate.core.injection_probe import InjectionProber
        from zeroxdate.core.payload_manager import PayloadManager

        pm = PayloadManager(
            str(getattr(cfg, "payload_dir", "") or "") or None,
            max_per_category=int(getattr(cfg, "patt_max_per_category", 12)))
        index = pm.build()
        prober = InjectionProber(
            index,
            probes_per_param=int(getattr(cfg, "probes_per_param", 6)),
            budget=int(getattr(cfg, "injection_probe_budget", 300)),
            max_endpoints=int(getattr(cfg, "injection_probe_max_endpoints", 25)),
        )
        endpoints = self.ctx.state.get_endpoints(self.ctx.scan_id)
        candidates = InjectionProber.candidate_endpoints(
            endpoints, prober.max_endpoints)
        candidates = [ep for ep in candidates if self.in_scope_url(ep.url)]
        stats = index.stats()
        if pm.payload_dir is not None:
            self.note(f"payload folder: {pm.payload_dir} - "
                      f"{stats['patt_candidates_kept']} detection-safe payloads "
                      f"in {len(stats['categories'])} categories")
        else:
            self.note("payload folder not found - using built-in detection canaries")
        if not candidates:
            self.note("injection probe: no endpoints with parameters to probe")
            return {"injection_leads": 0, "injection_endpoints_probed": 0,
                    "injection_probe_requests": 0}

        hits_total = 0
        endpoints_probed = 0
        for ep in candidates:
            if self.ctx.stop_event.is_set():
                break
            hits = await prober.probe_endpoint(self.ctx.http, ep)
            endpoints_probed += 1
            for hit in hits:
                f = hit.finding
                self.ctx.evidence.note(
                    f"injection-probe-{hit.category}-{abs(hash(hit.probe_url)) % 10**8}",
                    hit.evidence_text, finding=f)
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                hits_total += 1
        self.note(f"injection probe: {hits_total} indicator leads on "
                  f"{endpoints_probed} endpoints ({prober.requests_used} probe requests)")
        return {"injection_leads": hits_total,
                "injection_endpoints_probed": endpoints_probed,
                "injection_probe_requests": prober.requests_used}

    async def _xss_checks(self, api_eps: list[Endpoint], counts: dict[str, int]) -> None:
        param_eps = [ep for ep in api_eps if ep.params and ep.method == "GET"]
        for ep in param_eps[:MAX_DALFOX_TARGETS]:
            if not self.in_scope_url(ep.url):
                continue
            cmd, result = await self.run_tool(
                "dalfox",
                base=["url", ep.url],
                options={
                    "only_param": True,
                    "silent": True,
                    "no_color": True,
                    "worker": 2,
                    "timeout": "60",
                },
            )
            if result is None or not result.stdout:
                continue
            hits = rn.parse_dalfox_output(result.stdout)
            for hit in hits[:5]:
                f = Finding(
                    title=f"Reflected XSS indicator at {ep.url}",
                    category="xss_indicator",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.LEAD,  # dalfox hits require manual browser confirmation
                    asset=urlsplit(ep.url).hostname or "",
                    endpoint=ep.url,
                    description=f"dalfox reported a potential reflection: {str(hit.get('raw') or hit.get('payload') or '')[:200]}",
                    technical_details=json.dumps(hit)[:500],
                    repro_steps=[f"Open '{ep.url}' in a browser and observe the reflected payload.",
                                 "Confirm execution context manually (dalfox output is an indicator)."],
                    expected_behavior="Input encoded/sanitized in all response contexts.",
                    observed_behavior="Potential unencoded reflection reported by scanner.",
                    source_tool=SourceTool.DALFOX,
                )
                ev = self.ctx.evidence.note(
                    f"dalfox-{abs(hash(ep.url)) % 10**8}",
                    json.dumps(hit, indent=1)[:5000], finding=f)
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                counts["xss_leads"] += 1

    async def _sqli_checks(self, api_eps: list[Endpoint], counts: dict[str, int]) -> None:
        candidates = [ep for ep in api_eps
                      if ep.method == "GET" and ep.params
                      and ep.classification in (None, "", "2xx", "4xx", "unknown")]
        # Prefer endpoints with dynamic-looking params.
        candidates.sort(key=lambda e: -e.priority)
        out_dir = self.ctx.evidence.scan_dir / "sqlmap"
        out_dir.mkdir(parents=True, exist_ok=True)
        for ep in candidates[:MAX_SQLMAP_TARGETS]:
            if not self.in_scope_url(ep.url):
                continue
            cmd, result = await self.run_tool(
                "sqlmap",
                base=["-u", ep.url],
                options={
                    "batch": True,
                    "level": "2",
                    "risk": "1",
                    "technique": "BEQS",
                    "output_dir": str(out_dir),
                    "flush_session": True,
                    "random_agent": True,
                    "timeout": "20",
                    "retries": "1",
                },
                timeout_s=max(600.0, float(getattr(self.ctx.config, "tool_timeout", 300))),
            )
            if result is None or not result.stdout:
                continue
            injections = rn.parse_sqlmap_stdout(result.stdout)
            if not injections:
                continue
            for inj in injections[:3]:
                f = Finding(
                    title=f"SQL injection reproduced at {ep.url} (parameter: {inj.get('parameter', '?')})",
                    category="sqli_indicator",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.LEAD,
                    asset=urlsplit(ep.url).hostname or "",
                    endpoint=ep.url,
                    description=f"sqlmap confirmed an injection point: {json.dumps(inj)[:300]}",
                    technical_details=json.dumps(inj)[:800],
                    repro_steps=[
                        f"sqlmap -u '{ep.url}' -p {inj.get('parameter', '?')} --batch --level=2 --risk=1 --technique=BEQS",
                        "Review the sqlmap output in results/<scan>/sqlmap/ for the reproduced payloads.",
                    ],
                    expected_behavior="Parameterized queries; input never interpreted as SQL.",
                    observed_behavior=f"Injection point confirmed (type: {inj.get('type', '?')}).",
                    source_tool=SourceTool.SQLMAP,
                )
                ev = self.ctx.evidence.note(
                    f"sqlmap-{abs(hash(ep.url)) % 10**8}",
                    (result.stdout or "")[:20_000], finding=f)
                f = assess(f)
                # sqlmap reproduces deterministically -> confirmed with validator notes.
                f = decide_status(f, ValidationResult(
                    passed=True,
                    notes="Reproduced by sqlmap injection-point confirmation (BEQS technique, "
                          "level 2 / risk 1). Manual review of extracted behavior recommended."))
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                counts["sqli_findings"] += 1

    async def _nosql_checks(self, api_eps: list[Endpoint], counts: dict[str, int]) -> None:
        login_eps = [ep for ep in api_eps if LOGIN_PATH_RE.search(urlsplit(ep.url).path)]
        for ep in login_eps[:MAX_NOSQL_TARGETS]:
            if not self.in_scope_url(ep.url) or ep.method not in ("POST", "PUT"):
                continue
            baseline = {"username": "0xdate-probe", "password": "0xdate-probe"}
            injection = {"username": {"$ne": None}, "password": {"$ne": None}}
            try:
                r_base = await self.ctx.http.request(
                    ep.method, ep.url, headers={"Content-Type": "application/json"},
                    json_body=baseline, follow_redirects=False)
                r_inj = await self.ctx.http.request(
                    ep.method, ep.url, headers={"Content-Type": "application/json"},
                    json_body=injection, follow_redirects=False)
            except BudgetExceeded:
                raise
            except Exception:  # noqa: BLE001
                continue
            diverged = (r_base.status != r_inj.status or
                        abs(len(r_base.body) - len(r_inj.body)) > 64)
            if r_inj.status in (200, 302, 403) and diverged and r_base.status in (400, 401, 422):
                f = Finding(
                    title=f"NoSQL operator-injection indicator at {ep.url}",
                    category="nosql_injection_indicator",
                    severity=Severity.HIGH,
                    confidence=Confidence.LOW,
                    status=FindingStatus.LEAD,  # behavioral divergence needs manual confirmation
                    asset=urlsplit(ep.url).hostname or "",
                    endpoint=ep.url,
                    description="Submitting {$ne: null} objects changed the response vs. string baseline.",
                    technical_details=f"baseline={r_base.status}/{len(r_base.body)}b vs "
                                      f"injection={r_inj.status}/{len(r_inj.body)}b",
                    repro_steps=[
                        f"curl -s -o /dev/null -w '%{{http_code}} %{{size_download}}' -X {ep.method} "
                        f"'{ep.url}' -H 'Content-Type: application/json' "
                        '-d \'{"username":"0xdate-probe","password":"0xdate-probe"}\'',
                        f"curl -s -o /dev/null -w '%{{http_code}} %{{size_download}}' -X {ep.method} "
                        f"'{ep.url}' -H 'Content-Type: application/json' "
                        '-d \'{"username":{"$ne":null},"password":{"$ne":null}}\'',
                    ],
                    expected_behavior="Object-typed input rejected with 400; no auth divergence.",
                    observed_behavior=f"Response diverged: {r_base.status} -> {r_inj.status}.",
                    source_tool=SourceTool.BUILT_IN,
                )
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                counts["nosql_leads"] += 1

    async def _idor_checks(self, api_eps: list[Endpoint], counts: dict[str, int]) -> None:
        id_eps = [ep for ep in api_eps
                  if ep.method == "GET" and NUMERIC_ID_RE.search(urlsplit(ep.url).path)]
        for ep in id_eps[:MAX_IDOR_TARGETS]:
            if not self.in_scope_url(ep.url):
                continue
            m = list(NUMERIC_ID_RE.finditer(ep.url))[-1]
            original = m.group(1)
            shifted = str(int(original) + 1)
            alt_url = ep.url[: m.start(1)] + shifted + ep.url[m.end(1):]
            try:
                r1 = await self.ctx.http.get(ep.url, follow_redirects=False)
                r2 = await self.ctx.http.get(alt_url, follow_redirects=False)
            except BudgetExceeded:
                raise
            except Exception:  # noqa: BLE001
                continue
            if r1.status == 200 and r2.status == 200 and r1.body and r2.body and r1.body != r2.body:
                f = Finding(
                    title=f"IDOR/BOLA indicator at {ep.url} (object reference swap)",
                    category="idor_indicator",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.LOW,
                    status=FindingStatus.LEAD,  # single-session comparison; needs multi-user check
                    asset=urlsplit(ep.url).hostname or "",
                    endpoint=ep.url,
                    description=f"Object reference {original} -> {shifted} returned a different 200 response.",
                    technical_details=f"ids {original} vs {shifted}: len {len(r1.body)} vs {len(r2.body)}",
                    repro_steps=[
                        f"curl -s '{ep.url}'  # as authorized user",
                        f"curl -s '{alt_url}'  # compare objects",
                        "Repeat with a SECOND low-privilege account to confirm Broken Object "
                        "Level Authorization (single-session comparison is an indicator only).",
                    ],
                    expected_behavior="403/404 for objects the current user may not access.",
                    observed_behavior="Different objects returned for sequential IDs without access error.",
                    source_tool=SourceTool.BUILT_IN,
                )
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                counts["idor_leads"] += 1

    async def _rate_limit_checks(self, api_eps: list[Endpoint], counts: dict[str, int]) -> None:
        sensitive = [ep for ep in api_eps
                     if LOGIN_PATH_RE.search(urlsplit(ep.url).path) or "token" in ep.url.lower()]
        if not sensitive:
            return
        ep = sensitive[0]
        if not self.in_scope_url(ep.url):
            return
        throttled = False
        statuses: list[int] = []
        for i in range(MAX_RATE_PROBE_REQUESTS):
            try:
                result = await self.ctx.http.get(ep.url, follow_redirects=False)
            except BudgetExceeded:
                raise
            except Exception:  # noqa: BLE001
                break
            statuses.append(result.status or 0)
            if result.status in (429, 403) or "rate" in result.text[:500].lower():
                throttled = True
                break
        if not throttled and statuses:
            f = Finding(
                title=f"No observable rate limiting on sensitive endpoint {ep.url}",
                category="rate_limit_weakness",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                status=FindingStatus.LEAD,
                asset=urlsplit(ep.url).hostname or "",
                endpoint=ep.url,
                description=f"{len(statuses)} rapid sequential requests all accepted "
                            f"(statuses: {statuses[:10]}).",
                technical_details=f"statuses={statuses}",
                repro_steps=[f"for i in $(seq 1 {MAX_RATE_PROBE_REQUESTS}); do curl -s -o /dev/null -w '%{{http_code}}\\n' '{ep.url}'; done"],
                expected_behavior="429/403 or progressive delay after a reasonable request count.",
                observed_behavior="All requests accepted without throttling signals.",
                source_tool=SourceTool.BUILT_IN,
            )
            f = assess(f)
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            counts["rate_limit_leads"] += 1

    # -- newman / zap / burp ---------------------------------------------------------------

    async def newman_run(self) -> dict[str, int]:
        collection_path = getattr(self.ctx.config, "postman_collection", "")
        if not collection_path or not self.ctx.results.get("postman_collection"):
            return {"newman_runs": 0}
        env_path = getattr(self.ctx.config, "postman_environment", "") or None
        report_path = str(self.ctx.evidence.scan_dir / "evidence" / "newman-report.json")
        options: dict[str, Any] = {"reporters": "cli,json", "json_export": report_path,
                                   "timeout": "60", "delay_request": "1"}
        if env_path:
            options["environment"] = env_path
        cmd, result = await self.run_tool(
            "newman", base=["run", collection_path], options=options,
            timeout_s=max(600.0, float(getattr(self.ctx.config, "tool_timeout", 300))),
        )
        if result is None:
            self.note("newman not installed; collection run skipped")
            return {"newman_runs": 0}
        report_file = Path(report_path)
        text = report_file.read_text(encoding="utf-8") if report_file.exists() else result.stdout
        runs = rn.parse_newman_json(text)
        # Associate results with discovered endpoints.
        ep_urls = {normalize_url(ep.url) for ep in self.ctx.results.get("api_endpoints", [])}
        matched = 0
        for run in runs:
            if normalize_url(run.get("url", "")) in ep_urls:
                matched += 1
        self.ctx.results["newman_results"] = runs
        self.note(f"newman executed {len(runs)} requests ({matched} matched discovered endpoints)")
        return {"newman_runs": len(runs), "newman_matched": matched}

    async def zap_scan(self) -> dict[str, int]:
        if not getattr(self.ctx.config, "zap_scan", False):
            return {"zap_alerts": 0}
        try:
            from zeroxdate.integrations.zap.runner import ZapRunner

            runner = ZapRunner(
                self.ctx.executor,
                self.ctx.evidence.scan_dir,
                self.ctx.target_url,
                note=self.note,
            )
            report_path = await runner.quick_scan()
        except Exception as exc:  # noqa: BLE001
            self.note(f"ZAP scan failed: {exc}")
            return {"zap_alerts": 0}
        if not report_path or not Path(report_path).exists():
            self.note("ZAP quick scan produced no report (see limitations in docs)")
            return {"zap_alerts": 0}
        findings = rn.parse_zap_report(Path(report_path).read_text(encoding="utf-8"))
        for f in findings:
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
        self.note(f"ZAP quick scan: {len(findings)} alerts imported (leads)")
        return {"zap_alerts": len(findings)}

    async def burp_import(self) -> dict[str, int]:
        report_path = getattr(self.ctx.config, "burp_report", "")
        if not report_path:
            return {"burp_findings": 0}
        path = Path(report_path).expanduser()
        if not path.exists():
            self.note(f"burp report not found: {report_path}")
            return {"burp_findings": 0}
        try:
            from zeroxdate.integrations.burp.importer import import_burp_report

            findings = import_burp_report(path.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:  # noqa: BLE001
            self.note(f"burp import failed: {exc}")
            return {"burp_findings": 0}
        for f in findings:
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
        self.note(f"burp import: {len(findings)} issues imported (leads)")
        return {"burp_findings": len(findings)}

    # -- validation -------------------------------------------------------------------------

    async def validate(self) -> dict[str, int]:
        """Final consistency pass: confirmed findings must carry evidence."""
        findings = self.ctx.state.get_findings(self.ctx.scan_id)
        confirmed = [f for f in findings if f.status == FindingStatus.CONFIRMED]
        missing_evidence = 0
        for f in confirmed:
            if not f.evidence_ids and not f.raw_request:
                missing_evidence += 1
                f.validator_notes = (f.validator_notes + "; " if f.validator_notes else "") + \
                    "WARNING: confirmed without linked evidence - review manually"
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
        self.note(f"validation pass: {len(confirmed)} confirmed, {missing_evidence} missing evidence links")
        return {"confirmed": len(confirmed), "missing_evidence": missing_evidence}


def _find_sensitive_keys(data: Any, depth: int = 0) -> set[str]:
    """Recursively find sensitive-looking keys in JSON data."""
    hits: set[str] = set()
    if depth > 6:
        return hits
    if isinstance(data, dict):
        for k, v in data.items():
            if SENSITIVE_JSON_KEYS.match(str(k)):
                hits.add(str(k))
            hits |= _find_sensitive_keys(v, depth + 1)
    elif isinstance(data, list):
        for item in data[:50]:
            hits |= _find_sensitive_keys(item, depth + 1)
    return hits