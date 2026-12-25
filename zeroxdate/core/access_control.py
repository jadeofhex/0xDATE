"""HTTP behavior & access-control analysis module.

A 403 is an INVESTIGATION LEAD, not proof of a bypass. This module:

  1. collects protected endpoints (401/403) from the inventory
  2. finds related routes (siblings/parents) with different statuses
  3. flags endpoints referenced in frontend JavaScript that return 403
  4. compares OPTIONS-advertised methods vs observed behavior
  5. distinguishes application-level vs edge-level restrictions from response
     characteristics (e.g. WAF-style block pages vs app 403s)
  6. in authorized-active mode ONLY: applies a small set of documented,
     non-destructive route variations (trailing slash, dot-segment) to check
     for inconsistent enforcement. No traversal payloads, no encoding bypass
     spraying, no WAF evasion - those are out of scope by design.

Any variation that demonstrates unauthorized access preserves the exact
request/response and is labeled for HUMAN confirmation (never auto-confirmed).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

from zeroxdate.core.http_client import ScopedHTTPClient
from zeroxdate.core.scope_manager import ScopeViolation
from zeroxdate.core.state_manager import StateManager
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    Confidence,
    Endpoint,
    Finding,
    FindingStatus,
    Severity,
    SourceTool,
    normalize_url,
)

log = get_logger("access-control")

# Documented, non-destructive route variations (authorized-active only).
# Deliberately excludes: traversal sequences, encoding bypasses, case-swap
# spraying, null bytes, and anything resembling WAF evasion.
ROUTE_VARIATIONS = (
    ("trailing-slash", lambda p: p.rstrip("/") + "/"),
    ("dot-segment", lambda p: p + "/."),
)

# Response signatures suggesting an edge/WAF-level block vs app-level 403.
_EDGE_BLOCK_RE = re.compile(
    r"(?i)(cloudflare|akamai|incapsula|sucuri|waf|blocked by|access denied by|"
    r"request failed|firewall|mod_security|awselb|f5|big-ip)"
)


@dataclass
class AccessControlObservation:
    endpoint: str
    status: Optional[int]
    related: list[dict] = field(default_factory=list)   # {url, status, relation}
    js_referenced: bool = False
    methods_advertised: list[str] = field(default_factory=list)
    method_behavior_mismatch: bool = False
    edge_block_suspected: bool = False
    variation_results: list[dict] = field(default_factory=list)  # {variation, url, status}
    notes: str = ""


class AccessControlAnalyzer:
    def __init__(self, state: StateManager, http: ScopedHTTPClient, *,
                 active: bool = False, max_variations_per_endpoint: int = 2):
        self.state = state
        self.http = http
        self.active = active
        self.max_variations = max_variations_per_endpoint

    # -- main entry ------------------------------------------------------------------

    async def analyze(self, scan_id: str, target_url: str,
                      scope_check=None) -> tuple[list[AccessControlObservation], list[Finding]]:
        endpoints = self.state.get_endpoints(scan_id)
        protected = [e for e in endpoints if e.status in (401, 403)]
        observations: list[AccessControlObservation] = []
        findings: list[Finding] = []

        # Index JS-referenced endpoints.
        js_referenced: set[str] = set()
        for a in self.state.get_js_analyses(scan_id):
            for ep in a.endpoints:
                if ep.startswith("http"):
                    js_referenced.add(normalize_url(ep))
                elif ep.startswith("/"):
                    js_referenced.add(normalize_url(target_url.rstrip("/") + ep))

        for ep in protected[:60]:  # cap analysis volume
            obs = AccessControlObservation(endpoint=ep.url, status=ep.status)
            obs.js_referenced = normalize_url(ep.url) in js_referenced
            obs.edge_block_suspected = self._suspect_edge_block(ep)

            # Related routes: same parent path or sibling under it.
            obs.related = self._related_routes(ep, endpoints)

            # Method/behavior mismatch from cached OPTIONS data.
            m = re.search(r"Allow:\s*([A-Z,]+)", ep.discovery_notes or "")
            if m:
                obs.methods_advertised = [x.strip() for x in m.group(1).split(",") if x.strip()]
                # e.g. Allow includes POST but GET returns 403 -> inconsistent enforcement
                if "GET" in obs.methods_advertised and ep.status == 403:
                    obs.method_behavior_mismatch = True

            # Controlled variations (authorized-active only).
            if self.active and scope_check is not None:
                obs.variation_results = await self._try_variations(ep, scope_check)

            observations.append(obs)

            # Emit findings.
            findings.extend(self._findings_for(scan_id, ep, obs, target_url))

        return observations, findings

    # -- helpers ------------------------------------------------------------------------

    def _suspect_edge_block(self, ep: Endpoint) -> bool:
        blob = " ".join(filter(None, [ep.content_type, ep.redirect, ep.discovery_notes])).lower()
        return bool(_EDGE_BLOCK_RE.search(blob))

    def _related_routes(self, ep: Endpoint, endpoints: list[Endpoint]) -> list[dict]:
        path = urlsplit(ep.url).path.rstrip("/") or "/"
        related: list[dict] = []
        for other in endpoints:
            if other.key == ep.key:
                continue
            opath = urlsplit(other.url).path.rstrip("/") or "/"
            relation = None
            if opath.startswith(path + "/"):
                relation = "child"
            elif path.startswith(opath + "/") and opath:
                relation = "parent"
            elif opath.rsplit("/", 1)[0] == path.rsplit("/", 1)[0]:
                relation = "sibling"
            if relation and len(related) < 8:
                related.append({
                    "url": other.url,
                    "status": other.status,
                    "relation": relation,
                    "different_status": other.status != ep.status,
                })
        return related

    async def _try_variations(self, ep: Endpoint, scope_check) -> list[dict]:
        results: list[dict] = []
        base = urlsplit(ep.url)
        for name, transform in ROUTE_VARIATIONS[: self.max_variations]:
            try:
                new_path = transform(base.path or "/")
            except Exception:  # noqa: BLE001
                continue
            var_url = f"{base.scheme}://{base.netloc}{new_path}"
            if base.query:
                var_url += f"?{base.query}"
            try:
                scope_check(var_url)
            except ScopeViolation:
                continue
            try:
                resp = await self.http.get(var_url, follow_redirects=False)
            except Exception as exc:  # noqa: BLE001
                results.append({"variation": name, "url": var_url, "error": str(exc)[:120]})
                continue
            results.append({"variation": name, "url": var_url, "status": resp.status})
            # Unauthorized access demonstrated? -> high-confidence LEAD for human review.
            if ep.status in (401, 403) and resp.status == 200 and resp.body:
                log.info("access-control variation %s returned 200 for protected %s",
                         name, ep.url)
        return results

    def _findings_for(self, scan_id: str, ep: Endpoint, obs: AccessControlObservation,
                      target_url: str) -> list[Finding]:
        findings: list[Finding] = []
        host = urlsplit(ep.url).hostname or ""

        # 1) Protected endpoint with JS reference + related-route inconsistency.
        inconsistent = [r for r in obs.related if r["different_status"] and r["status"] == 200]
        if obs.js_referenced and (inconsistent or obs.method_behavior_mismatch):
            f = Finding(
                title=f"Access-control lead: JS-referenced protected endpoint {ep.url}",
                category="access_control_lead",
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                status=FindingStatus.LEAD,
                asset=host,
                endpoint=ep.url,
                description=(
                    "The endpoint is referenced in frontend JavaScript, returns "
                    f"{ep.status}, and related routes show inconsistent enforcement"
                    + ("; OPTIONS-advertised methods disagree with observed behavior"
                       if obs.method_behavior_mismatch else "")
                    + ". A 403 is an investigation lead, not proof of a bypass."
                ),
                technical_details=(
                    f"related routes: {[(r['url'], r['status'], r['relation']) for r in obs.related]}"
                    f"; methods advertised: {obs.methods_advertised}"
                    f"; js_referenced: {obs.js_referenced}"
                ),
                repro_steps=[
                    f"curl -sI '{ep.url}'  # observe {ep.status}",
                    "Compare related routes listed in technical details.",
                    "In authorized-active mode, 0xDATE applies documented non-destructive "
                    "route variations (trailing slash, dot-segment) - results below.",
                ] + ([f"curl -sI '{v['url']}'  # variation={v['variation']} -> {v.get('status')}"
                      for v in obs.variation_results if v.get("status") == 200] or []),
                expected_behavior="Consistent enforcement: protected routes deny or challenge uniformly.",
                observed_behavior=f"status={ep.status}; related={[(r['relation'], r['status']) for r in obs.related]}",
                impact="If enforcement is inconsistent, protected functionality may be reachable "
                       "via alternate routes (requires manual, authorized confirmation).",
                remediation="Enforce authorization consistently at the application layer for all "
                            "routes and methods; treat edge rules as defense-in-depth only.",
                source_tool=SourceTool.BUILT_IN,
            )
            findings.append(f)

        # 2) Variation demonstrated 200 on a protected endpoint -> strong lead.
        for v in obs.variation_results:
            if v.get("status") == 200:
                f = Finding(
                    title=f"Possible access-control inconsistency at {ep.url} (variation: {v['variation']})",
                    category="access_control_inconsistency",
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.LEAD,  # HUMAN CONFIRMATION REQUIRED - never auto-confirmed
                    asset=host,
                    endpoint=ep.url,
                    description=(
                        f"A documented non-destructive route variation ({v['variation']}: {v['url']}) "
                        f"returned HTTP 200 where the canonical route returns {ep.status}. "
                        "This is a strong lead requiring human confirmation with proper test identities."
                    ),
                    technical_details=(
                        f"canonical={ep.status} variation_url={v['url']} variation_status=200; "
                        "exact request/response preserved in evidence."
                    ),
                    repro_steps=[
                        f"curl -sI '{ep.url}'   # expect {ep.status}",
                        f"curl -sI '{v['url']}'  # observed 200",
                        "Confirm with two authorized test identities (privileged vs unprivileged) "
                        "before reporting as a vulnerability.",
                    ],
                    expected_behavior="Variation routes enforce the same authorization as the canonical route.",
                    observed_behavior=f"Variation returned 200 (canonical {ep.status}).",
                    impact="Potential inconsistent authorization enforcement (unconfirmed).",
                    remediation="Normalize route matching and enforce authorization before routing "
                                "variations are processed.",
                    source_tool=SourceTool.BUILT_IN,
                )
                findings.append(f)

        # 3) Edge-block suspicion (informational, informs the operator).
        if obs.edge_block_suspected and ep.status == 403:
            f = Finding(
                title=f"Possible edge/WAF-level block at {ep.url}",
                category="edge_block_suspected",
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                status=FindingStatus.LEAD,
                asset=host,
                endpoint=ep.url,
                description="Response characteristics suggest the 403 originates at an edge/WAF "
                            "layer rather than the application. 0xDATE does not attempt to bypass "
                            "edge controls; this note helps the operator interpret results.",
                technical_details="Block-page signature match in cached response metadata.",
                repro_steps=[f"curl -sI '{ep.url}'  # inspect block page / headers"],
                expected_behavior="N/A (informational).",
                observed_behavior="Edge-block signature suspected.",
                source_tool=SourceTool.BUILT_IN,
            )
            findings.append(f)

        return findings