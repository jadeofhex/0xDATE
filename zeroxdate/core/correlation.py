"""Result correlation: connect assets, JS, endpoints, params, secrets and
findings into investigation records.

Correlation NEVER promotes a lead to confirmed - it only links observations
that belong to the same investigation thread, e.g.:

  js file /static/app.js  --references-->  /api/admin/users
  endpoint /api/admin/users (200, no auth)  --has param-->  id
  finding "IDOR indicator on /api/admin/users"  --on-->  /api/admin/users

...becomes ONE correlation record with the full chain.
"""

from __future__ import annotations

from typing import Optional
from urllib.parse import urlsplit

from zeroxdate.core.state_manager import StateManager
from zeroxdate.core.deduplicator import dedupe_strings
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    CorrelationNode,
    CorrelationRecord,
    Endpoint,
    Finding,
    JSAnalysis,
    JSFileRecord,
    normalize_url,
)

log = get_logger("correlation")


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _paths_overlap(a: str, b: str) -> bool:
    """True if one URL path is a prefix of the other (route vs concrete URL)."""
    pa = urlsplit(a).path.rstrip("/") or "/"
    pb = urlsplit(b).path.rstrip("/") or "/"
    return pa == pb or pb.startswith(pa.rstrip("/") + "/") or pa.startswith(pb.rstrip("/") + "/")


class CorrelationEngine:
    def __init__(self, state: StateManager):
        self.state = state

    def run(
        self,
        scan_id: str,
        *,
        hosts: Optional[list[str]] = None,
        endpoints: Optional[list[Endpoint]] = None,
        js_files: Optional[list[JSFileRecord]] = None,
        js_analyses: Optional[list[JSAnalysis]] = None,
        findings: Optional[list[Finding]] = None,
    ) -> list[CorrelationRecord]:
        endpoints = endpoints if endpoints is not None else self.state.get_endpoints(scan_id)
        js_files = js_files if js_files is not None else self.state.get_js_files(scan_id)
        js_analyses = js_analyses if js_analyses is not None else self.state.get_js_analyses(scan_id)
        findings = findings if findings is not None else self.state.get_findings(scan_id)
        hosts = hosts or []

        # Index JS analysis by normalized js url and by extracted endpoint strings.
        js_by_url: dict[str, JSAnalysis] = {normalize_url(a.js_url): a for a in js_analyses}
        endpoint_to_js: dict[str, list[str]] = {}  # normalized endpoint url -> js urls
        param_to_js: dict[str, list[str]] = {}
        for a in js_analyses:
            nu = normalize_url(a.js_url)
            for ep_url in a.endpoints:
                endpoint_to_js.setdefault(normalize_url(ep_url), []).append(a.js_url)
                # Also index path-only references (/api/x) against full endpoint urls.
                if ep_url.startswith("/"):
                    endpoint_to_js.setdefault("path:" + ep_url, []).append(a.js_url)
            for p in a.params:
                param_to_js.setdefault(p, []).append(a.js_url)

        ep_by_url: dict[str, Endpoint] = {}
        for ep in endpoints:
            ep_by_url[normalize_url(ep.url)] = ep
            ep_by_url.setdefault("path:" + (urlsplit(ep.url).path or "/"), ep)

        records: list[CorrelationRecord] = []

        # 1) Finding-centric chains: finding -> endpoint -> js/host.
        for f in findings:
            chain: list[CorrelationNode] = []
            target = normalize_url(f.endpoint) if f.endpoint else ""
            ep: Optional[Endpoint] = ep_by_url.get(target) if target else None
            if ep is None and f.endpoint:
                ep = ep_by_url.get("path:" + (urlsplit(f.endpoint).path or "/"))
            if ep is not None:
                chain.append(CorrelationNode(kind="endpoint", ref=ep.key, label=ep.url))
                js_urls = endpoint_to_js.get(normalize_url(ep.url), [])
                if not js_urls:
                    js_urls = endpoint_to_js.get("path:" + (urlsplit(ep.url).path or "/"), [])
                for js_url in js_urls[:3]:
                    chain.insert(0, CorrelationNode(kind="js_file", ref=normalize_url(js_url), label=js_url))
                if ep.host:
                    chain.insert(0 if not js_urls else 0,
                                 CorrelationNode(kind="host", ref=ep.host, label=ep.host))
            elif f.asset:
                chain.append(CorrelationNode(kind="host", ref=_host_of(f.asset) or f.asset,
                                             label=f.asset))
            chain.append(CorrelationNode(kind="finding", ref=f.id, label=f.title[:120]))
            records.append(CorrelationRecord(
                scan_id=scan_id,
                summary=f"finding '{f.title[:80]}' on {f.endpoint or f.asset}",
                chain=chain,
            ))

        # 2) JS -> endpoint chains where JS references a live endpoint.
        referenced = 0
        for ep_url, js_urls in endpoint_to_js.items():
            if ep_url.startswith("path:"):
                ep = ep_by_url.get(ep_url)
            else:
                ep = ep_by_url.get(ep_url)
            if ep is None:
                continue
            referenced += 1
            chain = [
                CorrelationNode(kind="js_file", ref=normalize_url(js_urls[0]), label=js_urls[0]),
                CorrelationNode(kind="endpoint", ref=ep.key, label=ep.url),
            ]
            records.append(CorrelationRecord(
                scan_id=scan_id,
                summary=f"JS references live endpoint {ep.url}",
                chain=chain,
            ))
            if referenced >= 50:  # keep reports readable
                break

        # 3) Secret leads -> JS file -> host.
        for a in js_analyses:
            for secret in a.secrets[:10]:
                chain = [
                    CorrelationNode(kind="js_file", ref=normalize_url(a.js_url), label=a.js_url),
                    CorrelationNode(kind="secret", ref=f"{secret.kind}:{secret.value_hash[:12]}",
                                    label=f"{secret.kind} lead ({secret.value_redacted})"),
                ]
                records.append(CorrelationRecord(
                    scan_id=scan_id,
                    summary=f"secret lead in {a.js_url} ({secret.kind})",
                    chain=chain,
                ))

        # 4) Endpoint params seen in JS (taint surface for API testing).
        for ep in endpoints:
            for p in ep.params:
                if p in param_to_js:
                    chain = [
                        CorrelationNode(kind="js_file", ref=normalize_url(param_to_js[p][0]),
                                        label=param_to_js[p][0]),
                        CorrelationNode(kind="param", ref=p, label=f"param '{p}'"),
                        CorrelationNode(kind="endpoint", ref=ep.key, label=ep.url),
                    ]
                    records.append(CorrelationRecord(
                        scan_id=scan_id,
                        summary=f"param '{p}' on {ep.url} is referenced in JS",
                        chain=chain,
                    ))

        for rec in records:
            self.state.save_correlation(scan_id, rec)
        log.debug("correlation: %d records for scan %s", len(records), scan_id)
        return records