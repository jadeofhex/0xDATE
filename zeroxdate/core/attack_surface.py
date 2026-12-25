"""Attack-surface analysis: build a structured map of the assessed target's
exposed surface and render it as Markdown for the assessment report.

The map connects: hosts -> services/ports -> endpoints (by class) ->
JavaScript -> parameters -> findings -> CVE intelligence. It is derived
strictly from the normalized state (no new network activity).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit

from zeroxdate.core.state_manager import StateManager
from zeroxdate.models import (
    EndpointClass,
    Finding,
    FindingStatus,
    Severity,
    TechFingerprint,
)


@dataclass
class HostSurface:
    host: str
    ips: list[str] = field(default_factory=list)
    open_ports: list[str] = field(default_factory=list)
    endpoints_total: int = 0
    endpoints_by_class: dict[str, int] = field(default_factory=dict)
    api_endpoints: int = 0
    js_files: int = 0
    params: list[str] = field(default_factory=list)
    findings_confirmed: int = 0
    findings_leads: int = 0
    top_finding_severity: str = ""
    technologies: list[str] = field(default_factory=list)


@dataclass
class AttackSurfaceMap:
    target: str = ""
    hosts: dict[str, HostSurface] = field(default_factory=dict)
    totals: dict[str, Any] = field(default_factory=dict)
    interesting_paths: list[dict] = field(default_factory=list)
    chains: list[str] = field(default_factory=list)  # human-readable correlation chains
    fingerprint: Optional[dict] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "hosts": {h: {**s.__dict__} for h, s in self.hosts.items()},
            "totals": self.totals,
            "interesting_paths": self.interesting_paths,
            "chains": self.chains,
            "fingerprint": self.fingerprint,
        }


class AttackSurfaceAnalyzer:
    def __init__(self, state: StateManager, scan_id: str):
        self.state = state
        self.scan_id = scan_id

    def build(self, fingerprint: Optional[TechFingerprint] = None) -> AttackSurfaceMap:
        scan = self.state.get_scan(self.scan_id) or {}
        target = scan.get("target", "")
        endpoints = self.state.get_endpoints(self.scan_id)
        assets = self.state.get_assets(self.scan_id)
        js_files = self.state.get_js_files(self.scan_id)
        findings = self.state.get_findings(self.scan_id)
        correlations = self.state.get_correlations(self.scan_id)
        fp = fingerprint or self.state.get_checkpoint(self.scan_id, "web", "fingerprint")
        tls = self.state.get_checkpoint(self.scan_id, "web", "tls") or {}
        dns_records = []
        for key in ("dns_A", "dns_AAAA", "dns_CNAME", "dns_MX", "dns_TXT", "dns_NS"):
            rec = self.state.get_checkpoint(self.scan_id, "web", key)
            if rec:
                dns_records.append(rec)

        surface = AttackSurfaceMap(target=target)

        # Hosts
        host_names: set[str] = set()
        for a in assets:
            if a.kind in ("host", "subdomain", "domain"):
                host_names.add(a.value.lower())
        for ep in endpoints:
            if ep.host:
                host_names.add(ep.host.lower())
        for h in host_names:
            surface.hosts[h] = HostSurface(host=h)

        def host_for(url: str) -> str:
            return (urlsplit(url).hostname or "").lower()

        # IPs from assets
        for a in assets:
            if a.kind == "ip":
                h = host_for(a.value)
                if h and h in surface.hosts:
                    surface.hosts[h].ips.append(a.value)

        # Open ports (from port-scan intel stored in checkpoints/events)
        port_intel = self.state.get_checkpoint(self.scan_id, "web", "port_scan") or {}
        for h, ports in (port_intel.get("hosts") or {}).items():
            if h.lower() in surface.hosts:
                surface.hosts[h.lower()].open_ports = list(ports)

        # Endpoints per host
        for ep in endpoints:
            h = ep.host or host_for(ep.url)
            if h not in surface.hosts:
                surface.hosts[h] = HostSurface(host=h)
            hs = surface.hosts[h]
            hs.endpoints_total += 1
            cls = ep.classification.value if hasattr(ep.classification, "value") else str(ep.classification)
            hs.endpoints_by_class[cls] = hs.endpoints_by_class.get(cls, 0) + 1
            if ep.is_api:
                hs.api_endpoints += 1
            for p in ep.params:
                if p not in hs.params:
                    hs.params.append(p)

        # JS files per host
        for j in js_files:
            h = host_for(j.url)
            if h in surface.hosts:
                surface.hosts[h].js_files += 1

        # Findings per host
        sev_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "none": 0}
        for f in findings:
            h = host_for(f.asset or f.endpoint) or target_host(target)
            if h not in surface.hosts:
                surface.hosts[h] = HostSurface(host=h)
            hs = surface.hosts[h]
            if f.status == FindingStatus.CONFIRMED:
                hs.findings_confirmed += 1
            else:
                hs.findings_leads += 1
            cur = sev_rank.get(hs.top_finding_severity, 0)
            if sev_rank.get(f.severity.value, 0) > cur:
                hs.top_finding_severity = f.severity.value

        # Technologies per host (from fingerprint)
        if isinstance(fp, dict):
            surface.fingerprint = fp
            techs = [str(fp.get(k)) for k in ("server", "cdn", "waf", "framework",
                                              "language", "cms", "js_framework", "api_type")
                     if fp.get(k)]
            th = host_for(fp.get("url", "") or target)
            if th in surface.hosts:
                surface.hosts[th].technologies = techs

        # TLS info attached to the primary host
        if tls and surface.hosts:
            primary = host_for(target)
            if primary in surface.hosts and tls.get("protocols"):
                surface.hosts[primary].technologies.append(
                    f"TLS {','.join(tls['protocols'])}")

        # Interesting paths: sensitive-class endpoints sorted by priority
        interesting = [
            {"url": ep.url, "class": ep.classification.value,
             "status": ep.status, "priority": round(ep.priority, 1),
             "api": ep.is_api, "params": list(ep.params)[:6]}
            for ep in sorted(endpoints, key=lambda e: -e.priority)[:25]
            if ep.priority >= 2.0 or ep.classification in
            (EndpointClass.AUTH_REQUIRED, EndpointClass.FORBIDDEN, EndpointClass.SUCCESS)
        ]
        surface.interesting_paths = interesting[:25]

        # Correlation chains (human-readable)
        for c in correlations[:30]:
            nodes = " -> ".join(f"{n.kind}:{n.label[:40]}" for n in c.chain)
            surface.chains.append(f"{c.summary} [{nodes}]")

        # Totals
        surface.totals = {
            "hosts": len(surface.hosts),
            "endpoints": len(endpoints),
            "api_endpoints": sum(1 for e in endpoints if e.is_api),
            "js_files": len(js_files),
            "findings_confirmed": sum(1 for f in findings if f.status == FindingStatus.CONFIRMED),
            "findings_leads": sum(1 for f in findings if f.status == FindingStatus.LEAD),
            "dns_records": len(dns_records),
            "correlation_chains": len(correlations),
        }
        return surface

    # -- Markdown rendering ------------------------------------------------------------------

    def render_markdown(self, m: AttackSurfaceMap) -> str:
        lines: list[str] = []
        lines.append("## Attack-surface map\n")
        lines.append(f"**Target:** {m.target}  ")
        t = m.totals
        lines.append(
            f"**Surface:** {t.get('hosts', 0)} hosts | {t.get('endpoints', 0)} endpoints "
            f"({t.get('api_endpoints', 0)} API) | {t.get('js_files', 0)} JS files | "
            f"{t.get('findings_confirmed', 0)} confirmed / {t.get('findings_leads', 0)} leads | "
            f"{t.get('correlation_chains', 0)} correlation chains\n"
        )

        if m.fingerprint:
            fp = m.fingerprint
            tech_bits = [f"**{k}:** {fp[k]}" for k in
                         ("server", "cdn", "waf", "framework", "language", "cms",
                          "js_framework", "api_type") if fp.get(k)]
            if tech_bits:
                lines.append("**Fingerprint:** " + " | ".join(tech_bits) + "\n")

        lines.append("### Hosts\n")
        lines.append("| Host | Endpoints | API | Classes | JS | Confirmed | Leads | Top severity | Tech |")
        lines.append("|---|---|---|---|---|---|---|---|---|")
        for h, hs in sorted(m.hosts.items(), key=lambda kv: -kv[1].endpoints_total)[:15]:
            classes = ", ".join(f"{k}:{v}" for k, v in
                                sorted(hs.endpoints_by_class.items(), key=lambda kv: -kv[1])[:4])
            lines.append(
                f"| `{h}` | {hs.endpoints_total} | {hs.api_endpoints} | {classes or '-'} | "
                f"{hs.js_files} | {hs.findings_confirmed} | {hs.findings_leads} | "
                f"{hs.top_finding_severity or '-'} | {', '.join(hs.technologies[:3]) or '-'} |"
            )
        lines.append("")

        if m.interesting_paths:
            lines.append("### Interesting paths (top by priority)\n")
            lines.append("| URL | Class | Status | API | Params |")
            lines.append("|---|---|---|---|---|")
            for p in m.interesting_paths[:20]:
                lines.append(
                    f"| `{p['url']}` | {p['class']} | {p['status'] if p['status'] is not None else '-'} | "
                    f"{'yes' if p['api'] else ''} | {', '.join(p['params']) or '-'} |"
                )
            lines.append("")

        if m.chains:
            lines.append("### Correlation chains\n")
            for c in m.chains[:15]:
                lines.append(f"- {c}")
            lines.append("")

        return "\n".join(lines)


def target_host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()