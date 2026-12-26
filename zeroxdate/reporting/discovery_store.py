"""Discovery store: the restructured, categorized reporting tree.

Layout (under results/<scan_id>/discovery/):

    discovery/
    ├── index.md                        tree overview + counts
    ├── findings/
    │   ├── confirmed/{CRITICAL..INFO}/ one file per finding (severity dirs)
    │   ├── leads/{CRITICAL..INFO}/     one file per finding
    │   ├── confirmed_index.txt         sorted one-line index
    │   └── leads_index.txt
    ├── endpoints/
    │   ├── api/          endpoints.txt + one file per API endpoint
    │   ├── hidden/       endpoints.txt + one file per brute-forced endpoint
    │   ├── discovered/   endpoints.txt (crawl/JS/historical)
    │   └── all_endpoints.txt           full sorted inventory
    ├── parameters/
    │   ├── parameters.txt / parameters.json
    │   └── by_endpoint/<slug>.txt      per-endpoint param files
    ├── javascript/
    │   ├── secrets/      secrets.txt (REDACTED) + secrets.json
    │   ├── endpoints/    endpoints.txt + endpoints.json
    │   ├── dependencies/ dependencies.txt + dependencies.json
    │   └── source_sinks/ source_sinks.txt + source_sinks.json
    ├── recon/
    │   ├── subdomains.txt  hosts.txt  ports.txt  dns.txt
    └── intel/
        ├── advisories.txt / advisories.json     (CVE intelligence)
        └── access_control.txt                   (403 analysis summary)

Rules:
  - leads are classified into severity directories (CRITICAL..INFO)
  - every endpoint in api/hidden gets its own detail file
  - secret VALUES are always redacted; only hashes/redacted forms are stored
  - deterministic sorting everywhere; no timestamps in sort keys
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from zeroxdate.core.state_manager import StateManager
from zeroxdate.models import (
    Finding,
    FindingStatus,
    Severity,
)

SEVERITY_DIRS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEVERITY_RANK = {
    Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
    Severity.LOW: 3, Severity.INFO: 4, Severity.NONE: 5,
}

_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


def url_slug(url: str, *, max_len: int = 110) -> str:
    """Filesystem-safe slug for a URL (method-independent; caller prefixes)."""
    if not url:
        return "root"
    s = urlsplit(url)
    raw = f"{s.netloc}{s.path or '/'}"
    if s.query:
        raw += f"?{s.query}"
    slug = _SLUG_RE.sub("_", raw).strip("._")
    slug = re.sub(r"_+", "_", slug)
    return slug[:max_len] or "root"


def _finding_sort_key(f: Finding) -> tuple:
    return (_SEVERITY_RANK.get(f.severity, 9), f.category, f.title)


class DiscoveryStore:
    def __init__(self, state: StateManager, scan_id: str, scan_dir: Path):
        self.state = state
        self.scan_id = scan_id
        self.scan_dir = Path(scan_dir)
        self.root = self.scan_dir / "discovery"
        self.counts: dict[str, int] = {}

    # -- entry point ----------------------------------------------------------------

    def build(self) -> Path:
        if self.root.exists():
            import shutil

            shutil.rmtree(self.root)
        self.root.mkdir(parents=True)

        findings = self.state.get_findings(self.scan_id)
        endpoints = self.state.get_endpoints(self.scan_id)
        intel = self.state.get_endpoint_intel(self.scan_id)
        js_analyses = self.state.get_js_analyses(self.scan_id)
        assets = self.state.get_assets(self.scan_id)

        self._write_findings(findings)
        self._write_endpoints(endpoints, intel, findings)
        self._write_parameters(endpoints, intel, js_analyses)
        self._write_javascript(js_analyses)
        self._write_recon(assets)
        self._write_intel()
        self._write_index()
        return self.root

    # -- findings ---------------------------------------------------------------------

    def _finding_file(self, f: Finding, status_dir: Path, index: int) -> Path:
        sev = f.severity.value.upper()
        d = status_dir / sev
        d.mkdir(parents=True, exist_ok=True)
        cat = re.sub(r"[^A-Za-z0-9._-]+", "_", f.category)[:40]
        path = d / f"{index:03d}_{cat}_{f.id[:8]}.md"
        path.write_text(self._render_finding(f), encoding="utf-8")
        return path

    def _render_finding(self, f: Finding) -> str:
        lines = [
            f"# [{f.severity.value.upper()}][{f.status.value.upper()}] {f.title}",
            "",
            f"- id:         {f.id}",
            f"- category:   {f.category}",
            f"- severity:   {f.severity.value}",
            f"- status:     {f.status.value}",
            f"- confidence: {f.confidence.value}",
            f"- asset:      {f.asset}",
            f"- endpoint:   {f.endpoint}",
        ]
        if f.location:
            lines.append(f"- location:   {f.location}")
        if f.access_method:
            lines.append(f"- access:     {f.access_method}")
        lines.append(f"- tool:       {f.source_tool.value}")
        if f.cvss_vector:
            lines.append(f"- cvss:       {f.cvss_vector}")
        lines += ["", "## Description", "", f.description or "(none)", ""]
        if f.technical_details:
            lines += ["## Technical details", "", "```", f.technical_details, "```", ""]
        if f.repro_steps:
            lines += ["## Reproduction", ""]
            lines += [f"{i}. {s}" for i, s in enumerate(f.repro_steps, 1)]
            lines.append("")
        if f.expected_behavior:
            lines += ["## Expected behavior", "", f.expected_behavior, ""]
        if f.observed_behavior:
            lines += ["## Observed behavior", "", f.observed_behavior, ""]
        if f.exploitation_notes:
            lines += ["## Exploitation potential", "", f.exploitation_notes, ""]
        if f.impact:
            lines += ["## Impact", "", f.impact, ""]
        if f.remediation:
            lines += ["## Remediation", "", f.remediation, ""]
        if f.validator_notes:
            lines += ["## Validation", "", f.validator_notes, ""]
        if f.references:
            lines += ["## References", ""] + [f"- {r}" for r in f.references] + [""]
        if f.evidence_ids:
            lines += ["## Evidence", ""] + [f"- {e}" for e in f.evidence_ids] + [""]
        return "\n".join(lines)

    def _write_findings(self, findings: list[Finding]) -> None:
        ordered = sorted(findings, key=_finding_sort_key)
        confirmed = [f for f in ordered if f.status == FindingStatus.CONFIRMED]
        leads = [f for f in ordered if f.status == FindingStatus.LEAD]
        other = [f for f in ordered
                 if f.status not in (FindingStatus.CONFIRMED, FindingStatus.LEAD)]

        fdir = self.root / "findings"
        fdir.mkdir(parents=True, exist_ok=True)

        for label, group in (("confirmed", confirmed), ("leads", leads), ("other", other)):
            if not group:
                continue
            status_dir = fdir / label
            status_dir.mkdir(parents=True, exist_ok=True)
            index_lines = [f"# {label.upper()} findings — sorted: severity > category > title",
                           f"# format: SEVERITY | CATEGORY | TITLE | ENDPOINT | FILE", ""]
            per_sev: dict[str, int] = {}
            for f in group:
                sev = f.severity.value.upper()
                per_sev[sev] = per_sev.get(sev, 0) + 1
                # Number findings within their severity directory.
                idx = per_sev[sev]
                rel = self._finding_file(f, status_dir, idx)
                index_lines.append(
                    f"{sev:<8} | {f.category} | {f.title[:80]} | {f.endpoint or f.asset or '-'} | "
                    f"{rel.relative_to(self.root)}")
            (status_dir.parent / f"{label}_index.txt").write_text(
                "\n".join(index_lines) + "\n", encoding="utf-8")
            self.counts[f"findings_{label}"] = len(group)
        if not any(self.counts.get(f"findings_{k}") for k in ("confirmed", "leads", "other")):
            (fdir / "confirmed_index.txt").write_text("(no findings)\n", encoding="utf-8")

    # -- endpoints ----------------------------------------------------------------------

    def _endpoint_record(self, ep: Any, intel: dict, findings: list[Finding]) -> str:
        lines = [
            "ENDPOINT RECORD",
            "===============",
            f"url:            {ep.url}",
            f"method:         {ep.method}",
            f"status:         {ep.status if ep.status is not None else '-'}",
            f"classification: {getattr(ep.classification, 'value', ep.classification)}",
            f"api:            {'yes' if ep.is_api else 'no'}",
            f"host:           {ep.host}",
            f"path:           {ep.path}",
            f"params:         {', '.join(sorted(ep.params)) if ep.params else '-'}",
            f"sources:        {', '.join(sorted({s.value for s in ep.sources}))}",
            f"confidence:     {ep.confidence.value}",
            f"priority:       {ep.priority:.1f}",
            f"first_seen:     {ep.first_seen.isoformat()}",
            f"last_seen:      {ep.last_seen.isoformat()}",
        ]
        if ep.redirect:
            lines.append(f"redirect:       {ep.redirect}")
        if ep.auth_indicators:
            lines.append(f"auth:           {'; '.join(ep.auth_indicators)}")
        if ep.discovery_notes:
            lines.append(f"notes:          {ep.discovery_notes}")
        if intel:
            lines += ["", "RESPONSE INTELLIGENCE", "--------------------"]
            for k in ("timing_ms", "body_hash", "baseline_stable", "baseline_note",
                      "error_message"):
                if k in intel:
                    lines.append(f"{k + ':':<16}{intel[k]}")
            if intel.get("cookie_flags"):
                lines.append(f"cookie_flags:   {intel['cookie_flags']}")
            if intel.get("param_categories"):
                lines.append("param_categories:")
                for pname, cats in sorted(intel["param_categories"].items()):
                    lines.append(f"  {pname:<16}-> {', '.join(cats)}")
        related = [f for f in findings
                   if f.endpoint and ep.url and (f.endpoint == ep.url
                                                 or f.endpoint.rstrip("/") == ep.url.rstrip("/"))]
        if related:
            lines += ["", "RELATED FINDINGS", "----------------"]
            for f in sorted(related, key=_finding_sort_key):
                lines.append(f"- [{f.status.value.upper()}][{f.severity.value.upper()}] "
                             f"{f.category} — {f.title[:90]} ({f.id})")
        return "\n".join(lines) + "\n"

    def _write_endpoints(self, endpoints: list[Any], intel: dict,
                         findings: list[Finding]) -> None:
        edir = self.root / "endpoints"
        edir.mkdir(parents=True, exist_ok=True)

        def host_path_key(ep: Any) -> tuple:
            return ((ep.host or "").lower(), (ep.path or "").lower(), ep.method)

        ordered = sorted(endpoints, key=host_path_key)

        # Categorize: api > hidden (brute-forced) > discovered.
        api_eps, hidden_eps, discovered_eps = [], [], []
        for ep in ordered:
            sources = {s.value for s in ep.sources}
            if ep.is_api:
                api_eps.append(ep)
            elif "ffuf" in sources:
                hidden_eps.append(ep)
            else:
                discovered_eps.append(ep)

        def write_category(name: str, eps: list[Any], per_endpoint_files: bool) -> None:
            d = edir / name
            d.mkdir(parents=True, exist_ok=True)
            lines = [f"# {name.upper()} endpoints — sorted: host > path > method",
                     f"# total: {len(eps)}",
                     "# format: METHOD STATUS CLASS URL [params] [sources]", ""]
            for ep in eps:
                params_s = f"params={','.join(sorted(ep.params))}" if ep.params else ""
                src_s = f"[{', '.join(sorted({s.value for s in ep.sources}))}]"
                lines.append(
                    f"{ep.method:<6} {str(ep.status) if ep.status is not None else '-':<6} "
                    f"{getattr(ep.classification, 'value', '?'):<5} {ep.url}  {params_s} {src_s}".rstrip())
                if per_endpoint_files:
                    fname = f"{ep.method}_{ep.status if ep.status is not None else 'xxx'}_{url_slug(ep.url)}.txt"
                    (d / fname).write_text(
                        self._endpoint_record(ep, intel.get(ep.key, {}), findings),
                        encoding="utf-8")
            (d / "endpoints.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.counts[f"endpoints_{name}"] = len(eps)

        write_category("api", api_eps, per_endpoint_files=True)
        write_category("hidden", hidden_eps, per_endpoint_files=True)
        write_category("discovered", discovered_eps, per_endpoint_files=False)

        # Full inventory.
        all_lines = ["# ALL endpoints — sorted: host > path > method",
                     f"# total: {len(ordered)} (api: {len(api_eps)}, hidden: {len(hidden_eps)}, "
                     f"discovered: {len(discovered_eps)})", ""]
        for ep in ordered:
            all_lines.append(
                f"{ep.method:<6} {str(ep.status) if ep.status is not None else '-':<6} "
                f"{getattr(ep.classification, 'value', '?'):<5} "
                f"{'API' if ep.is_api else '   '} {ep.url}")
        (edir / "all_endpoints.txt").write_text("\n".join(all_lines) + "\n", encoding="utf-8")
        self.counts["endpoints_total"] = len(ordered)

    # -- parameters -----------------------------------------------------------------------

    def _write_parameters(self, endpoints: list[Any], intel: dict,
                          js_analyses: list[Any]) -> None:
        pdir = self.root / "parameters"
        (pdir / "by_endpoint").mkdir(parents=True, exist_ok=True)

        txt_lines = ["# PARAMETER DISCOVERY — sorted: endpoint URL > parameter",
                     "# categories are heuristic investigation hints, not verdicts", ""]
        json_out: dict[str, Any] = {}
        total = 0

        def endpoint_params(ep: Any) -> dict[str, list[str]]:
            i = intel.get(ep.key, {}) or {}
            cats = dict(i.get("param_categories", {}) or {})
            params = dict(ep.params or {})
            for p in i.get("discovered_params", []) or []:
                params.setdefault(p, "")
            names = sorted(set(params) | set(cats))
            return {n: cats.get(n, []) for n in names}

        for ep in sorted(endpoints, key=lambda e: ((e.host or "").lower(),
                                                   (e.path or "").lower(), e.method)):
            params = endpoint_params(ep)
            if not params:
                continue
            txt_lines.append(ep.url)
            width = max(len(n) for n in params) + 2
            per_file = [f"# parameters for {ep.url}", ""]
            for name in sorted(params):
                cats = params[name]
                cat_s = f"  -> {', '.join(cats)}" if cats else ""
                txt_lines.append(f"  {name.ljust(width)}{cat_s}")
                per_file.append(f"{name}{cat_s}")
                json_out.setdefault(ep.url, {})[name] = cats
                total += 1
            txt_lines.append("")
            slug = url_slug(ep.url)
            (pdir / "by_endpoint" / f"{slug}.txt").write_text(
                "\n".join(per_file) + "\n", encoding="utf-8")

        # JS-observed parameters.
        js_params: dict[str, list[str]] = {}
        for a in js_analyses or []:
            for p in getattr(a, "params", []) or []:
                js_params.setdefault(p, []).append(a.js_url)
        if js_params:
            txt_lines.append("# PARAMETERS OBSERVED IN JAVASCRIPT")
            for name in sorted(js_params):
                files = sorted({f for f in js_params[name] if f})
                txt_lines.append(f"  {name:<24} <- {', '.join(files[:3])}")
                total += 1
            txt_lines.append("")

        (pdir / "parameters.txt").write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
        (pdir / "parameters.json").write_text(
            json.dumps(json_out, indent=1), encoding="utf-8")
        self.counts["parameters_total"] = total

    # -- javascript -------------------------------------------------------------------------

    def _write_javascript(self, js_analyses: list[Any]) -> None:
        jdir = self.root / "javascript"
        for sub in ("secrets", "endpoints", "dependencies", "source_sinks"):
            (jdir / sub).mkdir(parents=True, exist_ok=True)

        # secrets (REDACTED only)
        secrets, seen = [], set()
        endpoints_by_js: dict[str, list[str]] = {}
        deps, dep_seen = [], set()
        sinks: list[dict] = []
        for a in js_analyses or []:
            for s in getattr(a, "secrets", []) or []:
                if s.value_hash in seen:
                    continue
                seen.add(s.value_hash)
                secrets.append(s)
            for e in getattr(a, "endpoints", []) or []:
                endpoints_by_js.setdefault(e, []).append(a.js_url)
            for d in getattr(a, "dependencies", []) or []:
                key = f"{d.name}@{d.version}"
                if key in dep_seen:
                    continue
                dep_seen.add(key)
                deps.append(d)
            for ss in getattr(a, "source_sink", []) or []:
                sinks.append({"file": a.js_url, **ss.model_dump()})

        secrets.sort(key=lambda s: (s.kind, s.file_url or s.local_path, s.line or 0))
        slines = ["# JS SECRET CANDIDATES (UNVALIDATED LEADS)",
                  "# sorted: kind > file > line — values REDACTED; validate before reporting",
                  "# format: KIND | REDACTED | FILE:LINE | TOOL | CONFIDENCE", ""]
        for s in secrets:
            loc = f"{s.file_url or s.local_path}:{s.line}" if (s.file_url or s.local_path) else "-"
            slines.append(f"{s.kind:<20} | {s.value_redacted:<24} | {loc} | "
                          f"{s.tool.value} | {s.confidence.value}")
        (jdir / "secrets" / "secrets.txt").write_text("\n".join(slines) + "\n", encoding="utf-8")
        (jdir / "secrets" / "secrets.json").write_text(json.dumps(
            [s.model_dump() for s in secrets], indent=1, default=str), encoding="utf-8")
        self.counts["js_secrets"] = len(secrets)

        # endpoints referenced in JS
        elines = ["# JS-REFERENCED ENDPOINTS — sorted alphabetically", ""]
        for e in sorted(endpoints_by_js):
            elines.append(f"{e}  <- {', '.join(sorted(set(endpoints_by_js[e]))[:3])}")
        (jdir / "endpoints" / "endpoints.txt").write_text("\n".join(elines) + "\n", encoding="utf-8")
        (jdir / "endpoints" / "endpoints.json").write_text(json.dumps(
            endpoints_by_js, indent=1), encoding="utf-8")
        self.counts["js_endpoints"] = len(endpoints_by_js)

        # dependencies
        dlines = ["# JS DEPENDENCIES — sorted: name > version",
                  "# vulnerable flag only when an advisory source confirmed it", ""]
        for d in sorted(deps, key=lambda x: (x.name, x.version)):
            vuln = ""
            if d.vulnerable:
                vuln = f"  VULNERABLE: {', '.join(d.cve[:5])}"
            dlines.append(f"{d.name:<30} {d.version:<15} {d.tool.value}{vuln}")
        (jdir / "dependencies" / "dependencies.txt").write_text("\n".join(dlines) + "\n", encoding="utf-8")
        (jdir / "dependencies" / "dependencies.json").write_text(json.dumps(
            [d.model_dump() for d in deps], indent=1, default=str), encoding="utf-8")
        self.counts["js_dependencies"] = len(deps)

        # source/sink leads
        knlines = ["# SOURCE/SINK LEADS (heuristic; not taint-proven)",
                   "# sorted: file > line > kind", ""]
        for s in sorted(sinks, key=lambda x: (x.get("file", ""), x.get("line", 0), x.get("kind", ""))):
            knlines.append(f"{s.get('file', '-')}:{s.get('line', '?')} [{s.get('kind')}] "
                           f"{s.get('source', '')} -> {s.get('sink', '')}")
        (jdir / "source_sinks" / "source_sinks.txt").write_text("\n".join(knlines) + "\n", encoding="utf-8")
        (jdir / "source_sinks" / "source_sinks.json").write_text(
            json.dumps(sinks, indent=1, default=str), encoding="utf-8")
        self.counts["js_source_sinks"] = len(sinks)

    # -- recon ----------------------------------------------------------------------------------

    def _write_recon(self, assets: list[Any]) -> None:
        rdir = self.root / "recon"
        rdir.mkdir(parents=True, exist_ok=True)

        subdomains = sorted({a.value for a in assets if a.kind == "subdomain"})
        hosts = sorted({a.value for a in assets if a.kind in ("host", "domain")})
        (rdir / "subdomains.txt").write_text(
            "# SUBDOMAINS (sorted)\n" + "\n".join(subdomains) + ("\n" if subdomains else " (none)\n"),
            encoding="utf-8")
        (rdir / "hosts.txt").write_text(
            "# HOSTS (sorted)\n" + "\n".join(hosts) + ("\n" if hosts else " (none)\n"),
            encoding="utf-8")
        self.counts["recon_subdomains"] = len(subdomains)
        self.counts["recon_hosts"] = len(hosts)

        # Ports (from opt-in port-scan checkpoint).
        port_cp = self.state.get_checkpoint(self.scan_id, "web", "port_scan") or {}
        port_lines = ["# OPEN PORTS (opt-in port scan; sorted: host > port)", ""]
        for host in sorted((port_cp.get("hosts") or {})):
            for svc in sorted(port_cp["hosts"][host]):
                port_lines.append(f"{host}  {svc}")
        (rdir / "ports.txt").write_text("\n".join(port_lines) + "\n", encoding="utf-8")

        # DNS records (from checkpoints).
        dns_lines = ["# DNS RECORDS (sorted: type > value)", ""]
        for key in ("dns_A", "dns_AAAA", "dns_CNAME", "dns_MX", "dns_TXT", "dns_NS"):
            rec = self.state.get_checkpoint(self.scan_id, "web", key)
            if isinstance(rec, dict) and rec.get("value"):
                dns_lines.append(f"{rec.get('rtype', '?'):<6} {rec['value']}")
        (rdir / "dns.txt").write_text("\n".join(dns_lines) + "\n", encoding="utf-8")

    # -- intel ------------------------------------------------------------------------------------

    def _write_intel(self) -> None:
        idir = self.root / "intel"
        idir.mkdir(parents=True, exist_ok=True)

        advisories = self.state.get_checkpoint(self.scan_id, "intel", "advisories") or []
        alines = ["# CVE / EXPLOIT INTELLIGENCE (public advisory correlation)",
                  "# 0xDATE never executes exploit code; references are for human review",
                  "# sorted: applicability > severity > id", ""]
        def adv_key(a: dict) -> tuple:
            applic = {"version-match": 0, "technology-match": 1}.get(a.get("applicability", ""), 2)
            return (applic, a.get("severity", ""), a.get("id", ""))
        for a in sorted(advisories, key=adv_key):
            alines.append(
                f"{a.get('id', '?'):<24} {a.get('severity', '-'):<10} "
                f"{a.get('applicability', '?'):<18} {a.get('package', '-')}@{a.get('matched_version', '-')} "
                f"[{a.get('source', '?')}] {str(a.get('summary', ''))[:80]}")
        (idir / "advisories.txt").write_text("\n".join(alines) + "\n", encoding="utf-8")
        (idir / "advisories.json").write_text(json.dumps(advisories, indent=1), encoding="utf-8")
        self.counts["intel_advisories"] = len(advisories)

        ac = self.state.get_checkpoint(self.scan_id, "analysis", "access_control")
        if isinstance(ac, dict):
            lines = ["# ACCESS-CONTROL ANALYSIS SUMMARY", ""]
            for k, v in ac.items():
                lines.append(f"{k}: {v}")
            lines += ["", "A 403 is an investigation lead, not proof of a bypass.",
                      "Only documented non-destructive route variations are applied.", ""]
            (idir / "access_control.txt").write_text("\n".join(lines), encoding="utf-8")

    # -- index --------------------------------------------------------------------------------------

    def _write_index(self) -> None:
        lines = [
            "# 0xDATE Discovery Store",
            "",
            f"scan: {self.scan_id}",
            "",
            "## Contents",
            "",
            "| path | what | count |",
            "|---|---|---|",
            f"| `findings/confirmed/<SEV>/` | confirmed findings, one file each, severity dirs | {self.counts.get('findings_confirmed', 0)} |",
            f"| `findings/leads/<SEV>/` | potential leads, one file each, severity dirs | {self.counts.get('findings_leads', 0)} |",
            f"| `endpoints/api/` | API endpoints (+ per-endpoint files) | {self.counts.get('endpoints_api', 0)} |",
            f"| `endpoints/hidden/` | brute-forced/hidden endpoints (+ per-endpoint files) | {self.counts.get('endpoints_hidden', 0)} |",
            f"| `endpoints/discovered/` | crawled/JS/historical endpoints | {self.counts.get('endpoints_discovered', 0)} |",
            f"| `endpoints/all_endpoints.txt` | full sorted inventory | {self.counts.get('endpoints_total', 0)} |",
            f"| `parameters/` | per-endpoint + JS-observed parameters | {self.counts.get('parameters_total', 0)} |",
            f"| `javascript/secrets/` | JS secret candidates (REDACTED) | {self.counts.get('js_secrets', 0)} |",
            f"| `javascript/endpoints/` | JS-referenced endpoints | {self.counts.get('js_endpoints', 0)} |",
            f"| `javascript/dependencies/` | JS dependencies | {self.counts.get('js_dependencies', 0)} |",
            f"| `javascript/source_sinks/` | source/sink leads | {self.counts.get('js_source_sinks', 0)} |",
            f"| `recon/` | subdomains, hosts, ports, DNS | {self.counts.get('recon_subdomains', 0)} subdomains |",
            f"| `intel/` | CVE advisories + access-control summary | {self.counts.get('intel_advisories', 0)} advisories |",
            "",
            "## Reading order",
            "",
            "1. `../report/assessment.md` — the full narrative assessment",
            "2. `findings/leads/<SEV>/` — verify leads by severity (HIGH first)",
            "3. `endpoints/api/` + `parameters/` — the attack surface to investigate",
            "4. `javascript/secrets/` — validate any real-looking credentials",
            "",
        ]
        (self.root / "index.md").write_text("\n".join(lines), encoding="utf-8")