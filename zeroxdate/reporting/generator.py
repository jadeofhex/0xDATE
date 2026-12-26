"""Report generation: HTML, Markdown, JSON, CSV.

Reads the full normalized state for a scan (findings, endpoints, JS analyses,
correlations, assets, evidence) and renders professional reports into
results/<scan_id>/report/.

Reporting principles:
  - confirmed findings and potential leads are ALWAYS separate sections
  - severity reflects demonstrated impact (risk engine), not scanner labels
  - every finding links to preserved evidence files
  - limitations and methodology are part of the report
"""

from __future__ import annotations

import csv
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from zeroxdate.core.state_manager import StateManager
from zeroxdate.logger import get_logger
from zeroxdate.models import Finding, FindingStatus, Severity
from zeroxdate.version import __version__

log = get_logger("reporting")

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#d97706",
    "low": "#2563eb",
    "info": "#64748b",
    "none": "#334155",
}


class ReportGenerator:
    def __init__(self, state: StateManager, scan_id: str, scan_dir: Path):
        self.state = state
        self.scan_id = scan_id
        self.scan_dir = Path(scan_dir)
        self.report_dir = self.scan_dir / "report"
        self.report_dir.mkdir(parents=True, exist_ok=True)
        self._env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html", "xml"]),
        )

    # -- data assembly ------------------------------------------------------------------

    def _collect(self) -> dict[str, Any]:
        scan = self.state.get_scan(self.scan_id) or {}
        stats = self.state.stats(self.scan_id)
        findings = self.state.get_findings(self.scan_id)
        confirmed = [f for f in findings if f.status == FindingStatus.CONFIRMED]
        leads = [f for f in findings if f.status == FindingStatus.LEAD]
        other = [f for f in findings if f.status not in (FindingStatus.CONFIRMED, FindingStatus.LEAD)]
        endpoints = self.state.get_endpoints(self.scan_id)
        js_files = self.state.get_js_files(self.scan_id)
        js_analyses = self.state.get_js_analyses(self.scan_id)
        correlations = self.state.get_correlations(self.scan_id)
        assets = self.state.get_assets(self.scan_id)
        tasks = self.state.tasks_for_scan(self.scan_id)
        fingerprint = self.state.get_checkpoint(self.scan_id, "web", "fingerprint") or {}
        tls = self.state.get_checkpoint(self.scan_id, "web", "tls") or {}

        evidence_rows = self.state.get_evidence(self.scan_id)

        # v0.2 intelligence sections (checkpoints written by the orchestrator).
        attack_surface = self.state.get_checkpoint(self.scan_id, "analysis", "attack_surface")
        if isinstance(attack_surface, dict):
            hosts = attack_surface.get("hosts") or {}
            table = []
            for host, hs in hosts.items():
                if not isinstance(hs, dict):
                    continue
                classes = hs.get("endpoints_by_class") or {}
                classes_str = ", ".join(f"{k}:{v}" for k, v in
                                        sorted(classes.items(), key=lambda kv: -kv[1])[:4])
                techs = hs.get("technologies") or []
                table.append({
                    "host": host,
                    "endpoints_total": hs.get("endpoints_total", 0),
                    "api_endpoints": hs.get("api_endpoints", 0),
                    "classes_str": classes_str,
                    "js_files": hs.get("js_files", 0),
                    "findings_confirmed": hs.get("findings_confirmed", 0),
                    "findings_leads": hs.get("findings_leads", 0),
                    "top_finding_severity": hs.get("top_finding_severity", ""),
                    "tech_str": ", ".join(str(t) for t in techs[:3]),
                })
            table.sort(key=lambda r: -r["endpoints_total"])
            attack_surface["hosts_table"] = table
            attack_surface.setdefault("totals", {})
        advisories = self.state.get_checkpoint(self.scan_id, "intel", "advisories") or []
        access_control = self.state.get_checkpoint(self.scan_id, "analysis", "access_control")
        wordlists = self.state.get_checkpoint(self.scan_id, "endpoint", "wordlists") or []

        # Flatten secret leads across all JS analyses (deduped by value hash).
        secret_leads: list[Any] = []
        seen_secret_hashes: set[str] = set()
        for a in js_analyses:
            for s in a.secrets:
                if s.value_hash and s.value_hash not in seen_secret_hashes:
                    seen_secret_hashes.add(s.value_hash)
                    secret_leads.append(s)

        started = scan.get("started_at") or time.time()
        finished = scan.get("finished_at") or time.time()

        return {
            "secret_leads": secret_leads,
            "scan": scan,
            "scan_id": self.scan_id,
            "target": scan.get("target", ""),
            "profile": scan.get("profile", "safe"),
            "status": scan.get("status", ""),
            "started_at": datetime.fromtimestamp(started, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "duration_s": int(finished - started),
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "stats": stats,
            "findings": findings,
            "confirmed": confirmed,
            "leads": leads,
            "other": other,
            "endpoints": endpoints,
            "js_files": js_files,
            "js_analyses": js_analyses,
            "correlations": correlations,
            "assets": assets,
            "tasks": tasks,
            "fingerprint": fingerprint,
            "tls": tls,
            "evidence": evidence_rows,
            "severity_colors": SEVERITY_COLORS,
            # v0.2 sections
            "attack_surface": attack_surface,
            "surface_totals": (attack_surface or {}).get("totals", {}),
            "advisories": advisories,
            "access_control": access_control,
            "wordlists": wordlists,
            "version": __version__,
            # v0.3: per-endpoint response/parameter intelligence (for sorted
            # parameters.txt export)
            "endpoint_intel": self.state.get_endpoint_intel(self.scan_id),
        }

    # -- generation -------------------------------------------------------------------------

    def generate_all(self) -> Path:
        data = self._collect()
        self._write_json(data)
        self._write_csv(data)
        self._write_html(data)
        self._write_markdown(data)
        self._write_assessment(data)
        self._write_txt(data)
        self._write_discovery_store()
        log.info("reports written to %s", self.report_dir)
        return self.report_dir

    def _write_discovery_store(self) -> None:
        """Categorized discovery tree (findings by severity, per-category
        endpoint dirs, JS secrets, recon, intel) under <scan_dir>/discovery/."""
        from zeroxdate.reporting.discovery_store import DiscoveryStore

        try:
            store = DiscoveryStore(self.state, self.scan_id, self.scan_dir)
            store.build()
        except Exception as exc:  # noqa: BLE001 - store failure must not lose reports
            log.warning("discovery store build failed: %s", exc)

    def _write_assessment(self, data: dict[str, Any]) -> None:
        """The headline deliverable: comprehensive Markdown assessment."""
        template = self._env.get_template("assessment.md.j2")
        md = template.render(**data)
        (self.report_dir / "assessment.md").write_text(md, encoding="utf-8")

    def _write_txt(self, data: dict[str, Any]) -> None:
        """Clean, sorted, readable TXT artifacts (one file per category)."""
        from zeroxdate.reporting import txt

        scan_id = data["scan_id"]
        target = data["target"]

        (self.report_dir / "findings.txt").write_text(
            txt.render_findings_txt(data["findings"], scan_id, target),
            encoding="utf-8",
        )
        (self.report_dir / "endpoints.txt").write_text(
            txt.render_endpoints_txt(data["endpoints"], scan_id, target),
            encoding="utf-8",
        )
        (self.report_dir / "parameters.txt").write_text(
            txt.render_parameters_txt(
                data["endpoints"], data.get("endpoint_intel") or {},
                data.get("js_analyses") or [], scan_id, target,
            ),
            encoding="utf-8",
        )
        (self.report_dir / "secrets.txt").write_text(
            txt.render_secrets_txt(data.get("js_analyses") or [], scan_id, target),
            encoding="utf-8",
        )

    def _write_json(self, data: dict[str, Any]) -> None:
        payload = {
            "scan": {k: v for k, v in data.items()
                     if k in ("scan_id", "target", "profile", "status", "started_at",
                              "duration_s", "generated_at")},
            "stats": data["stats"].__dict__,
            "findings": [json.loads(f.model_dump_json()) for f in data["findings"]],
            "endpoints": [json.loads(e.model_dump_json()) for e in data["endpoints"]],
            "js_files": [json.loads(j.model_dump_json()) for j in data["js_files"]],
            "js_analyses": [json.loads(a.model_dump_json()) for a in data["js_analyses"]],
            "correlations": [json.loads(c.model_dump_json()) for c in data["correlations"]],
            "assets": [json.loads(a.model_dump_json()) for a in data["assets"]],
            "tasks": data["tasks"],
            "fingerprint": data["fingerprint"],
            "tls": data["tls"],
            "evidence": data["evidence"],
            # v0.2 sections
            "attack_surface": data.get("attack_surface"),
            "advisories": data.get("advisories"),
            "access_control": data.get("access_control"),
            "wordlists": data.get("wordlists"),
            "endpoint_intel": self.state.get_endpoint_intel(self.scan_id),
        }
        (self.report_dir / "report.json").write_text(
            json.dumps(payload, indent=2, default=str), encoding="utf-8")

    def _write_csv(self, data: dict[str, Any]) -> None:
        path = self.report_dir / "findings.csv"
        fields = ["id", "status", "severity", "confidence", "category", "title",
                  "asset", "endpoint", "location", "access_method",
                  "exploitation_notes", "validated", "source_tool", "created_at"]
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields)
            writer.writeheader()
            for f in data["findings"]:
                row = {k: getattr(f, k, "") for k in fields}
                row["severity"] = f.severity.value
                row["status"] = f.status.value
                row["confidence"] = f.confidence.value
                row["validated"] = f.validated
                row["source_tool"] = f.source_tool.value
                row["created_at"] = f.created_at.isoformat()
                writer.writerow(row)

    def _write_html(self, data: dict[str, Any]) -> None:
        template = self._env.get_template("report.html.j2")
        html = template.render(**data)
        (self.report_dir / "report.html").write_text(html, encoding="utf-8")

    def _write_markdown(self, data: dict[str, Any]) -> None:
        template = self._env.get_template("report.md.j2")
        md = template.render(**data)
        (self.report_dir / "report.md").write_text(md, encoding="utf-8")