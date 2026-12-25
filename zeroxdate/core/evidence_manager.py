"""Evidence management: preserve raw material backing every observation.

Layout under results/<scan_id>/:
  raw/                  tool stdout/stderr (written by ToolExecutor)
  evidence/             curated evidence files (captures, screenshots, notes)
  javascript/
    raw/                downloaded JavaScript files
    source_maps/        discovered source maps
    analysis/           per-file analysis artifacts
    endpoints.json      aggregated JS-derived endpoints
    parameters.json     aggregated parameter names
    secrets_candidates.json  aggregated (UNVALIDATED) secret leads
    dependencies.json   aggregated dependency inventory
    source_sinks.json   aggregated source/sink leads
    javascript_report.md    JS engine markdown report
  report/               generated reports (assessment.md, report.html, ...)

Every Evidence row is indexed in SQLite so reports can link back to files.
Secret material is redacted before storage (models.Evidence validator).
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Optional

from zeroxdate.core.state_manager import StateManager
from zeroxdate.logger import get_logger
from zeroxdate.models import Evidence, EvidenceKind, Finding

log = get_logger("evidence")


class EvidenceManager:
    def __init__(self, scan_dir: Path, state: StateManager, scan_id: str):
        self.scan_dir = Path(scan_dir)
        self.state = state
        self.scan_id = scan_id
        (self.scan_dir / "raw").mkdir(parents=True, exist_ok=True)
        (self.scan_dir / "evidence").mkdir(parents=True, exist_ok=True)
        self.js_root().mkdir(parents=True, exist_ok=True)
        self.js_raw_dir().mkdir(parents=True, exist_ok=True)
        self.js_maps_dir().mkdir(parents=True, exist_ok=True)
        self.js_analysis_dir().mkdir(parents=True, exist_ok=True)
        (self.scan_dir / "report").mkdir(parents=True, exist_ok=True)

    # -- storage ---------------------------------------------------------------

    def _unique_path(self, name: str, subdir: str) -> Path:
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in name)[:120]
        base = self.scan_dir / subdir
        base.mkdir(parents=True, exist_ok=True)
        candidate = base / safe
        n = 1
        while candidate.exists():
            candidate = base / f"{candidate.stem}-{n}{candidate.suffix}"
            n += 1
        return candidate

    def store_text(self, name: str, content: str, subdir: str = "evidence") -> str:
        path = self._unique_path(name, subdir)
        path.write_text(content, encoding="utf-8")
        try:
            return str(path.relative_to(self.scan_dir))
        except ValueError:
            return str(path)

    def store_bytes(self, name: str, data: bytes, subdir: str = "evidence") -> str:
        path = self._unique_path(name, subdir)
        path.write_bytes(data)
        try:
            return str(path.relative_to(self.scan_dir))
        except ValueError:
            return str(path)

    def store_exchange(self, name: str, rendered: str) -> str:
        return self.store_text(name, rendered)

    # -- registration ------------------------------------------------------------

    def register(self, kind: EvidenceKind | str, title: str, path: str = "",
                 content: str = "") -> Evidence:
        seed = f"{self.scan_id}|{title}|{path}|{time.time_ns()}"
        evidence_id = "EV-" + hashlib.sha256(seed.encode()).hexdigest()[:16]
        ev = Evidence(
            id=evidence_id,
            scan_id=self.scan_id,
            kind=kind if isinstance(kind, EvidenceKind) else EvidenceKind(kind),
            title=title,
            path=path,
            content=content,
        )
        self.state.add_evidence(self.scan_id, ev.id, ev.kind.value, ev.title, ev.path)
        return ev

    def link_to_finding(self, finding: Finding, ev: Evidence) -> Finding:
        if ev.id not in finding.evidence_ids:
            finding.evidence_ids.append(ev.id)
        self.state.upsert_finding(self.scan_id, finding)
        return finding

    def capture_http(self, title: str, exchange_render: str,
                     finding: Optional[Finding] = None) -> Evidence:
        path = self.store_text(f"{title}.http", exchange_render)
        ev = self.register(EvidenceKind.REQUEST_RESPONSE, title, path)
        if finding is not None:
            self.link_to_finding(finding, ev)
        return ev

    def note(self, title: str, content: str, finding: Optional[Finding] = None) -> Evidence:
        ev = self.register(EvidenceKind.NOTE, title, content=content[:5000])
        if finding is not None:
            self.link_to_finding(finding, ev)
        return ev

    # -- access --------------------------------------------------------------------

    def absolute_path(self, rel: str) -> Path:
        return self.scan_dir / rel

    def js_root(self) -> Path:
        return self.scan_dir / "javascript"

    def js_raw_dir(self) -> Path:
        return self.js_root() / "raw"

    def js_maps_dir(self) -> Path:
        return self.js_root() / "source_maps"

    def js_analysis_dir(self) -> Path:
        return self.js_root() / "analysis"

    def js_dir(self) -> Path:
        """Backwards-compatible alias: downloaded JS lives in javascript/raw/."""
        return self.js_raw_dir()

    def raw_dir(self) -> Path:
        return self.scan_dir / "raw"