"""End-to-end orchestration tests against the local mock application.

These run the FULL pipeline (scope -> engines -> correlation -> reports)
against 127.0.0.1 with external tools skipped (fast, deterministic).
Marked `integration`.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from zeroxdate.models import FindingStatus, ScanStatus, Severity

pytestmark = pytest.mark.integration


def run(coro):
    return asyncio.run(coro)


@pytest.fixture()
def orchestrator_run(scan_config, mock_app, tmp_path):
    """Run a full safe-profile scan against the mock app; return outcome + state."""
    from zeroxdate.core.state_manager import StateManager
    from zeroxdate.orchestrator import Orchestrator

    state = StateManager(db_path=tmp_path / "e2e.db")
    orch = Orchestrator(scan_config, state=state, dashboard=None, generate_reports=True)
    outcome = run(orch.run_target(mock_app.base_url))
    yield outcome, state
    state.close()


class TestFullScan:
    def test_scan_completes(self, orchestrator_run):
        outcome, _ = orchestrator_run
        assert outcome.status in (ScanStatus.COMPLETED, ScanStatus.INTERRUPTED)
        assert outcome.scan_id

    def test_endpoints_discovered(self, orchestrator_run):
        outcome, state = orchestrator_run
        eps = state.get_endpoints(outcome.scan_id)
        urls = {e.url for e in eps}
        # JS-derived + html-crawl + sitemap endpoints must appear.
        assert any("/api/users" in u for u in urls)
        assert any("/admin" in u for u in urls)
        assert any("/login" in u for u in urls)
        assert any("/graphql" in u for u in urls)
        assert outcome.stats.endpoints > 0

    def test_js_pipeline(self, orchestrator_run):
        outcome, state = orchestrator_run
        js_files = state.get_js_files(outcome.scan_id)
        assert any("app.js" in j.url for j in js_files)
        downloaded = [j for j in js_files if j.local_path]
        assert downloaded, "app.js should be downloaded"
        # Content hash present.
        assert all(j.sha256 for j in downloaded)
        # Analysis stored.
        analyses = state.get_js_analyses(outcome.scan_id)
        assert analyses
        a = next(a for a in analyses if "app.js" in a.js_url)
        assert a.endpoints  # extracted API routes
        assert a.secrets  # AKIA key lead
        assert a.dependencies  # jquery/lodash

    def test_sourcemap_discovered(self, orchestrator_run):
        outcome, state = orchestrator_run
        js_files = state.get_js_files(outcome.scan_id)
        assert any(j.url.endswith(".map") for j in js_files)

    def test_cors_finding_confirmed(self, orchestrator_run):
        outcome, state = orchestrator_run
        findings = state.get_findings(outcome.scan_id)
        cors = [f for f in findings if f.category in ("cors_credentials", "cors_misconfiguration")]
        assert cors, "CORS reflection on /api/cors must be detected"
        f = cors[0]
        assert f.status == FindingStatus.CONFIRMED  # two-origin validation passed
        assert f.severity == Severity.HIGH  # credentials allowed
        assert f.evidence_ids, "CORS finding must carry evidence"

    def test_docs_exposure_findings(self, orchestrator_run):
        outcome, state = orchestrator_run
        findings = state.get_findings(outcome.scan_id)
        cats = {f.category for f in findings}
        assert "api_docs_exposure" in cats  # /swagger.json
        assert "graphql_introspection" in cats

    def test_error_disclosure_finding(self, orchestrator_run):
        outcome, state = orchestrator_run
        findings = state.get_findings(outcome.scan_id)
        assert any(f.category == "information_disclosure" for f in findings)

    def test_exposed_files_findings(self, orchestrator_run):
        outcome, state = orchestrator_run
        findings = state.get_findings(outcome.scan_id)
        titles = " ".join(f.title.lower() for f in findings)
        assert ".env" in titles or "environment file" in titles
        assert "git" in titles

    def test_header_findings(self, orchestrator_run):
        outcome, state = orchestrator_run
        findings = state.get_findings(outcome.scan_id)
        cats = {f.category for f in findings}
        # Mock site sends no CSP / hardening headers.
        assert "missing_csp" in cats or "missing_security_headers" in cats

    def test_method_misconfiguration(self, orchestrator_run):
        outcome, state = orchestrator_run
        findings = state.get_findings(outcome.scan_id)
        assert any(f.category == "method_misconfiguration" for f in findings)

    def test_leads_never_auto_confirmed(self, orchestrator_run):
        outcome, state = orchestrator_run
        findings = state.get_findings(outcome.scan_id)
        for f in findings:
            if f.status == FindingStatus.CONFIRMED:
                # Every confirmed finding must have validation notes + evidence or raw.
                assert f.validator_notes or f.evidence_ids or f.raw_request, \
                    f"confirmed finding without validation basis: {f.title}"

    def test_correlation_records_created(self, orchestrator_run):
        outcome, state = orchestrator_run
        corrs = state.get_correlations(outcome.scan_id)
        assert corrs, "correlation should link js->endpoint->finding chains"

    def test_reports_generated(self, orchestrator_run):
        outcome, state = orchestrator_run
        assert outcome.report_dir
        report_dir = Path(outcome.report_dir)
        assert (report_dir / "report.html").exists()
        assert (report_dir / "report.md").exists()
        assert (report_dir / "report.json").exists()
        assert (report_dir / "findings.csv").exists()
        data = json.loads((report_dir / "report.json").read_text())
        assert data["scan"]["scan_id"] == outcome.scan_id

    def test_evidence_and_raw_dirs(self, orchestrator_run):
        outcome, _ = orchestrator_run
        scan_dir = Path(scan_config_dir(outcome))
        assert (scan_dir / "javascript" / "raw").exists()
        assert (scan_dir / "evidence").exists()
        # Spec-mandated JS artifacts exist after a JS analysis.
        js_root = scan_dir / "javascript"
        assert (js_root / "endpoints.json").exists()
        assert (js_root / "secrets_candidates.json").exists()
        assert (js_root / "javascript_report.md").exists()

    def test_state_persisted(self, orchestrator_run):
        outcome, state = orchestrator_run
        scan = state.get_scan(outcome.scan_id)
        assert scan is not None
        assert scan["status"] in (ScanStatus.COMPLETED.value, ScanStatus.INTERRUPTED.value)
        assert state.integrity_check()

    def test_tasks_recorded(self, orchestrator_run):
        outcome, state = orchestrator_run
        tasks = state.tasks_for_scan(outcome.scan_id)
        engines = {t["engine"] for t in tasks}
        assert {"web", "js", "endpoint", "api"} <= engines
        completed = [t for t in tasks if t["status"] == "completed"]
        assert len(completed) > 5

    def test_post_engine_stages_run(self, orchestrator_run):
        """v0.2: access-control + attack-surface checkpoints exist after a scan."""
        outcome, state = orchestrator_run
        ac = state.get_checkpoint(outcome.scan_id, "analysis", "access_control")
        assert ac is not None and "protected_endpoints_analyzed" in ac
        surface = state.get_checkpoint(outcome.scan_id, "analysis", "attack_surface")
        assert surface is not None and surface.get("totals", {}).get("endpoints", 0) > 0
        # Offline mode: intel checkpoint exists with notes (no network calls).
        advisories = state.get_checkpoint(outcome.scan_id, "intel", "advisories")
        assert advisories is not None
        # Endpoint intel (response intelligence) recorded for probed endpoints.
        intel = state.get_endpoint_intel(outcome.scan_id)
        assert intel, "endpoint response intelligence expected"
        sample = next(iter(intel.values()))
        assert "timing_ms" in sample

    def test_assessment_md_in_report(self, orchestrator_run):
        outcome, state = orchestrator_run
        assert outcome.report_dir
        assessment = Path(outcome.report_dir) / "assessment.md"
        assert assessment.exists()
        text = assessment.read_text(encoding="utf-8")
        assert "0xDATE Assessment" in text
        assert "Attack-surface map" in text
        assert "CVE & exploit intelligence" in text


class TestScopeEnforcementE2E:
    def test_out_of_scope_redirect_not_followed(self, mock_app, tmp_path):
        """The mock's /redirect-out points to evil.example.com; the client must block it."""
        from zeroxdate.core.http_client import AsyncRateLimiter, ScopedHTTPClient
        from zeroxdate.core.scope_manager import ScopeManager

        scope = ScopeManager.from_target(mock_app.base_url, allow_private=True)

        async def go():
            async with ScopedHTTPClient(scope, rate_limiter=AsyncRateLimiter(50)) as client:
                return await client.get(f"{mock_app.base_url}/redirect-out", follow_redirects=True)

        result = run(go())
        assert result.error.startswith("redirect blocked")
        assert "evil.example.com" not in result.url

    def test_private_target_proceeds_with_warning(self, mock_app, tmp_path):
        """Private/loopback targets are allowed (explicitly targeted) with a warning."""
        from zeroxdate.core.state_manager import StateManager
        from zeroxdate.config import ScanConfig
        from zeroxdate.orchestrator import Orchestrator

        cfg = ScanConfig(targets=[mock_app.base_url], output_dir=str(tmp_path / "r"),
                         scope_in=[], subdomain_scan=False, browser=False, offline=True,
                         skip_tools=["gau", "waybackurls", "waymore", "katana", "nuclei",
                                     "subfinder", "dnsx", "httpx", "wafw00f", "sqlmap",
                                     "dalfox", "arjun", "retire", "gitleaks", "osv_scanner",
                                     "trivy", "syft", "jsluice", "ffuf"])
        state = StateManager(db_path=tmp_path / "scope.db")
        orch = Orchestrator(cfg, state=state, generate_reports=False)
        outcome = run(orch.run_target(mock_app.base_url))
        assert outcome.status != ScanStatus.FAILED
        assert any("private" in w.lower() for w in outcome.errors)  # warning recorded
        state.close()


class TestResume:
    def test_resume_skips_completed_tasks(self, mock_app, tmp_path, scan_config):
        from zeroxdate.config import ScanConfig
        from zeroxdate.core.state_manager import StateManager, new_scan_id
        from zeroxdate.models import TaskStatus
        from zeroxdate.orchestrator import Orchestrator

        state = StateManager(db_path=tmp_path / "resume.db")
        scan_id = new_scan_id()
        state.create_scan(mock_app.base_url, scan_config.profile, scan_config.to_dict(), scan_id)
        # Pretend the js engine's download task already completed.
        state.ensure_task(scan_id, "js", "download_scripts")
        state.finish_task(scan_id, "js", "download_scripts", TaskStatus.COMPLETED)

        scan_config.output_dir = str(tmp_path / "results")
        orch = Orchestrator(scan_config, state=state, generate_reports=False)
        outcome = run(orch.run_target("", resume_scan_id=scan_id))
        assert outcome.scan_id == scan_id
        tasks = state.tasks_for_scan(scan_id)
        download = next(t for t in tasks if t["name"] == "download_scripts")
        assert download["status"] == TaskStatus.COMPLETED.value
        # Other tasks ran fresh.
        assert any(t["engine"] == "web" and t["status"] == "completed" for t in tasks)
        state.close()


def scan_config_dir(outcome) -> str:
    # Report dir is results/<scan_id>/report -> the scan dir is its parent.
    return str(Path(outcome.report_dir).parent)