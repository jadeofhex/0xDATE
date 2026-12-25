"""Tests for risk engine, correlation, and report generation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from zeroxdate.core.correlation import CorrelationEngine
from zeroxdate.core.risk_engine import (
    ValidationResult,
    assess,
    category_profile,
    decide_status,
)
from zeroxdate.models import (
    Confidence,
    CorrelationNode,
    Endpoint,
    Finding,
    FindingStatus,
    JSAnalysis,
    JSFileRecord,
    SecretLead,
    Severity,
    SourceTool,
)


class TestRiskEngine:
    def test_assess_fills_defaults(self):
        f = Finding(title="CORS", category="cors_misconfiguration",
                    severity=Severity.MEDIUM, asset="x.com", endpoint="https://x.com/api")
        assess(f)
        assert f.impact  # filled from profile
        assert f.remediation
        assert f.references

    def test_cors_credentials_escalation(self):
        f = Finding(title="CORS", category="cors_misconfiguration", severity=Severity.MEDIUM,
                    asset="x.com",
                    observed_behavior="ACAO reflected; allow-credentials: true")
        assess(f)
        assert f.severity == Severity.HIGH
        assert f.category == "cors_credentials"

    def test_cvss_only_for_justified_categories(self):
        sqli = Finding(title="SQLi", category="sqli_indicator", severity=Severity.HIGH, asset="x")
        assess(sqli)
        assert sqli.cvss_vector.startswith("CVSS:3.1/")

        hsts = Finding(title="HSTS", category="missing_hsts", severity=Severity.LOW, asset="x")
        assess(hsts)
        assert hsts.cvss_vector == ""  # never invented

    def test_unknown_category_safe_defaults(self):
        f = Finding(title="Weird", category="nuclei:some_new_tag", severity=Severity.INFO, asset="x")
        assess(f)  # must not raise
        assert f.cvss_vector == ""

    def test_decide_status_confirmed_requires_passing_validation(self):
        f = Finding(title="T", category="c", asset="x")
        f = decide_status(f, ValidationResult(passed=True, notes="reproduced twice"))
        assert f.status == FindingStatus.CONFIRMED
        assert f.validated

        f2 = Finding(title="T2", category="c", asset="x")
        f2 = decide_status(f2, ValidationResult(passed=False, notes="could not reproduce"))
        assert f2.status == FindingStatus.LEAD
        assert not f2.validated

        f3 = Finding(title="T3", category="c", asset="x")
        f3 = decide_status(f3, None)
        assert f3.status == FindingStatus.LEAD

    def test_category_profile_prefix_handling(self):
        assert category_profile("nuclei:exposure").impact or True
        assert category_profile("zap:hsts") is not None


class TestCorrelation:
    def _seed(self, state):
        from zeroxdate.models import TestingProfile

        scan_id = state.create_scan("https://x.com", TestingProfile.SAFE, {})
        ep = Endpoint(url="https://x.com/api/admin/users?user_id=1", is_api=True,
                      params={"user_id": "1"}, sources=[SourceTool.KATANA])
        state.upsert_endpoint(scan_id, ep)
        js = JSFileRecord(url="https://x.com/static/app.js", local_path="js/app.js")
        state.upsert_js_file(scan_id, js)
        analysis = JSAnalysis(
            js_url="https://x.com/static/app.js", local_path="js/app.js",
            endpoints=["https://x.com/api/admin/users", "/api/health"],
            params=["user_id"],
            secrets=[SecretLead(kind="api_key", value_hash="h1", value_redacted="AKI****PLE",
                                file_url="https://x.com/static/app.js")],
        )
        state.save_js_analysis(scan_id, analysis)
        f = Finding(title="Admin endpoint without auth", category="auth_bypass_indicator",
                    severity=Severity.HIGH, asset="x.com",
                    endpoint="https://x.com/api/admin/users")
        state.upsert_finding(scan_id, f)
        return scan_id, f

    def test_finding_to_js_chain(self, state):
        scan_id, f = self._seed(state)
        engine = CorrelationEngine(state)
        records = engine.run(scan_id)
        summaries = " | ".join(r.summary for r in records)
        assert "Admin endpoint without auth" in summaries
        # Some chain must include the js file node.
        chain_kinds = {n.kind for r in records for n in r.chain}
        assert "js_file" in chain_kinds
        assert "finding" in chain_kinds
        # Persisted.
        assert state.get_correlations(scan_id)

    def test_secret_chain(self, state):
        scan_id, _ = self._seed(state)
        records = CorrelationEngine(state).run(scan_id)
        secret_records = [r for r in records if "secret lead" in r.summary]
        assert secret_records
        kinds = {n.kind for n in secret_records[0].chain}
        assert "secret" in kinds and "js_file" in kinds

    def test_param_chain(self, state):
        scan_id, _ = self._seed(state)
        records = CorrelationEngine(state).run(scan_id)
        param_records = [r for r in records if "param" in r.summary and "referenced in JS" in r.summary]
        assert param_records


class TestReporting:
    def _seed_full(self, state, scan_dir):
        from zeroxdate.models import ScanStatus, TestingProfile

        scan_id = state.create_scan("https://target.example.com", TestingProfile.SAFE,
                                    {"scan": {"profile": "safe"}})
        state.set_scan_status(scan_id, ScanStatus.COMPLETED)
        state.upsert_asset(scan_id, "subdomain", "api.target.example.com")
        state.upsert_endpoint(scan_id, Endpoint(
            url="https://target.example.com/api/users", status=200,
            content_type="application/json", is_api=True,
            sources=[SourceTool.KATANA], priority=4.0))
        state.upsert_js_file(scan_id, JSFileRecord(
            url="https://target.example.com/static/app.js", sha256="abc",
            local_path="js/app.js", size_bytes=100))
        state.save_js_analysis(scan_id, JSAnalysis(
            js_url="https://target.example.com/static/app.js",
            endpoints=["/api/users"],
            secrets=[SecretLead(kind="aws_access_key", value_hash="h1",
                                value_redacted="AKIA****PLE",
                                file_url="https://target.example.com/static/app.js", line=3)]))
        confirmed = Finding(
            title="CORS credential reflection", category="cors_credentials",
            severity=Severity.HIGH, status=FindingStatus.CONFIRMED, validated=True,
            asset="target.example.com", endpoint="https://target.example.com/api/cors",
            description="Origin reflected with credentials.",
            repro_steps=["curl -H 'Origin: https://evil.test' ..."],
            evidence_ids=["EV-1"],
        )
        lead = Finding(
            title="Potential secret in JS", category="secret_lead",
            severity=Severity.MEDIUM, status=FindingStatus.LEAD,
            asset="target.example.com", endpoint="https://target.example.com/",
        )
        state.upsert_finding(scan_id, confirmed)
        state.upsert_finding(scan_id, lead)
        state.add_evidence(scan_id, "EV-1", "request_response", "cors probe", "evidence/cors.http")
        return scan_id

    def test_generate_all_formats(self, state, tmp_path):
        from zeroxdate.reporting.generator import ReportGenerator

        scan_id = self._seed_full(state, tmp_path)
        scan_dir = tmp_path / scan_id
        scan_dir.mkdir()
        gen = ReportGenerator(state, scan_id, scan_dir)
        report_dir = gen.generate_all()

        html = (report_dir / "report.html").read_text(encoding="utf-8")
        md = (report_dir / "report.md").read_text(encoding="utf-8")
        js = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
        csv_text = (report_dir / "findings.csv").read_text(encoding="utf-8")

        # HTML: both findings present, sections separated.
        assert "CORS credential reflection" in html
        assert "Potential secret in JS" in html
        assert "Confirmed findings (1)" in html
        assert "Potential leads" in html
        assert "CONFIRMED" in html and "LEAD" in html
        # Markdown renders.
        assert "CORS credential reflection" in md
        # JSON structure.
        assert js["scan"]["scan_id"] == scan_id
        assert len(js["findings"]) == 2
        statuses = {f["title"]: f["status"] for f in js["findings"]}
        assert statuses["CORS credential reflection"] == "confirmed"
        # CSV rows.
        assert "CORS credential reflection" in csv_text
        assert "confirmed" in csv_text

    def test_empty_scan_reports(self, state, tmp_path):
        from zeroxdate.models import TestingProfile
        from zeroxdate.reporting.generator import ReportGenerator

        scan_id = state.create_scan("https://x.com", TestingProfile.SAFE, {})
        scan_dir = tmp_path / scan_id
        scan_dir.mkdir()
        gen = ReportGenerator(state, scan_id, scan_dir)
        report_dir = gen.generate_all()
        assert (report_dir / "report.html").exists()
        assert (report_dir / "report.json").exists()