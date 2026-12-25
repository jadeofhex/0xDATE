"""Tests for the clean, sorted TXT report artifacts (findings/endpoints/
parameters/secrets .txt)."""

from __future__ import annotations

from pathlib import Path

import pytest

from zeroxdate.models import (
    Confidence,
    Endpoint,
    EndpointClass,
    Finding,
    FindingStatus,
    JSAnalysis,
    SecretLead,
    Severity,
    SourceTool,
    TestingProfile,
)


@pytest.fixture()
def seeded_scan(state, tmp_path):
    """Seed a scan with out-of-order data; return (scan_id, tmp_path, state)."""
    scan_id = state.create_scan("https://target.example.com", TestingProfile.ACTIVE, {})

    # Findings out of order + mixed statuses/severities.
    state.upsert_finding(scan_id, Finding(
        title="Low lead", category="missing_csp", severity=Severity.LOW,
        status=FindingStatus.LEAD, asset="target.example.com"))
    state.upsert_finding(scan_id, Finding(
        title="Critical confirmed sqli", category="sqli_confirmed",
        severity=Severity.CRITICAL, status=FindingStatus.CONFIRMED,
        asset="target.example.com", endpoint="https://target.example.com/search?q=1",
        repro_steps=["step one", "step two"]))
    state.upsert_finding(scan_id, Finding(
        title="High lead cors", category="cors_misconfiguration",
        severity=Severity.MEDIUM, status=FindingStatus.LEAD,
        asset="target.example.com", endpoint="https://target.example.com/api/cors"))
    state.upsert_finding(scan_id, Finding(
        title="Info lead headers", category="missing_security_headers",
        severity=Severity.INFO, status=FindingStatus.LEAD,
        asset="target.example.com"))

    # Endpoints out of order (z-host first alphabetically).
    state.upsert_endpoint(scan_id, Endpoint(
        url="https://z.example.com/admin", host="z.example.com", path="/admin",
        status=403, classification=EndpointClass.FORBIDDEN,
        sources=[SourceTool.FFUF]))
    state.upsert_endpoint(scan_id, Endpoint(
        url="https://target.example.com/api/users", host="target.example.com",
        path="/api/users", status=200, is_api=True, params={"id": "1", "q": "x"},
        classification=EndpointClass.SUCCESS, sources=[SourceTool.KATANA]))
    state.upsert_endpoint(scan_id, Endpoint(
        url="https://api.example.com/v1/items", host="api.example.com",
        path="/v1/items", status=200, is_api=True,
        sources=[SourceTool.BUILT_IN]))
    # The /search endpoint matching the intel key below.
    state.upsert_endpoint(scan_id, Endpoint(
        url="https://target.example.com/search", host="target.example.com",
        path="/search", status=200, params={"q": ""},
        classification=EndpointClass.SUCCESS, sources=[SourceTool.KATANA]))

    # Endpoint intel with discovered params + categories.
    intel_key = Endpoint(
        url="https://target.example.com/search", host="target.example.com",
        path="/search").key
    state.upsert_endpoint_intel(scan_id, intel_key, {
        "param_categories": {"q": ["xss", "sqli"], "redirect": ["open_redirect"]},
        "discovered_params": ["debug", "q"],
        "timing_ms": 12.3,
    })

    # JS analysis with secrets + params.
    state.save_js_analysis(scan_id, JSAnalysis(
        js_url="https://target.example.com/static/app.js",
        params=["user_id", "token"],
        secrets=[
            SecretLead(kind="generic_api_key", value_hash="h2",
                       value_redacted="AIz****9z",
                       file_url="https://target.example.com/static/app.js",
                       line=40, confidence=Confidence.LOW, tool=SourceTool.JSLUICE),
            SecretLead(kind="aws_access_key", value_hash="h1",
                       value_redacted="AKIA****PLE",
                       file_url="https://target.example.com/static/app.js",
                       line=12, confidence=Confidence.MEDIUM, tool=SourceTool.BUILT_IN),
        ],
    ))
    return scan_id, tmp_path, state


class TestTxtReports:
    def test_all_four_txt_files(self, seeded_scan):
        from zeroxdate.reporting.generator import ReportGenerator

        scan_id, tmp_path, state = seeded_scan
        scan_dir = tmp_path / scan_id
        scan_dir.mkdir()
        gen = ReportGenerator(state, scan_id, scan_dir)
        report_dir = gen.generate_all()

        for name in ("findings.txt", "endpoints.txt", "parameters.txt", "secrets.txt"):
            assert (report_dir / name).exists(), f"{name} missing"

        findings_txt = (report_dir / "findings.txt").read_text()
        endpoints_txt = (report_dir / "endpoints.txt").read_text()
        parameters_txt = (report_dir / "parameters.txt").read_text()
        secrets_txt = (report_dir / "secrets.txt").read_text()

        # --- findings: confirmed first, then severity-sorted leads
        assert "Critical confirmed sqli" in findings_txt
        crit_pos = findings_txt.index("Critical confirmed sqli")
        high_pos = findings_txt.index("High lead cors")
        low_pos = findings_txt.index("Low lead")
        info_pos = findings_txt.index("Info lead headers")
        assert crit_pos < high_pos < low_pos < info_pos
        assert "CONFIRMED" in findings_txt and "LEAD" in findings_txt
        assert "step one" in findings_txt  # repro steps present

        # --- endpoints: sorted by host > path
        api_pos = endpoints_txt.index("api.example.com")
        target_pos = endpoints_txt.index("target.example.com/api/users")
        z_pos = endpoints_txt.index("z.example.com")
        assert api_pos < target_pos < z_pos
        assert "API" in endpoints_txt

        # --- parameters: alphabetical within endpoint, JS section present
        assert "xss" in parameters_txt
        q_pos = parameters_txt.index("  q ")
        redirect_pos = parameters_txt.index("redirect")
        assert q_pos < redirect_pos  # alphabetical
        assert "PARAMETERS OBSERVED IN JAVASCRIPT" in parameters_txt
        assert "token" in parameters_txt and "user_id" in parameters_txt

        # --- secrets: sorted by kind, redacted values only
        aws_pos = secrets_txt.index("aws_access_key")
        generic_pos = secrets_txt.index("generic_api_key")
        assert aws_pos < generic_pos
        assert "AKIA****PLE" in secrets_txt
        # Raw secret material must never appear (only redacted forms).
        from tests.fixtures_secrets import FAKE_AWS_KEY_ID

        assert FAKE_AWS_KEY_ID not in secrets_txt

    def test_empty_scan_still_generates(self, state, tmp_path):
        from zeroxdate.reporting.generator import ReportGenerator

        scan_id = state.create_scan("https://x.com", TestingProfile.ACTIVE, {})
        scan_dir = tmp_path / scan_id
        scan_dir.mkdir()
        report_dir = ReportGenerator(state, scan_id, scan_dir).generate_all()
        for name in ("findings.txt", "endpoints.txt", "parameters.txt", "secrets.txt"):
            text = (report_dir / name).read_text()
            assert "(no" in text  # graceful empty-state markers

    def test_sorted_index_is_grep_friendly(self, seeded_scan):
        from zeroxdate.reporting.generator import ReportGenerator

        scan_id, tmp_path, state = seeded_scan
        scan_dir = tmp_path / scan_id
        scan_dir.mkdir()
        report_dir = ReportGenerator(state, scan_id, scan_dir).generate_all()
        findings_txt = (report_dir / "findings.txt").read_text()
        # Index lines are pipe-delimited single lines.
        index_lines = [l for l in findings_txt.splitlines()
                       if l and not l.startswith((" ", "#", "=", "-")) and "|" in l]
        assert len(index_lines) >= 4
        for line in index_lines:
            assert line.count("|") >= 4