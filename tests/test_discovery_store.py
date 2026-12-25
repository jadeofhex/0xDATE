"""Tests for the restructured discovery store (categorized reporting tree)."""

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
def seeded(state, tmp_path):
    scan_id = state.create_scan("https://target.example.com", TestingProfile.ACTIVE, {})

    # Findings across severities and statuses.
    state.upsert_finding(scan_id, Finding(
        title="Lead low csp", category="missing_csp", severity=Severity.LOW,
        status=FindingStatus.LEAD, asset="target.example.com"))
    state.upsert_finding(scan_id, Finding(
        title="Confirmed critical sqli", category="sqli_confirmed",
        severity=Severity.CRITICAL, status=FindingStatus.CONFIRMED,
        asset="target.example.com", endpoint="https://target.example.com/search?q=1"))
    state.upsert_finding(scan_id, Finding(
        title="Lead high cors", category="cors_credentials", severity=Severity.HIGH,
        status=FindingStatus.LEAD, asset="target.example.com",
        endpoint="https://target.example.com/api/cors"))
    state.upsert_finding(scan_id, Finding(
        title="Lead medium idor", category="idor_indicator", severity=Severity.MEDIUM,
        status=FindingStatus.LEAD, asset="target.example.com"))

    # Endpoints: api / hidden (ffuf) / discovered.
    state.upsert_endpoint(scan_id, Endpoint(
        url="https://target.example.com/api/users", host="target.example.com",
        path="/api/users", status=200, is_api=True, params={"id": "1"},
        classification=EndpointClass.SUCCESS, sources=[SourceTool.KATANA]))
    state.upsert_endpoint(scan_id, Endpoint(
        url="https://target.example.com/.hidden-backup", host="target.example.com",
        path="/.hidden-backup", status=200,
        classification=EndpointClass.SUCCESS, sources=[SourceTool.FFUF]))
    state.upsert_endpoint(scan_id, Endpoint(
        url="https://target.example.com/about", host="target.example.com",
        path="/about", status=200,
        classification=EndpointClass.SUCCESS, sources=[SourceTool.KATANA]))

    # Intel for the api endpoint.
    api_key = Endpoint(url="https://target.example.com/api/users",
                       host="target.example.com", path="/api/users").key
    state.upsert_endpoint_intel(scan_id, api_key, {
        "timing_ms": 8.4, "body_hash": "abc123", "baseline_stable": True,
        "param_categories": {"id": ["sqli", "idor"]},
        "discovered_params": ["debug"],
    })

    # JS analysis with a secret (redacted form only — as stored everywhere).
    state.save_js_analysis(scan_id, JSAnalysis(
        js_url="https://target.example.com/static/app.js",
        endpoints=["/api/users", "/api/internal"],
        params=["session_id"],
        secrets=[SecretLead(
            kind="aws_access_key", value_hash="h1", value_redacted="AKIA****MPLE",
            file_url="https://target.example.com/static/app.js", line=7,
            confidence=Confidence.MEDIUM, tool=SourceTool.BUILT_IN)],
        dependencies=[],
    ))
    return scan_id, tmp_path, state


class TestDiscoveryStore:
    def _build(self, seeded):
        from zeroxdate.reporting.discovery_store import DiscoveryStore

        scan_id, tmp_path, state = seeded
        scan_dir = tmp_path / scan_id
        scan_dir.mkdir()
        store = DiscoveryStore(state, scan_id, scan_dir)
        root = store.build()
        return root, store

    def test_tree_structure(self, seeded):
        root, store = self._build(seeded)
        for rel in ("index.md",
                    "findings/confirmed_index.txt", "findings/leads_index.txt",
                    "endpoints/all_endpoints.txt",
                    "endpoints/api/endpoints.txt",
                    "endpoints/hidden/endpoints.txt",
                    "endpoints/discovered/endpoints.txt",
                    "parameters/parameters.txt", "parameters/parameters.json",
                    "javascript/secrets/secrets.txt", "javascript/secrets/secrets.json",
                    "javascript/endpoints/endpoints.txt",
                    "javascript/dependencies/dependencies.txt",
                    "javascript/source_sinks/source_sinks.txt",
                    "recon/subdomains.txt", "recon/hosts.txt",
                    "recon/ports.txt", "recon/dns.txt"):
            assert (root / rel).exists(), f"missing {rel}"

    def test_findings_classified_by_severity(self, seeded):
        root, store = self._build(seeded)
        # Confirmed critical -> findings/confirmed/CRITICAL/
        crit_files = list((root / "findings" / "confirmed" / "CRITICAL").glob("*.md"))
        assert len(crit_files) == 1
        assert "Confirmed critical sqli" in crit_files[0].read_text()
        # Leads severity dirs
        high_leads = list((root / "findings" / "leads" / "HIGH").glob("*.md"))
        med_leads = list((root / "findings" / "leads" / "MEDIUM").glob("*.md"))
        low_leads = list((root / "findings" / "leads" / "LOW").glob("*.md"))
        assert len(high_leads) == 1 and len(med_leads) == 1 and len(low_leads) == 1
        assert "Lead high cors" in high_leads[0].read_text()
        # No INFO dir when no INFO findings
        assert not (root / "findings" / "leads" / "INFO").exists()

    def test_indexes_sorted(self, seeded):
        root, store = self._build(seeded)
        leads_idx = (root / "findings" / "leads_index.txt").read_text().splitlines()
        data_lines = [l for l in leads_idx if l and not l.startswith("#")]
        sevs = [l.split("|")[0].strip() for l in data_lines]
        assert sevs == sorted(sevs, key=lambda s: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2,
                                                   "LOW": 3, "INFO": 4}.get(s, 9))

    def test_endpoint_categorization(self, seeded):
        root, store = self._build(seeded)
        api_txt = (root / "endpoints" / "api" / "endpoints.txt").read_text()
        hidden_txt = (root / "endpoints" / "hidden" / "endpoints.txt").read_text()
        disc_txt = (root / "endpoints" / "discovered" / "endpoints.txt").read_text()
        assert "/api/users" in api_txt
        assert "/.hidden-backup" in hidden_txt
        assert "/about" in disc_txt
        assert "/api/users" not in disc_txt and "/.hidden-backup" not in disc_txt
        # Per-endpoint files exist for api + hidden
        api_files = [p for p in (root / "endpoints" / "api").glob("*.txt")
                     if p.name != "endpoints.txt"]
        assert len(api_files) == 1
        record = api_files[0].read_text()
        assert "RESPONSE INTELLIGENCE" in record
        assert "param_categories" in record
        assert "id" in record

    def test_all_endpoints_sorted(self, seeded):
        root, store = self._build(seeded)
        txt = (root / "endpoints" / "all_endpoints.txt").read_text().splitlines()
        urls = [l.split()[-1] for l in txt if l and not l.startswith("#")]
        # host=target.example.com for all; path sort: /about < /api/users < /.hidden...
        paths = [u.split(".com", 1)[1] for u in urls]
        assert paths == sorted(paths)

    def test_parameters_by_endpoint(self, seeded):
        root, store = self._build(seeded)
        by_ep = root / "parameters" / "by_endpoint"
        files = list(by_ep.glob("*.txt"))
        assert files, "expected per-endpoint param files"
        contents = "\n".join(f.read_text() for f in files)
        assert "id" in contents and "sqli" in contents
        assert "debug" in contents  # discovered param from intel
        ptxt = (root / "parameters" / "parameters.txt").read_text()
        assert "session_id" in ptxt  # JS-observed params section

    def test_js_secrets_redacted_only(self, seeded):
        root, store = self._build(seeded)
        stxt = (root / "javascript" / "secrets" / "secrets.txt").read_text()
        assert "AKIA****MPLE" in stxt
        assert "aws_access_key" in stxt
        # No full-length fake keys anywhere in the tree (defense in depth).
        from tests.fixtures_secrets import FAKE_AWS_KEY_ID

        for p in root.rglob("*"):
            if p.is_file():
                content = p.read_text(errors="replace")
                assert FAKE_AWS_KEY_ID not in content

    def test_js_endpoints_and_index(self, seeded):
        root, store = self._build(seeded)
        jtxt = (root / "javascript" / "endpoints" / "endpoints.txt").read_text()
        assert "/api/users" in jtxt and "/api/internal" in jtxt
        idx = (root / "index.md").read_text()
        assert "findings" in idx and "endpoints" in idx and "javascript" in idx

    def test_finding_files_contain_full_record(self, seeded):
        root, store = self._build(seeded)
        f = next((root / "findings" / "confirmed" / "CRITICAL").glob("*.md"))
        text = f.read_text()
        for section in ("# [CRITICAL][CONFIRMED]", "## Description", "- id:",
                        "- category:", "- severity:"):
            assert section in text

    def test_generator_writes_discovery_store(self, seeded):
        from zeroxdate.reporting.generator import ReportGenerator

        scan_id, tmp_path, state = seeded
        scan_dir = tmp_path / scan_id
        scan_dir.mkdir()
        ReportGenerator(state, scan_id, scan_dir).generate_all()
        assert (scan_dir / "discovery" / "index.md").exists()
        assert (scan_dir / "discovery" / "findings" / "leads" / "HIGH").exists()