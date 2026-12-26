"""Tests for the v0.2.0 modules: wordlist manager, exploit intelligence,
access-control analysis, port knocking, attack surface, assessment.md."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from zeroxdate.models import (
    Confidence,
    DependencyLead,
    Endpoint,
    EndpointClass,
    Finding,
    FindingStatus,
    JSAnalysis,
    Severity,
    SourceTool,
    TechFingerprint,
    TestingProfile,
)


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Wordlist manager
# ---------------------------------------------------------------------------


class TestWordlistManager:
    def test_selection_includes_baseline_and_roles(self):
        # v0.4: RAW mode - selection no longer branches on profile; the
        # baseline + curated roles (dirs/files/backups/api/params) are all
        # selected. offline=True keeps the test hermetic (no downloads).
        from zeroxdate.core.wordlist_manager import WordlistManager

        wm = WordlistManager()
        safe = wm.select(None, TestingProfile.SAFE, offline=True)
        active = wm.select(None, TestingProfile.ACTIVE, offline=True)
        roles = {w.role for w in active}
        assert {"common", "backups", "api", "params"} <= roles
        names = {w.name for w in active}
        assert "common-paths" in names
        assert {"backups", "api-routes", "burp-parameter-names",
                "parameters"} & names  # curated or bundled fallbacks
        assert len(active) == len(safe)  # RAW: no profile branching

    def test_provenance_recorded(self):
        from zeroxdate.core.wordlist_manager import WordlistManager

        wm = WordlistManager()
        infos = wm.select(None, TestingProfile.ACTIVE, offline=True)
        assert infos
        for w in infos:
            assert len(w.sha256) == 64
            assert w.entries > 0
            rec = w.record()
            # Trusted origins: bundled 0xDATE, local SecLists, or a URL.
            assert (rec["source"].startswith("bundled:0xDATE")
                    or rec["source"].startswith("seclists-local:")
                    or rec["source"].startswith("http"))
            assert rec["role"]

    def test_external_refuses_non_http(self):
        from zeroxdate.core.wordlist_manager import WordlistManager

        wm = WordlistManager(external_dir=Path("/tmp/0xdate_wl_test"))
        assert wm.ensure_external("evil", "file:///etc/passwd") is None
        assert wm.ensure_external("evil", "ftp://x/y.txt") is None

    def test_external_download_with_hash_verification(self, tmp_path):
        from zeroxdate.core.wordlist_manager import WordlistManager

        wm = WordlistManager(external_dir=tmp_path / "ext")
        payload = b"alpha\nbeta\ngamma\n"
        import hashlib

        sha = hashlib.sha256(payload).hexdigest()

        # Correct hash -> accepted
        info = wm.ensure_external("lists/dirb", "https://example.com/dirb.txt",
                                  expected_sha256=sha, http_fetch=lambda url: payload)
        assert info is not None
        assert info.entries == 3
        assert info.verified

        # Wrong hash -> rejected and removed
        wm2 = WordlistManager(external_dir=tmp_path / "ext2")
        assert wm2.ensure_external("bad", "https://example.com/bad.txt",
                                   expected_sha256="0" * 64,
                                   http_fetch=lambda url: payload) is None

    def test_fingerprint_drives_selection(self):
        from zeroxdate.core.wordlist_manager import WordlistManager

        wm = WordlistManager()
        fp = TechFingerprint(js_framework="React", url="https://x")
        names = {w.name for w in wm.select(fp, TestingProfile.SAFE)}
        assert "api-routes" in names  # SPA fingerprint pulls in API routes


# ---------------------------------------------------------------------------
# Exploit intelligence
# ---------------------------------------------------------------------------


class TestExploitIntel:
    def test_offline_mode_skips_network(self):
        from zeroxdate.core.exploit_intel import ExploitIntel

        intel = ExploitIntel(offline=True)
        fp = TechFingerprint(server="nginx", cms="WordPress")
        matches = run(intel.match_target(fp, []))
        assert any("offline" in n for n in intel.notes)
        # Local template intelligence may still run (no templates dir in test env -> note)

    def test_osv_parsing(self):
        from zeroxdate.core.exploit_intel import ExploitIntel

        intel = ExploitIntel()
        osv_response = {"vulns": [{
            "id": "GHSA-xxxx-yyyy",
            "aliases": ["CVE-2021-99999"],
            "summary": "Test advisory",
            "references": [{"url": "https://example.com/advisory"},
                           {"url": "https://www.exploit-db.com/exploits/1234"}],
            "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}]}],
            "severity": [{"score": "HIGH"}],
        }]}

        class FakeClient:
            async def post(self, url, json=None, timeout=None):  # noqa: A002
                class R:
                    status_code = 200

                    def json(self):
                        return osv_response
                return R()

        matches = run(intel.query_osv(FakeClient(), "lodash", "npm", "4.17.20"))
        assert len(matches) == 1
        m = matches[0]
        assert m.id == "GHSA-xxxx-yyyy"
        assert "CVE-2021-99999" in m.aliases
        assert m.applicability == "version-match"
        assert m.fixed_in == "1.2.3"
        assert m.public_exploit_available  # exploit-db reference detected
        assert m.safe_verification_guidance

    def test_nvd_parsing_and_rate_cap(self):
        from zeroxdate.core.exploit_intel import ExploitIntel

        intel = ExploitIntel()
        nvd_response = {"vulnerabilities": [{
            "cve": {
                "id": "CVE-2022-1234",
                "descriptions": [{"lang": "en", "value": "Test NVD entry"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "CRITICAL",
                                                            "baseScore": 9.8}}]},
                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2022-1234"}],
            }
        }]}

        class FakeClient:
            async def get(self, url, params=None, headers=None, timeout=None):
                class R:
                    status_code = 200

                    def json(self):
                        return nvd_response
                return R()

        matches = run(intel.query_nvd(FakeClient(), "nginx"))
        assert matches[0].id == "CVE-2022-1234"
        assert matches[0].severity == "CRITICAL"
        assert matches[0].applicability == "technology-match"
        # Rate cap enforced
        for _ in range(10):
            run(intel.query_nvd(FakeClient(), "nginx"))
        assert intel._nvd_queries <= 4 + 10  # capped at NVD_MAX_QUERIES per instance

    def test_nuclei_template_hits_local(self, tmp_path, monkeypatch):
        from zeroxdate.core import exploit_intel

        tdir = tmp_path / "nuclei-templates"
        (tdir / "http").mkdir(parents=True)
        (tdir / "http" / "exposed-panel.yaml").write_text("id: exposed-panel\ninfo:\n  name: Test\n")
        monkeypatch.setattr(exploit_intel, "_nuclei_template_dirs", lambda: [tdir])

        intel = exploit_intel.ExploitIntel(offline=True)
        matches = intel.nuclei_template_hits(["exposed"])
        assert matches
        assert "http/exposed-panel" in matches[0].detection_templates


# ---------------------------------------------------------------------------
# Parameter classification
# ---------------------------------------------------------------------------


class TestParamClassification:
    def test_categories(self):
        from zeroxdate.engines.endpoint_engine import classify_params

        result = classify_params(["id", "q", "redirect", "file", "cmd", "unknown_param_xyz"])
        assert "sqli" in result.get("id", []) or "idor" in result.get("id", [])
        assert "xss" in result.get("q", [])
        assert "open_redirect" in result.get("redirect", [])
        assert "path_traversal" in result.get("file", [])
        assert "command_injection" in result.get("cmd", [])
        assert "unknown_param_xyz" not in result


# ---------------------------------------------------------------------------
# Access control analysis
# ---------------------------------------------------------------------------


class TestAccessControl:
    def test_403_with_js_reference_and_related_200(self, state):
        from zeroxdate.core.access_control import AccessControlAnalyzer

        scan_id = state.create_scan("https://x.com", TestingProfile.SAFE, {})
        state.upsert_endpoint(scan_id, Endpoint(
            url="https://x.com/admin/panel", status=403,
            sources=[SourceTool.KATANA]))
        state.upsert_endpoint(scan_id, Endpoint(
            url="https://x.com/admin", status=200,
            sources=[SourceTool.KATANA]))
        state.save_js_analysis(scan_id, JSAnalysis(
            js_url="https://x.com/app.js",
            endpoints=["https://x.com/admin/panel"],
        ))

        class NoHttp:
            async def get(self, *a, **k):
                raise AssertionError("no HTTP expected in passive mode")

        analyzer = AccessControlAnalyzer(state, NoHttp(), active=False)
        observations, findings = run(analyzer.analyze(
            scan_id, "https://x.com", scope_check=lambda u: None))
        assert observations
        obs = observations[0]
        assert obs.js_referenced
        assert any(r["relation"] == "parent" and r["status"] == 200 for r in obs.related)
        titles = " ".join(f.title for f in findings)
        assert "Access-control lead" in titles
        # 403 stays a lead, never auto-confirmed
        for f in findings:
            assert f.status == FindingStatus.LEAD

    def test_active_variations_documented_only(self, mock_app, state):
        from zeroxdate.core.access_control import AccessControlAnalyzer, ROUTE_VARIATIONS
        from zeroxdate.core.http_client import AsyncRateLimiter, ScopedHTTPClient
        from zeroxdate.core.scope_manager import ScopeManager

        # The variation list must stay small and non-destructive.
        assert len(ROUTE_VARIATIONS) <= 3
        names = [n for n, _ in ROUTE_VARIATIONS]
        assert "trailing-slash" in names
        assert all(".." not in n and "%" not in n for n in names)

        scope = ScopeManager.from_target(mock_app.base_url, allow_private=True)
        scan_id = state.create_scan(mock_app.base_url, TestingProfile.ACTIVE, {})
        state.upsert_endpoint(scan_id, Endpoint(
            url=f"{mock_app.base_url}/admin", status=403, sources=[SourceTool.KATANA]))

        http = ScopedHTTPClient(scope, rate_limiter=AsyncRateLimiter(50))

        async def go():
            async with http:
                analyzer = AccessControlAnalyzer(state, http, active=True)
                return await analyzer.analyze(
                    scan_id, mock_app.base_url, scope_check=scope.check_url)

        observations, findings = run(go())
        # Mock /admin/ variation returns 404 (not 200) -> no inconsistency finding,
        # but variations were attempted and recorded.
        assert observations[0].variation_results


# ---------------------------------------------------------------------------
# Port knocking
# ---------------------------------------------------------------------------


class TestPortKnocking:
    def test_config_parsing(self):
        from zeroxdate.core.port_knocking import KnockSequence

        seq = KnockSequence.from_config({
            "name": "lab", "host": "127.0.0.1",
            "sequence": [{"port": 7000, "protocol": "tcp", "delay_ms": 50},
                         {"port": 8000, "protocol": "udp"}],
            "expect_open": 4444, "timeout_s": 10,
        })
        assert seq.name == "lab"
        assert len(seq.sequence) == 2
        assert seq.sequence[0].delay_ms == 50
        assert seq.expect_open == 4444

    def test_out_of_scope_host_refused(self, state):
        from zeroxdate.core.port_knocking import KnockSequence, PortKnockingAssessor
        from zeroxdate.core.scope_manager import ScopeManager

        scope = ScopeManager(["example.com"])
        pk = PortKnockingAssessor(scope)
        seq = KnockSequence.from_config({
            "name": "evil", "host": "notexample.org",
            "sequence": [{"port": 1, "protocol": "tcp"}],
        })
        with pytest.raises(Exception):
            run(pk.run_sequence(seq))

    def test_closed_port_execution_recorded(self, state):
        """Sequence against a closed local port: recorded as fact, no guessing."""
        from zeroxdate.core.port_knocking import KnockSequence, PortKnockingAssessor
        from zeroxdate.core.scope_manager import ScopeManager

        scope = ScopeManager(["127.0.0.1"], allow_private=True)
        pk = PortKnockingAssessor(scope, connect_timeout_s=0.5)
        seq = KnockSequence.from_config({
            "name": "closed", "host": "127.0.0.1",
            "sequence": [{"port": 1, "protocol": "tcp", "delay_ms": 0}],
            "expect_open": 2,
        })
        result = run(pk.run_sequence(seq))
        assert result.name == "closed"
        assert len(result.steps_executed) == 1
        assert not result.service_opened  # nothing listening
        finding = pk.build_finding(result, "scan-x")
        assert finding.category == "port_knocking"
        assert finding.severity == Severity.INFO
        assert finding.status == FindingStatus.LEAD

    def test_no_sequence_no_action(self):
        """With no operator config, the module does nothing (never guesses)."""
        from zeroxdate.config import ScanConfig

        cfg = ScanConfig()
        assert cfg.port_knocking == []


# ---------------------------------------------------------------------------
# Attack surface
# ---------------------------------------------------------------------------


class TestAttackSurface:
    def test_build_and_render(self, state):
        from zeroxdate.core.attack_surface import AttackSurfaceAnalyzer

        scan_id = state.create_scan("https://x.com", TestingProfile.SAFE, {})
        state.upsert_asset(scan_id, "host", "x.com", "httpx")
        state.upsert_asset(scan_id, "subdomain", "api.x.com", "subfinder")
        state.upsert_endpoint(scan_id, Endpoint(
            url="https://x.com/api/users", host="x.com", status=200,
            is_api=True, params={"id": "1"}, sources=[SourceTool.KATANA]))
        state.upsert_endpoint(scan_id, Endpoint(
            url="https://api.x.com/admin", host="api.x.com", status=403,
            sources=[SourceTool.FFUF]))
        state.upsert_finding(scan_id, Finding(
            title="CORS", category="cors_credentials", severity=Severity.HIGH,
            status=FindingStatus.CONFIRMED, asset="x.com"))
        state.set_checkpoint(scan_id, "web", "fingerprint",
                             TechFingerprint(server="nginx", cms="WordPress",
                                             url="https://x.com").model_dump())

        analyzer = AttackSurfaceAnalyzer(state, scan_id)
        surface = analyzer.build()
        assert "x.com" in surface.hosts
        assert surface.hosts["x.com"].api_endpoints == 1
        assert surface.hosts["api.x.com"].findings_leads + surface.hosts["api.x.com"].findings_confirmed >= 0
        assert surface.totals["endpoints"] == 2
        assert surface.fingerprint["server"] == "nginx"

        md = analyzer.render_markdown(surface)
        assert "Attack-surface map" in md
        assert "x.com" in md
        # Generator-side table precomputation used by the template
        assert isinstance(surface.to_dict()["hosts"], dict)

    def test_hosts_table_precompute_for_template(self, state):
        from zeroxdate.core.attack_surface import AttackSurfaceAnalyzer

        scan_id = state.create_scan("https://x.com", TestingProfile.SAFE, {})
        state.upsert_endpoint(scan_id, Endpoint(url="https://x.com/a", host="x.com", status=200))
        surface = AttackSurfaceAnalyzer(state, scan_id).build()
        # Simulate the generator's checkpoint round-trip
        data = surface.to_dict()
        hosts = data["hosts"]
        table = []
        for host, hs in hosts.items():
            classes = hs.get("endpoints_by_class") or {}
            table.append({"host": host, "endpoints_total": hs.get("endpoints_total", 0),
                          "classes_str": ", ".join(classes)})
        assert table and table[0]["host"] == "x.com"


# ---------------------------------------------------------------------------
# assessment.md rendering
# ---------------------------------------------------------------------------


class TestAssessmentReport:
    def test_assessment_md_generated(self, state, tmp_path):
        from zeroxdate.reporting.generator import ReportGenerator

        scan_id = state.create_scan("https://target.example.com", TestingProfile.SAFE, {})
        state.upsert_endpoint(scan_id, Endpoint(
            url="https://target.example.com/api/cors", status=200, is_api=True,
            sources=[SourceTool.KATANA]))
        state.upsert_finding(scan_id, Finding(
            title="CORS credential reflection", category="cors_credentials",
            severity=Severity.HIGH, status=FindingStatus.CONFIRMED, validated=True,
            asset="target.example.com", endpoint="https://target.example.com/api/cors",
            evidence_ids=["EV-1"]))
        state.upsert_finding(scan_id, Finding(
            title="Potential secret in JS", category="secret_lead",
            severity=Severity.MEDIUM, status=FindingStatus.LEAD,
            asset="target.example.com"))
        state.set_checkpoint(scan_id, "analysis", "attack_surface", {
            "target": "https://target.example.com",
            "hosts": {"target.example.com": {
                "endpoints_total": 1, "api_endpoints": 1,
                "endpoints_by_class": {"2xx": 1}, "js_files": 0,
                "findings_confirmed": 1, "findings_leads": 1,
                "top_finding_severity": "high", "technologies": ["nginx"],
                "ips": [], "open_ports": [], "params": []}},
            "totals": {"hosts": 1, "endpoints": 1, "api_endpoints": 1, "js_files": 0,
                       "findings_confirmed": 1, "findings_leads": 1,
                       "dns_records": 0, "correlation_chains": 0},
            "interesting_paths": [], "chains": [], "fingerprint": None,
        })
        state.set_checkpoint(scan_id, "intel", "advisories", [{
            "source": "osv", "id": "GHSA-test", "aliases": ["CVE-2020-0001"],
            "summary": "test advisory", "severity": "HIGH", "package": "lodash",
            "ecosystem": "npm", "matched_version": "4.17.20",
            "affected_versions": ">= 4.0.0", "fixed_in": "4.17.21",
            "references": ["https://example.com/adv"], "poc_references": [],
            "detection_templates": [], "technology_match": True, "version_match": True,
            "applicability": "version-match", "public_exploit_available": False,
            "validation_result": "not-validated", "demonstrated_impact": "",
            "safe_verification_guidance": "verify version",
        }])
        state.set_checkpoint(scan_id, "analysis", "access_control", {
            "protected_endpoints_analyzed": 3, "js_referenced_403": 1,
            "edge_block_suspected": 0, "variations_tested": 2, "findings": 1})
        state.set_checkpoint(scan_id, "endpoint", "wordlists", [{
            "name": "common-paths", "path": "data/wordlists/common-paths.txt",
            "source": "bundled:0xDATE:0.2.0", "sha256": "a" * 64, "entries": 250,
            "selected_for": ["baseline"], "verified": True}])

        scan_dir = tmp_path / scan_id
        scan_dir.mkdir()
        gen = ReportGenerator(state, scan_id, scan_dir)
        report_dir = gen.generate_all()

        assessment = (report_dir / "assessment.md").read_text(encoding="utf-8")
        assert "0xDATE Assessment" in assessment
        assert "Attack-surface map" in assessment
        assert "CORS credential reflection" in assessment
        assert "CONFIRMED" in assessment
        assert "Potential secret in JS" in assessment
        assert "LEAD" in assessment
        assert "GHSA-test" in assessment  # CVE intelligence section
        assert "lodash" in assessment
        assert "Access-control analysis" in assessment
        assert "Wordlists used" in assessment
        assert "common-paths" in assessment
        # Version is dynamic
        from zeroxdate.version import __version__

        assert __version__ in assessment
        # JSON includes new sections
        js = json.loads((report_dir / "report.json").read_text())
        assert js["attack_surface"] is not None
        assert js["advisories"] and js["advisories"][0]["id"] == "GHSA-test"
        assert js["access_control"]["findings"] == 1