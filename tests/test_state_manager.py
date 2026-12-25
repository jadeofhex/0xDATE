"""Tests for zeroxdate.core.state_manager (persistence + resume)."""

from __future__ import annotations

import pytest

from zeroxdate.models import (
    Confidence,
    Endpoint,
    EndpointClass,
    Finding,
    FindingStatus,
    JSAnalysis,
    JSFileRecord,
    ScanStatus,
    SecretLead,
    Severity,
    SourceTool,
    TaskStatus,
    TestingProfile as Profile,
)


@pytest.fixture()
def sm(tmp_path):
    from zeroxdate.core.state_manager import StateManager

    s = StateManager(db_path=tmp_path / "state.db")
    yield s
    s.close()


class TestScanLifecycle:
    def test_create_and_get(self, sm):
        scan_id = sm.create_scan("https://example.com", Profile.SAFE, {"k": 1})
        scan = sm.get_scan(scan_id)
        assert scan is not None
        assert scan["target"] == "https://example.com"
        assert scan["status"] == ScanStatus.RUNNING.value

    def test_status_transitions(self, sm):
        scan_id = sm.create_scan("https://example.com", Profile.SAFE, {})
        sm.set_scan_status(scan_id, ScanStatus.COMPLETED)
        assert sm.get_scan(scan_id)["status"] == "completed"
        assert sm.get_scan(scan_id)["finished_at"] is not None

    def test_list_scans(self, sm):
        sm.create_scan("https://a.com", Profile.SAFE, {})
        sm.create_scan("https://b.com", Profile.ACTIVE, {})
        assert len(sm.list_scans()) == 2

    def test_integrity(self, sm):
        assert sm.integrity_check()


class TestTasksAndResume:
    def test_task_lifecycle(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        sm.ensure_task(scan_id, "web", "fingerprint")
        assert sm.task_status(scan_id, "web", "fingerprint") == TaskStatus.PENDING.value
        sm.start_task(scan_id, "web", "fingerprint")
        assert sm.task_status(scan_id, "web", "fingerprint") == TaskStatus.RUNNING.value
        sm.finish_task(scan_id, "web", "fingerprint", TaskStatus.COMPLETED)
        assert sm.task_status(scan_id, "web", "fingerprint") == TaskStatus.COMPLETED.value

    def test_resume_skips_completed(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        sm.ensure_task(scan_id, "js", "download")
        sm.finish_task(scan_id, "js", "download", TaskStatus.COMPLETED)
        # A resumed run must see the task as completed and skip it.
        assert sm.task_status(scan_id, "js", "download") == TaskStatus.COMPLETED.value

    def test_failed_task_records_error(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        sm.ensure_task(scan_id, "api", "zap")
        sm.finish_task(scan_id, "api", "zap", TaskStatus.FAILED, "zap.sh missing")
        tasks = sm.tasks_for_scan(scan_id)
        assert tasks[0]["error"] == "zap.sh missing"


class TestInventories:
    def test_asset_upsert_dedupe(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        sm.upsert_asset(scan_id, "subdomain", "api.x.com", "subfinder")
        sm.upsert_asset(scan_id, "subdomain", "api.x.com", "gau")  # duplicate
        assets = sm.get_assets(scan_id, "subdomain")
        assert len(assets) == 1

    def test_endpoint_upsert_merge(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        ep1 = Endpoint(url="https://x.com/api", sources=[SourceTool.GAU])
        ep2 = Endpoint(url="https://x.com/api", sources=[SourceTool.KATANA], status=200)
        sm.upsert_endpoint(scan_id, ep1)
        sm.upsert_endpoint(scan_id, ep2)
        eps = sm.get_endpoints(scan_id)
        assert len(eps) == 1
        assert len(eps[0].sources) == 2
        assert eps[0].status == 200

    def test_endpoints_sorted_by_priority(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        sm.upsert_endpoint(scan_id, Endpoint(url="https://x.com/public"))
        sm.upsert_endpoint(scan_id, Endpoint(url="https://x.com/admin/login"))
        eps = sm.get_endpoints(scan_id)
        assert eps[0].url == "https://x.com/admin/login"

    def test_js_file_and_analysis(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        js = JSFileRecord(url="https://x.com/app.js", sha256="abc", local_path="js/app.js")
        sm.upsert_js_file(scan_id, js)
        assert len(sm.get_js_files(scan_id)) == 1

        analysis = JSAnalysis(js_url="https://x.com/app.js", endpoints=["/api/x"],
                              secrets=[SecretLead(kind="api_key", value_hash="h1",
                                                  value_redacted="AKI****PLE")])
        sm.save_js_analysis(scan_id, analysis)
        loaded = sm.get_js_analyses(scan_id)
        assert len(loaded) == 1
        assert loaded[0].endpoints == ["/api/x"]
        assert loaded[0].secrets[0].value_redacted == "AKI****PLE"


class TestFindings:
    def test_finding_upsert_and_status(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        f = Finding(title="CORS", category="cors_misconfiguration",
                    severity=Severity.HIGH, asset="x.com", endpoint="https://x.com/api")
        sm.upsert_finding(scan_id, f)
        findings = sm.get_findings(scan_id)
        assert len(findings) == 1
        assert findings[0].status == FindingStatus.LEAD

        sm.update_finding_status(scan_id, f.id, FindingStatus.CONFIRMED, "reproduced")
        findings = sm.get_findings(scan_id)
        assert findings[0].status == FindingStatus.CONFIRMED
        assert findings[0].validated is True

    def test_filter_by_status(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        f1 = Finding(title="A", category="c1", asset="x.com")
        f2 = Finding(title="B", category="c2", asset="x.com")
        sm.upsert_finding(scan_id, f1)
        sm.upsert_finding(scan_id, f2)
        sm.update_finding_status(scan_id, f1.id, FindingStatus.CONFIRMED)
        leads = sm.get_findings(scan_id, FindingStatus.LEAD)
        assert len(leads) == 1
        assert leads[0].title == "B"

    def test_severity_sort(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        sm.upsert_finding(scan_id, Finding(title="low", category="c1", severity=Severity.LOW, asset="x"))
        sm.upsert_finding(scan_id, Finding(title="crit", category="c2", severity=Severity.CRITICAL, asset="x"))
        findings = sm.get_findings(scan_id)
        assert findings[0].severity == Severity.CRITICAL


class TestCheckpointsAndStats:
    def test_checkpoint_roundtrip(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        sm.set_checkpoint(scan_id, "web", "fingerprint", {"server": "nginx"})
        assert sm.get_checkpoint(scan_id, "web", "fingerprint") == {"server": "nginx"}
        assert sm.get_checkpoint(scan_id, "web", "missing") is None

    def test_stats(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        sm.upsert_asset(scan_id, "subdomain", "a.x.com")
        sm.upsert_endpoint(scan_id, Endpoint(url="https://x.com/api", is_api=True))
        sm.upsert_js_file(scan_id, JSFileRecord(url="https://x.com/a.js"))
        sm.upsert_finding(scan_id, Finding(title="t", category="c", asset="x"))
        sm.add_requests(scan_id, 42)
        sm.ensure_task(scan_id, "web", "t1")
        sm.finish_task(scan_id, "web", "t1", TaskStatus.COMPLETED)
        stats = sm.stats(scan_id)
        assert stats.subdomains == 1
        assert stats.endpoints == 1
        assert stats.api_endpoints == 1
        assert stats.js_files == 1
        assert stats.leads == 1
        assert stats.requests == 42
        assert stats.tasks_done == 1

    def test_correlation_persist(self, sm):
        from zeroxdate.models import CorrelationNode, CorrelationRecord

        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        rec = CorrelationRecord(scan_id=scan_id, summary="test chain",
                                chain=[CorrelationNode(kind="host", ref="x.com")])
        sm.save_correlation(scan_id, rec)
        loaded = sm.get_correlations(scan_id)
        assert len(loaded) == 1
        assert loaded[0].summary == "test chain"

    def test_evidence_index(self, sm):
        scan_id = sm.create_scan("https://x.com", Profile.SAFE, {})
        sm.add_evidence(scan_id, "EV-1", "request_response", "cors probe", "evidence/x.http")
        rows = sm.get_evidence(scan_id)
        assert rows[0]["id"] == "EV-1"


class TestPersistenceAcrossInstances:
    def test_data_survives_reopen(self, tmp_path):
        from zeroxdate.core.state_manager import StateManager

        db = tmp_path / "persist.db"
        s1 = StateManager(db_path=db)
        scan_id = s1.create_scan("https://x.com", Profile.SAFE, {"a": 1})
        s1.upsert_endpoint(scan_id, Endpoint(url="https://x.com/api"))
        s1.close()

        s2 = StateManager(db_path=db)
        assert s2.get_scan(scan_id) is not None
        assert len(s2.get_endpoints(scan_id)) == 1
        s2.close()