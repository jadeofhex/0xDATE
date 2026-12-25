"""Tests for zeroxdate.core.deduplicator."""

from __future__ import annotations

from zeroxdate.core.deduplicator import (
    dedupe_endpoints,
    dedupe_findings,
    dedupe_hosts,
    dedupe_js_files,
    dedupe_strings,
)
from zeroxdate.models import (
    Confidence,
    Endpoint,
    Finding,
    FindingStatus,
    JSFileRecord,
    Severity,
    SourceTool,
)


class TestStringDedupe:
    def test_order_preserved(self):
        assert dedupe_strings(["b", "a", "b", "c"]) == ["b", "a", "c"]

    def test_url_normalization_dedupe(self):
        result = dedupe_strings([
            "https://Example.com/path/",
            "https://example.com/path",
            "https://example.com/other",
        ])
        assert len(result) == 2

    def test_empty_dropped(self):
        assert dedupe_strings(["", "https://x.com", ""]) == ["https://x.com"]


class TestHostDedupe:
    def test_lowercase_and_dedupe(self):
        assert dedupe_hosts(["API.Example.com", "api.example.com", "www.example.com."]) == \
            ["api.example.com", "www.example.com"]


class TestEndpointDedupe:
    def test_merge_by_key_unions_sources(self):
        ep1 = Endpoint(url="https://x.com/api", sources=[SourceTool.GAU],
                       discovery_notes="historical")
        ep2 = Endpoint(url="https://x.com/api", sources=[SourceTool.KATANA],
                       discovery_notes="crawled", status=200)
        merged = dedupe_endpoints([ep1, ep2])
        assert len(merged) == 1
        assert len(merged[0].sources) == 2
        assert merged[0].status == 200
        assert "historical" in merged[0].discovery_notes
        assert "crawled" in merged[0].discovery_notes

    def test_different_methods_not_merged(self):
        eps = [Endpoint(url="https://x.com/api", method="GET"),
               Endpoint(url="https://x.com/api", method="POST")]
        assert len(dedupe_endpoints(eps)) == 2

    def test_sorted_by_priority(self):
        low = Endpoint(url="https://x.com/public", priority=0.0)
        high = Endpoint(url="https://x.com/admin/login", priority=5.0)
        merged = dedupe_endpoints([low, high])
        assert merged[0].url == "https://x.com/admin/login"


class TestJsDedupe:
    def test_dedupe_by_hash(self):
        f1 = JSFileRecord(url="https://x.com/a.js", sha256="abc123", size_bytes=10)
        f2 = JSFileRecord(url="https://x.com/b.js", sha256="abc123", size_bytes=10)
        f3 = JSFileRecord(url="https://x.com/c.js", sha256="def456", size_bytes=20)
        result = dedupe_js_files([f1, f2, f3])
        assert len(result) == 2

    def test_dedupe_by_url_when_no_hash(self):
        f1 = JSFileRecord(url="https://x.com/a.js")
        f2 = JSFileRecord(url="https://x.com/a.js")
        assert len(dedupe_js_files([f1, f2])) == 1


class TestFindingDedupe:
    def test_same_id_merged_keeps_confirmed(self):
        f1 = Finding(title="T", category="c", status=FindingStatus.LEAD)
        f2 = Finding(title="T", category="c", status=FindingStatus.CONFIRMED)
        assert f1.id == f2.id  # deterministic id from category+asset+title
        merged = dedupe_findings([f1, f2])
        assert len(merged) == 1
        assert merged[0].status == FindingStatus.CONFIRMED