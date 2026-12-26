"""v0.4 discovery-depth tests: wordlists, payload manager, injection probes.

Covers:
  - WordlistManager: curated resolution tiers (local SecLists -> verified
    download cache -> bundled), hash rejection, merge budget, capped copies
  - PayloadManager: PATT-style extraction with the safety filters
    (destructive blocklist, evasion-file exclusion, placeholder resolution,
    HTML unescaping, per-category caps, unknown-category ignore)
  - InjectionProber: per-category detectors, token isolation, URL/payload
    encoding, budget cutoff, LEAD-only findings with rich detail fields
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path

import pytest

from zeroxdate.core.http_client import HTTPResult
from zeroxdate.core.injection_probe import (
    InjectionProber, build_probe_url, encode_payload,
)
from zeroxdate.core.payload_manager import PayloadManager
from zeroxdate.core.risk_engine import assess
from zeroxdate.core.wordlist_manager import CuratedSpec, WordlistManager
from zeroxdate.models import Endpoint, FindingStatus, TestingProfile


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------------------
# WordlistManager v0.4
# ---------------------------------------------------------------------------


class TestWordlistCurated:
    def _spec(self, tmp_path: Path, content: bytes, name: str = "fake-list",
              relpath: str = "Discovery/Web-Content/fake.txt") -> CuratedSpec:
        return CuratedSpec(name=name, relpath=relpath, sha256=_sha(content),
                           role="dirs", tier="balanced", lines=content.count(b"\n"))

    def test_local_seclists_wins(self, tmp_path):
        content = b"one\ntwo\nthree\n"
        sl = tmp_path / "SecLists"
        (sl / "Discovery" / "Web-Content").mkdir(parents=True)
        (sl / "Discovery" / "Web-Content" / "fake.txt").write_bytes(content)
        wm = WordlistManager(seclists_dir=str(sl),
                             external_dir=tmp_path / "ext")
        spec = self._spec(tmp_path, content)
        info = wm.resolve_spec(spec, offline=True)
        assert info is not None
        assert info.source.startswith("seclists-local:")
        assert info.entries == 3
        assert info.sha256 == _sha(content)
        assert info.verified

    def test_download_with_hash_verification(self, tmp_path):
        content = b"alpha\nbeta\n"
        spec = self._spec(tmp_path, content, name="dl-list")
        wm = WordlistManager(seclists_dir=str(tmp_path / "nonexistent"),
                             external_dir=tmp_path / "ext")
        info = wm.resolve_spec(spec, offline=False,
                               http_fetch=lambda url: content)
        assert info is not None
        assert info.sha256 == _sha(content)
        # cached for offline reruns + provenance recorded
        assert (tmp_path / "ext" / "dl-list.txt").exists()
        prov = json.loads((tmp_path / "ext" / "provenance.json").read_text())
        assert prov["dl-list"]["sha256"] == _sha(content)
        assert prov["dl-list"]["license"].startswith("CC-BY-SA")

    def test_hash_mismatch_rejected(self, tmp_path):
        spec = self._spec(tmp_path, b"expected\n")
        wm = WordlistManager(seclists_dir=str(tmp_path / "nonexistent"),
                             external_dir=tmp_path / "ext")
        info = wm.resolve_spec(spec, offline=False,
                               http_fetch=lambda url: b"EVIL\n")
        assert info is None  # never use unverified content

    def test_bundled_fallback_when_nothing_else(self, tmp_path):
        wm = WordlistManager(seclists_dir=str(tmp_path / "nonexistent"),
                             external_dir=tmp_path / "ext")
        spec = self._spec(tmp_path, b"x\n", name="missing-list")
        info = wm.resolve_spec(spec, offline=True)
        # falls back to the bundled common-paths list for the dirs role
        assert info is not None
        assert "fallback" in " ".join(info.selected_for) or info.role == "dirs"

    def test_merge_budget_and_dedup(self, tmp_path):
        wm = WordlistManager(bundled_dir=tmp_path, external_dir=tmp_path / "ext")
        from zeroxdate.core.wordlist_manager import WordlistInfo
        a = WordlistInfo(name="a", path=tmp_path / "a.txt", source="t",
                         entries=3, role="common")
        b = WordlistInfo(name="b", path=tmp_path / "b.txt", source="t",
                         entries=3, role="dirs")
        (tmp_path / "a.txt").write_text("alpha\nbeta\ngamma\n")
        (tmp_path / "b.txt").write_text("beta\ngamma\ndelta\n")
        merged, written, truncated = wm.merge_path_lists(
            [a, b], tmp_path / "merged.txt", budget=4)
        assert written == 4 and not truncated
        lines = (tmp_path / "merged.txt").read_text().split()
        assert lines == ["alpha", "beta", "gamma", "delta"]  # dedup, role order
        # budget smaller than the deduped total -> truncation flagged
        merged2, written2, truncated2 = wm.merge_path_lists(
            [a, b], tmp_path / "merged2.txt", budget=3)
        assert written2 == 3 and truncated2
        assert (tmp_path / "merged2.txt").read_text().split() == ["alpha", "beta", "gamma"]

    def test_capped_copy(self, tmp_path):
        wm = WordlistManager(bundled_dir=tmp_path, external_dir=tmp_path / "ext")
        from zeroxdate.core.wordlist_manager import WordlistInfo
        src = WordlistInfo(name="p", path=tmp_path / "p.txt", source="t",
                           entries=10, role="params")
        (tmp_path / "p.txt").write_text("\n".join(f"p{i}" for i in range(10)))
        out = wm.capped_copy(src, tmp_path / "capped.txt", cap=4)
        assert out.read_text().split() == ["p0", "p1", "p2", "p3"]

    def test_deep_selection_is_superset(self):
        wm = WordlistManager()
        base = wm.select(None, TestingProfile.ACTIVE, deep=False, offline=True)
        deep = wm.select(None, TestingProfile.ACTIVE, deep=True, offline=True)
        assert len(deep) >= len(base)


# ---------------------------------------------------------------------------
# PayloadManager (PATT-style extraction + safety filters)
# ---------------------------------------------------------------------------


@pytest.fixture
def fake_patt(tmp_path: Path) -> Path:
    root = tmp_path / "PayloadsAllTheThings"
    (root / "SQL Injection" / "Intruder").mkdir(parents=True)
    (root / "SQL Injection" / "Intruder" / "sqli.txt").write_text(
        "'\n"
        "' UNION SELECT * FROM users; DROP TABLE x--\n"
        "../{FILE}\n"
        "&lt;script&gt;alert(1)&lt;/script&gt;\n"
        "'; WAITFOR DELAY '0:0:5'--\n"
    )
    (root / "XSS Injection" / "Intruders").mkdir(parents=True)
    (root / "XSS Injection" / "3 - XSS Common WAF Bypass.md").write_text(
        "```\nbypass-payload-should-not-load\n```\n")
    (root / "XSS Injection" / "Intruders" / "xss.txt").write_text(
        "<script>var x=1;</script>\nonerror=alert(1)\n")
    (root / "Command Injection" / "Intruder").mkdir(parents=True)
    (root / "Command Injection" / "Intruder" / "cmd.txt").write_text(
        "|echo PWNED\n| rm -rf /\n`echo x`\n")
    (root / "Directory Traversal" / "Intruder").mkdir(parents=True)
    (root / "Directory Traversal" / "Intruder" / "trav.txt").write_text(
        "../../etc/passwd\n../../../etc/shadow\n")
    (root / "Denial of Service").mkdir()
    (root / "Denial of Service" / "dos.txt").write_text("flood\n")
    (root / "CVE Exploits").mkdir()
    (root / "CVE Exploits" / "exploit.txt").write_text("weaponized\n")
    return root


class TestPayloadManager:
    def test_extraction_and_safety_filters(self, fake_patt):
        pm = PayloadManager(fake_patt, max_per_category=12)
        idx = pm.build()
        sqli = [p.value for p in idx.by_category.get("sqli", [])]
        assert "'" in sqli                       # inert probe kept
        assert "../etc/passwd" in sqli           # {FILE} placeholder resolved
        assert not any("DROP TABLE" in v for v in sqli)
        assert not any("WAITFOR" in v.upper() for v in sqli)
        assert not any("<script" in v.lower() for v in sqli)  # xss contamination dropped

        cmd = [p.value for p in idx.by_category.get("cmd", [])]
        assert "|echo PWNED" in cmd
        assert "`echo x`" in cmd
        assert not any("rm -rf" in v for v in cmd)

        lfi = [p.value for p in idx.by_category.get("lfi", [])]
        assert "../../etc/passwd" in lfi
        assert not any("etc/shadow" in v for v in lfi)

        # unknown categories never loaded; bypass file excluded for xss
        cats = set(idx.by_category)
        assert "Denial of Service" not in cats and "dos" not in cats
        assert "cve" not in cats and "exploits" not in cats
        xss = [p.value for p in idx.by_category.get("xss", [])]
        assert "bypass-payload-should-not-load" not in xss
        assert "<script>var x=1;</script>" in xss

    def test_html_unescape_and_length_caps(self, fake_patt):
        pm = PayloadManager(fake_patt)
        idx = pm.build()
        # everything kept is single-line, printable, within length bounds
        for cat, payloads in idx.by_category.items():
            for p in payloads:
                assert "\n" not in p.value and "\r" not in p.value
                assert 1 <= len(p.value) <= 300
                assert all(32 <= ord(c) < 127 or c == "\t" for c in p.value)

    def test_missing_folder_is_fine(self, tmp_path):
        pm = PayloadManager(tmp_path / "nope")
        idx = pm.build()
        assert idx.by_category == {}
        assert pm.payload_dir is None

    def test_per_category_cap(self, fake_patt):
        pm = PayloadManager(fake_patt, max_per_category=2)
        idx = pm.build()
        assert all(len(v) <= 2 for v in idx.by_category.values())


# ---------------------------------------------------------------------------
# InjectionProber detectors + plumbing
# ---------------------------------------------------------------------------


def _result(status=200, body=b"", headers=None, url="http://t/x"):
    return HTTPResult(url=url, status=status,
                      headers={k.lower(): v for k, v in (headers or {}).items()},
                      body=body)


class FakeHTTP:
    """Canned-response HTTP double mirroring ScopedHTTPClient.request()."""

    def __init__(self, rules: list, default: HTTPResult | None = None):
        # rule values may be HTTPResult or raw bytes (wrapped as 200 OK)
        self.rules = [(needle, r if isinstance(r, HTTPResult) else _result(200, r))
                      for needle, r in rules]
        if default is None:
            default = _result(200, b"baseline page")
        elif isinstance(default, bytes):
            default = _result(200, default)
        self.default = default
        self.calls: list[str] = []

    async def request(self, method, url, *, headers=None, body=None,
                      json_body=None, follow_redirects=True,
                      capture_evidence=False, allow_cookies=False):
        self.calls.append(url)
        for needle, resp in self.rules:
            if needle in url:
                return resp
        return self.default


def _endpoint(url="http://t/search?q=abc", params=None):
    return Endpoint(url=url, params=params if params is not None else {"q": "abc"})


class TestInjectionProber:
    def test_sqli_error_detection(self):
        tok_err = _result(500, b"You have an error in your SQL syntax near ''")
        http = FakeHTTP([("q=%27", tok_err)])
        prober = InjectionProber(None, budget=50)
        hits = asyncio.run(prober.probe_endpoint(http, _endpoint()))
        sqli_hits = [h for h in hits if h.category == "sqli"]
        assert sqli_hits, f"no sqli hit; calls={http.calls}"
        f = sqli_hits[0].finding
        assert f.status == FindingStatus.LEAD
        assert f.category == "injection_probe_sqli"
        assert f.location and "q" in f.location
        assert f.access_method.startswith("curl")

    def test_lfi_root_marker(self):
        http = FakeHTTP([("file=../../../../etc/passwd",
                          _result(200, b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1"))],
                        default=_result(200, b"normal page"))
        ep = _endpoint("http://t/page?file=x", {"file": "x"})
        prober = InjectionProber(None, budget=60)
        hits = asyncio.run(prober.probe_endpoint(http, ep))
        lfi = [h for h in hits if h.category == "lfi"]
        assert lfi
        assert "root:x:" in lfi[0].finding.observed_behavior
        assert lfi[0].finding.severity.value == "high"

    def test_cmd_canary_output_vs_reflection(self):
        # Build prober first to know the token, then serve the response.
        prober = InjectionProber(None, budget=60)
        tok = prober.token("cmd")

        def run(rules, default_body: bytes):
            http = FakeHTTP(rules, default=_result(200, default_body))
            return asyncio.run(prober.probe_endpoint(
                http, _endpoint("http://t/p?cmd=x", {"cmd": "x"})))

        # command OUTPUT (bare token on the echo-probe URL) -> hit
        hits = run([("cmd=x", b"normal page"),
                    (f"echo%20{tok}", f"normal page\n{tok}\nmore".encode())],
                   b"normal page")
        assert [h for h in hits if h.category == "cmd"], "bare canary output must hit"
        # reflected INPUT: 'echo <token>' visible in the response -> NOT a cmd hit
        hits2 = run([], f"normal page|echo {tok}".encode())
        assert not [h for h in hits2 if h.category == "cmd"], \
            "reflected input must not count as command output"

    def test_xss_raw_reflection_only(self):
        prober = InjectionProber(None, budget=60)
        tok = prober.token("xss")
        # raw (unencoded) reflection -> hit
        http = FakeHTTP([], default=_result(
            200, f"<div><script>var {tok}='{tok}';</script></div>".encode()))
        hits = asyncio.run(prober.probe_endpoint(http, _endpoint()))
        assert [h for h in hits if h.category == "xss"]
        # HTML-escaped reflection -> no hit
        http2 = FakeHTTP([], default=_result(
            200, f"&lt;script&gt;var {tok}&lt;/script&gt;".encode()))
        hits2 = asyncio.run(prober.probe_endpoint(http2, _endpoint()))
        assert not [h for h in hits2 if h.category == "xss"]

    def test_ssti_evaluation(self):
        http = FakeHTTP([("7*7", _result(200, b"result: 49 ok"))],
                        default=_result(200, b"normal template page"))
        ep = _endpoint("http://t/tpl?name=x", {"name": "x"})
        prober = InjectionProber(None, budget=60)
        hits = asyncio.run(prober.probe_endpoint(http, ep))
        ssti = [h for h in hits if h.category == "ssti"]
        assert ssti and "49" in ssti[0].finding.observed_behavior

    def test_open_redirect_location(self):
        prober = InjectionProber(None, budget=60)
        tok = prober.token("open_redirect")
        http = FakeHTTP([], default=_result(
            302, b"", headers={"Location": f"https://{tok}.invalid/x"}))
        ep = _endpoint("http://t/go?url=http://ok", {"url": "http://ok"})
        hits = asyncio.run(prober.probe_endpoint(http, ep))
        red = [h for h in hits if h.category == "open_redirect"]
        assert red and "Location" in red[0].finding.observed_behavior

    def test_crlf_header_injection(self):
        prober = InjectionProber(None, budget=60)
        tok = prober.token("crlf")
        http = FakeHTTP([], default=_result(
            200, b"ok", headers={"content-type": "text/html", f"x-{tok}": "1"}))
        ep = _endpoint("http://t/h?redirect=x", {"redirect": "x"})
        hits = asyncio.run(prober.probe_endpoint(http, ep))
        crlf = [h for h in hits if h.category == "crlf"]
        assert crlf and tok in crlf[0].finding.observed_behavior

    def test_budget_cutoff(self):
        http = FakeHTTP([], default=_result(200, b"boring"))
        prober = InjectionProber(None, budget=3)
        ep = _endpoint("http://t/s?q=a&file=b&id=1", {"q": "a", "file": "b", "id": "1"})
        asyncio.run(prober.probe_endpoint(http, ep))
        assert prober.requests_used <= 4  # baseline + at most budget probes

    def test_builtin_only_categories_skip_folder_payloads(self):
        from zeroxdate.core.payload_manager import Payload, PayloadIndex
        idx = PayloadIndex()
        idx.by_category["xss"] = [Payload(value="<b>x</b>", category="xss",
                                          source="patt:test")]
        prober = InjectionProber(idx, patt_per_category=2)
        xs = prober.probes_for("xss")
        assert all(p.source.startswith("builtin") for p in xs)
        sqli_idx = PayloadIndex()
        sqli_idx.by_category["sqli"] = [Payload(value="'", category="sqli",
                                                source="patt:test")]
        prober2 = InjectionProber(sqli_idx, patt_per_category=2)
        sq = prober2.probes_for("sqli")
        assert any(p.source.startswith("patt") for p in sq)

    def test_categorize_param(self):
        assert "sqli" in InjectionProber.categorize_param("product_id")
        assert "xss" in InjectionProber.categorize_param("search")
        assert "lfi" in InjectionProber.categorize_param("filename")
        assert "open_redirect" in InjectionProber.categorize_param("redirect_uri")
        assert "cmd" in InjectionProber.categorize_param("cmd")
        assert InjectionProber.categorize_param("zzz_unknown") == ["sqli"]

    def test_candidate_endpoints_filtering(self):
        eps = [
            Endpoint(url="http://t/a?q=1", method="GET", params={"q": "1"}, priority=5),
            Endpoint(url="http://t/b", method="GET", priority=9),          # no params
            Endpoint(url="http://t/c?q=1", method="POST", params={"q": "1"}, priority=8),
            Endpoint(url="http://t/d?q=1", method="GET", params={"q": "1"},
                     status=404, priority=7),
        ]
        out = InjectionProber.candidate_endpoints(eps, 10)
        assert [e.url for e in out] == ["http://t/a?q=1"]

    def test_finding_is_lead_with_rich_detail(self):
        http_rules = [("q=%27", _result(500, b"SQL syntax error near ''"))]
        import asyncio
        http = FakeHTTP(http_rules)
        prober = InjectionProber(None, budget=50)
        hits = asyncio.run(prober.probe_endpoint(http, _endpoint()))
        assert hits
        f = assess(hits[0].finding)  # as the engine does
        assert f.status == FindingStatus.LEAD  # never auto-promote
        assert f.location
        assert f.access_method
        assert f.exploitation_notes  # category default exists
        assert f.repro_steps and f.repro_steps[0].startswith("Baseline")

    def test_encode_payload_preserves_pct_and_encodes_unsafe(self):
        assert encode_payload("%0d%0aX-T: 1") == "%0d%0aX-T:%201"
        assert encode_payload("a&b c<d>") == "a%26b%20c%3Cd%3E"
        assert encode_payload("100%") == "100%"  # trailing % untouched

    def test_build_probe_url(self):
        assert build_probe_url("http://t/s?a=1&b=2", "a", "X") == "http://t/s?a=X&b=2"
        assert build_probe_url("http://t/s?b=2", "a", "X") == "http://t/s?b=2&a=X"
        assert build_probe_url("http://t/s", "a", "X") == "http://t/s?a=X"


# ---------------------------------------------------------------------------
# Param-fuzz output parsing (endpoint engine helper)
# ---------------------------------------------------------------------------


class TestParamFuzzParsing:
    def test_ffuf_param_names(self):
        from zeroxdate.engines.endpoint_engine import _ffuf_param_names
        doc = {"results": [
            {"input": {"value": "debug"}, "status": 200, "length": 500},
            {"input": {"value": "admin=1"}, "status": 200, "length": 600},
            {"input": {"value": "http://evil/"}, "status": 200},
        ]}
        names = _ffuf_param_names(json.dumps(doc))
        assert "debug" in names and "admin=1" in names
        assert not any(n.startswith("http") for n in names)

    def test_ffuf_param_names_bad_json(self):
        from zeroxdate.engines.endpoint_engine import _ffuf_param_names
        assert _ffuf_param_names("not json") == []
        assert _ffuf_param_names("") == []