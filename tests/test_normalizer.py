"""Tests for zeroxdate.core.result_normalizer (all tool output parsers)."""

from __future__ import annotations

import json

import pytest

from zeroxdate.core import result_normalizer as rn
from zeroxdate.models import FindingStatus, Severity, SourceTool


class TestSimpleParsers:
    def test_url_lines(self):
        text = "https://a.com/x\n# comment\nnot a url\nhttps://b.com/y\n"
        assert rn.parse_url_lines(text) == ["https://a.com/x", "https://b.com/y"]

    def test_subfinder(self):
        assert rn.parse_subfinder("api.example.com\nwww.example.com\n\n") == \
            ["api.example.com", "www.example.com"]

    def test_dnsx_jsonl(self):
        text = '{"host":"a.example.com","input":"a.example.com"}\n{"host":"b.example.com"}\n'
        assert rn.parse_dnsx_jsonl(text) == ["a.example.com", "b.example.com"]

    def test_map_severity(self):
        assert rn.map_severity("critical") == Severity.CRITICAL
        assert rn.map_severity("High") == Severity.HIGH
        assert rn.map_severity("info") == Severity.INFO
        assert rn.map_severity(None) == Severity.INFO
        assert rn.map_severity("garbage") == Severity.INFO


class TestHttpxParser:
    def test_httpx_jsonl(self):
        line = json.dumps({
            "url": "https://example.com", "status_code": 200,
            "content_type": "text/html", "content_length": 1234,
            "server": "nginx", "title": "Example", "location": "",
            "header": {"Content-Type": "text/html"},
        })
        obs = rn.parse_httpx_jsonl(line + "\n")
        assert len(obs) == 1
        o = obs[0]
        assert o.url == "https://example.com"
        assert o.status == 200
        assert o.server == "nginx"
        assert o.title == "Example"
        assert o.host == "example.com"
        assert o.source == SourceTool.HTTPX

    def test_httpx_malformed_lines_dropped(self):
        text = "not json\n{}\n" + json.dumps({"url": "https://x.com"}) + "\n"
        obs = rn.parse_httpx_jsonl(text)
        assert len(obs) == 1


class TestKatanaParser:
    def test_katana_jsonl(self):
        line = json.dumps({"request": {"endpoint": "https://example.com/a", "method": "GET"},
                           "response": {"status_code": 200}})
        entries = rn.parse_katana_jsonl(line)
        assert entries[0]["url"] == "https://example.com/a"
        assert entries[0]["method"] == "GET"
        assert entries[0]["status"] == 200

    def test_katana_plain_urls_fallback(self):
        entries = rn.parse_katana_jsonl("https://example.com/x\nhttps://example.com/y\n")
        assert len(entries) == 2


class TestFfufParser:
    def test_ffuf_json(self):
        data = {"results": [
            {"input": {"value": "/admin"}, "status": 200, "length": 500},
            {"input": {"value": "https://x.com/api"}, "status": 403, "length": 10},
        ]}
        eps = rn.parse_ffuf_json(json.dumps(data), base_url="https://x.com/")
        assert len(eps) == 2
        assert eps[0].url == "https://x.com/admin"
        assert eps[0].status == 200
        assert eps[1].url == "https://x.com/api"


class TestNucleiParser:
    def test_nuclei_finding_mapping(self):
        alert = {
            "template-id": "exposed-env",
            "info": {
                "name": "Exposed .env File",
                "severity": "medium",
                "description": "The .env file was exposed.",
                "reference": ["https:// example.com/docs"],
                "tags": ["exposure", "panel"],
                "remediation": "Remove the file.",
                "classification": {"cve-id": []},
            },
            "host": "https://example.com",
            "matched-at": "https://example.com/.env",
            "matcher-name": "env-exposed",
            "request": "GET /.env HTTP/2",
            "response": "HTTP/2 200",
        }
        findings = rn.parse_nuclei_jsonl(json.dumps(alert))
        assert len(findings) == 1
        f = findings[0]
        assert f.title == "Exposed .env File"
        assert f.severity == Severity.MEDIUM
        assert f.status == FindingStatus.LEAD  # never auto-confirmed
        assert f.endpoint == "https://example.com/.env"
        assert "nuclei:" in f.category
        assert f.source_tool == SourceTool.NUCLEI

    def test_nuclei_cve_classification(self):
        alert = {"template-id": "cve-2021-1234",
                 "info": {"name": "CVE x", "severity": "high", "tags": ["cve"],
                          "classification": {"cve-id": ["CVE-2021-1234"]}}}
        f = rn.parse_nuclei_jsonl(json.dumps(alert))[0]
        assert "CVE-2021-1234" in f.references
        assert "CVE-2021-1234" in f.technical_details


class TestWafParser:
    def test_wafw00f_json(self):
        wafs = rn.parse_wafw00f_json(json.dumps({"waf": "Cloudflare DeskProtection"}))
        assert wafs == ["Cloudflare DeskProtection"]

    def test_wafw00f_text(self):
        text = "Interesting. The site https://x.com is behind Cloudflare firewall."
        assert "Cloudflare" in rn.parse_wafw00f_text(text)


class TestDalfoxParser:
    def test_dalfox_json_lines(self):
        line = json.dumps({"vulnerable": True, "url": "https://x.com/s?q=1",
                           "param": "q", "payload": "<svg onload=alert(1)>"})
        hits = rn.parse_dalfox_output(line)
        assert hits and hits[0]["param"] == "q"

    def test_dalfox_text_fallback(self):
        hits = rn.parse_dalfox_output("[V] Vulnerable URL: https://x.com/s?q=1 payload")
        assert hits and "x.com" in hits[0]["url"]


class TestSqlmapParser:
    def test_sqlmap_injection_points(self):
        text = """
[INFO] testing connection to the target URL
[WARNING] sqlmap identified the following injection point(s) with a total of 42 tested HTTP requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: MySQL >= 5.0 boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 6331=6331
---
"""
        injections = rn.parse_sqlmap_stdout(text)
        assert len(injections) == 1
        assert injections[0]["parameter"] == "id"
        assert "boolean" in injections[0].get("type", "")


class TestDependencyParsers:
    def test_retire_json(self):
        data = [{"component": "jquery", "version": "1.9.0",
                 "vulnerabilities": [{"identifier": "CVE-2020-11022"}]}]
        deps = rn.parse_retire_json(json.dumps(data))
        assert deps[0].name == "jquery"
        assert deps[0].vulnerable is True
        assert "CVE-2020-11022" in deps[0].cve

    def test_retire_results_wrapper(self):
        data = {"results": [{"name": "lodash", "version": "4.17.0", "vulnerabilities": []}]}
        deps = rn.parse_retire_json(json.dumps(data))
        assert deps[0].name == "lodash"

    def test_osv_json(self):
        data = {"results": [{"source": {"path": "/app/package-lock.json"},
                             "vulnerabilities": [
                                 {"id": "GHSA-xxxx", "aliases": ["CVE-2021-9999"],
                                  "package": {"name": "left-pad", "ecosystem": "npm"},
                                  "severity": "HIGH"}]}]}
        vulns = rn.parse_osv_json(json.dumps(data))
        assert vulns[0]["id"] == "GHSA-xxxx"
        assert vulns[0]["package"] == "left-pad"

    def test_trivy_json(self):
        data = {"Results": [{"Target": "app/", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2022-1", "PkgName": "libfoo",
             "InstalledVersion": "1.0", "FixedVersion": "1.1", "Severity": "HIGH"}]}]}
        vulns = rn.parse_trivy_json(json.dumps(data))
        assert vulns[0]["id"] == "CVE-2022-1"
        assert vulns[0]["fixed"] == "1.1"


class TestSecretParsers:
    def test_gitleaks_json(self):
        from tests.fixtures_secrets import FAKE_AWS_KEY_ID

        data = [{"Description": "aws", "Match": "AKIA...", "Secret": FAKE_AWS_KEY_ID,
                 "File": "/js/app.js", "Line": 12, "RuleID": "aws-access-token"}]
        leads = rn.parse_gitleaks_json(json.dumps(data))
        assert len(leads) == 1
        assert leads[0].kind == "aws"
        assert leads[0].value_hash  # hashed, never raw
        assert FAKE_AWS_KEY_ID not in leads[0].value_redacted
        assert leads[0].confidence.value == "low"  # gitleaks hits are leads


class TestZapParser:
    def test_zap_report(self):
        report = {"site": [{"@host": "https://example.com", "alert": [{
            "alert": "Server Leaks Version Information",
            "riskdesc": "Medium (Low)",
            "desc": "The server discloses its version.",
            "param": "",
            "evidence": "Server: nginx/1.0",
            "solution": "Remove the header.",
            "reference": "https://example.com/ref",
            "pluginId": "10015",
            "instances": [{"uri": "https://example.com/"}],
        }]}]}
        findings = rn.parse_zap_report(json.dumps(report))
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.MEDIUM
        assert f.status == FindingStatus.LEAD
        assert f.source_tool == SourceTool.ZAP
        assert f.endpoint == "https://example.com/"


class TestBurpParser:
    def test_burp_xml(self):
        xml = """<?xml version="1.0"?>
<issues>
  <issue>
    <name>Cross-site scripting vulnerability</name>
    <path>/search</path>
    <host ip="1.2.3.4">https://example.com</host>
    <severity>High</severity>
    <confidence>Certain</confidence>
    <issueBackground>Reflected XSS in search.</issueBackground>
    <remediationBackground>Encode output.</remediationBackground>
  </issue>
</issues>"""
        findings = rn.parse_burp_xml(xml)
        assert len(findings) == 1
        f = findings[0]
        assert "Cross-site" in f.title
        assert f.severity == Severity.HIGH
        assert f.status == FindingStatus.LEAD
        assert f.source_tool == SourceTool.BURP


class TestNewmanParser:
    def test_newman_runs(self):
        data = {"runs": [
            {"request": {"url": {"raw": "https://api.example.com/users"}, "method": "GET"},
             "response": {"code": 200}, "assertions": []},
            {"request": {"url": "https://api.example.com/x", "method": "POST"},
             "response": {"code": 500}, "assertions": [{"error": "failed"}]},
        ]}
        runs = rn.parse_newman_json(json.dumps(data))
        assert len(runs) == 2
        assert runs[0]["url"] == "https://api.example.com/users"
        assert runs[0]["status"] == 200
        assert runs[1]["status"] == 500


class TestNmapParser:
    def test_nmap_xml(self):
        xml = """<?xml version="1.0"?>
<nmaprun>
 <host><status state="up"/>
  <address addr="10.0.0.1" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
   <port protocol="tcp" portid="80"><state state="closed"/></port>
  </ports>
 </host>
</nmaprun>"""
        entries = rn.parse_nmap_xml(xml)
        open_ports = [e for e in entries if e.get("port_state") == "open"]
        assert len(open_ports) == 1
        assert open_ports[0]["port"] == "22"
        assert open_ports[0]["service"] == "ssh"


class TestSitemapRobots:
    def test_sitemap(self):
        xml = """<?xml version="1.0"?><urlset>
        <url><loc>https://example.com/</loc></url>
        <url><loc>/about</loc></url></urlset>"""
        urls = rn.parse_sitemap(xml, base_url="https://example.com")
        assert "https://example.com/" in urls
        assert "https://example.com/about" in urls

    def test_robots(self):
        robots = "User-agent: *\nDisallow: /admin\nAllow: /public\n"
        paths = rn.parse_robots(robots)
        assert "/admin" in paths
        assert "/public" in paths


class TestHtmlExtraction:
    def test_extract_script_urls(self):
        html = """<html><head>
        <script src="/static/app.js"></script>
        <script src="https://cdn.example.com/lib.js"></script>
        <script>inline code</script>
        </head></html>"""
        urls = rn.extract_script_urls(html, "https://example.com/page")
        assert "https://example.com/static/app.js" in urls
        assert "https://cdn.example.com/lib.js" in urls
        assert len(urls) == 2

    def test_extract_link_urls(self):
        html = '<a href="/a">a</a> <a href="https://other.com/b">b</a>'
        urls = rn.extract_link_urls(html, "https://example.com")
        assert "https://example.com/a" in urls
        assert "https://other.com/b" in urls

    def test_extract_urls_from_text(self):
        text = 'fetch("https://api.example.com/v1/users"); x = "/local/path";'
        urls = rn.extract_urls_from_text(text)
        assert "https://api.example.com/v1/users" in urls


class TestUrlPlausibility:
    def test_normal_urls_pass(self):
        assert rn.is_plausible_url("https://example.com/api/users")
        assert rn.is_plausible_url("http://127.0.0.1:8080/path?q=1")

    def test_archive_garbage_rejected(self):
        garbage = [
            'http://127.0.0.1/%22$login_page',
            'http://x.com/%22%20%22Mozilla/4.0%20(compatible',
            'http://x.com/"><script>alert(1)</script>',
            "http://x.com/it's",
            "http://x.com/path\x00null",
            "http://x.com/" + "a" * 3000,
            "javascript:alert(1)",
            "",
        ]
        for u in garbage:
            assert not rn.is_plausible_url(u), f"should reject: {u[:60]!r}"

    def test_legit_odd_urls_pass(self):
        assert rn.is_plausible_url("https://example.com/search?q=hello+world")
        assert rn.is_plausible_url("https://example.com/a/b/c?x=1&y=2")