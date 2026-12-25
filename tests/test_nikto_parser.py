"""Unit tests for the nikto output parser (banner-line filtering + dedupe)."""

from __future__ import annotations

from zeroxdate.engines.web_engine import parse_nikto_items

NIKO_OUTPUT = """
+-------------------------------------------------------------------+
+ Nikto v2.5.0
+-------------------------------------------------------------------
+ Target IP:          127.0.0.1
+ Target Hostname:    127.0.0.1
+ Target Port:        8790
+-------------------------------------------------------------------
+ Server: MockApp/1.0 Python/3.13.5
+ /robots.txt: contains 3 entries which could be of interest
+ [999996] /robots.txt: contains 3 entries which could be of interest
+ [013587] /: Suggested security header missing: content-security-policy
+ [013587] /: Suggested security header missing: content-security-policy
+ [013587] /admin: Suggested security header missing: x-frame-options
+ [999990] OPTIONS: Allowed HTTP Methods: GET, HEAD, OPTIONS
+ [001218] /sitemap.xml: The sitemap.xml file contains 3 URLs
+-------------------------------------------------------------------
+ Scan terminated: 20 errors and 8 items reported on the remote host
+ 1 host(s) tested
+ Start Time: 2026-12-25 05:35:30 (GMT-5)
+ End Time:   2026-12-25 05:40:18 (GMT-5)
"""


class TestNiktoParser:
    def test_only_id_items_kept(self):
        items = parse_nikto_items(NIKO_OUTPUT)
        assert items, "expected items"
        for it in items:
            assert it.startswith("[") and it[1:7].isdigit(), it

    def test_banner_lines_filtered(self):
        items = parse_nikto_items(NIKO_OUTPUT)
        joined = "\n".join(items)
        for banner in ("Target IP", "Target Hostname", "Start Time", "End Time",
                       "1 host(s) tested", "Scan terminated", "Nikto v2.5.0",
                       "Server: MockApp"):
            assert banner not in joined, f"banner line leaked: {banner}"

    def test_duplicates_collapsed(self):
        items = parse_nikto_items(NIKO_OUTPUT)
        # Two identical [013587] /: content-security-policy lines -> one.
        csp_same_path = [i for i in items if "[013587]" in i and " /: " in i]
        assert len(csp_same_path) == 1
        # But the /admin variant is kept.
        assert any("[013587]" in i and "/admin" in i for i in items)

    def test_expected_items(self):
        items = parse_nikto_items(NIKO_OUTPUT)
        text = "\n".join(items)
        assert "[999996] /robots.txt" in text
        assert "[999990] OPTIONS" in text
        assert "[001218] /sitemap.xml" in text

    def test_empty_output(self):
        assert parse_nikto_items("") == []
        assert parse_nikto_items("+ Target IP: 1.2.3.4\n+ 1 host(s) tested\n") == []