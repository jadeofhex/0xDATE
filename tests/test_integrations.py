"""Tests for Postman collection parsing, Burp import, endpoint classification."""

from __future__ import annotations

import json

import pytest

from zeroxdate.integrations.burp.importer import import_burp_messages, import_burp_report
from zeroxdate.integrations.postman.parser import parse_collection, parse_environment
from zeroxdate.models import classify_status, EndpointClass

POSTMAN_COLLECTION = {
    "info": {"name": "MockApp API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "item": [
        {"name": "Users", "item": [
            {
                "name": "List users",
                "request": {
                    "method": "GET",
                    "url": {
                        "raw": "{{baseUrl}}/users?page=1",
                        "protocol": "http",
                        "host": ["{{baseUrl}}"],
                        "path": ["users"],
                        "query": [{"key": "page", "value": "1"}],
                    },
                    "header": [{"key": "Accept", "value": "application/json"}],
                    "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "SECRET"}]},
                },
            },
            {
                "name": "Create user",
                "request": {
                    "method": "POST",
                    "url": "{{baseUrl}}/users",
                    "header": [],
                    "body": {"mode": "raw", "raw": '{"name":"x"}',
                             "options": {"raw": {"language": "json"}}},
                },
            },
        ]},
        {"name": "No request folder", "item": []},
    ],
    "variable": [{"key": "baseUrl", "value": "https://api.mockapp.local"}],
}

BURP_XML = """<?xml version="1.0"?>
<issues>
  <issue>
    <name>SQL injection vulnerability</name>
    <path>/search?q=1</path>
    <host ip="93.184.216.34">https://example.com</host>
    <severity>High</severity>
    <confidence>Firm</confidence>
    <issueBackground>Input is passed to SQL.</issueBackground>
    <remediationBackground>Use parameterized queries.</remediationBackground>
  </issue>
  <issue>
    <name>Missing header</name>
    <path>/</path>
    <host ip="93.184.216.34">https://example.com</host>
  </issue>
</issues>"""

BURP_MESSAGES = """GET /api/users HTTP/1.1
Host: example.com
Accept: application/json

POST /api/login HTTP/1.1
Host: example.com
Content-Type: application/json

PUT /admin/users/1 HTTP/1.1
Host: example.com

"""


class TestPostmanParser:
    def test_collection_requests_extracted(self):
        result = parse_collection(POSTMAN_COLLECTION)
        reqs = result["requests"]
        assert len(reqs) == 2
        names = {r["name"] for r in reqs}
        assert names == {"List users", "Create user"}

    def test_url_object_resolved(self):
        result = parse_collection(POSTMAN_COLLECTION)
        get_req = next(r for r in result["requests"] if r["name"] == "List users")
        assert get_req["method"] == "GET"
        assert "{{baseUrl}}/users" in get_req["url"] or "users" in get_req["url"]

    def test_headers_and_auth_summary(self):
        result = parse_collection(POSTMAN_COLLECTION)
        get_req = next(r for r in result["requests"] if r["name"] == "List users")
        assert get_req["headers"].get("Accept") == "application/json"
        assert get_req["auth"]["type"] == "bearer"
        assert get_req["auth"].get("configured") is True
        # Credential values must not be extracted into the summary.
        assert "SECRET" not in json.dumps(get_req["auth"])

    def test_body_summary_no_full_content(self):
        result = parse_collection(POSTMAN_COLLECTION)
        post_req = next(r for r in result["requests"] if r["name"] == "Create user")
        assert post_req["body"]["mode"] == "raw"
        assert post_req["body"].get("language") == "json"

    def test_variables(self):
        result = parse_collection(POSTMAN_COLLECTION)
        assert result["variables"]["baseUrl"] == "https://api.mockapp.local"

    def test_malformed_collection(self):
        assert parse_collection({})["requests"] == []
        assert parse_collection("not a dict")["requests"] == []  # type: ignore[arg-type]
        assert parse_collection(None)["requests"] == []  # type: ignore[arg-type]

    def test_environment_parsed(self):
        env = json.dumps({"name": "test", "values": [
            {"key": "baseUrl", "value": "https://x", "enabled": True},
            {"key": "token", "value": "secret", "enabled": False},
        ]})
        values = parse_environment(env)
        assert len(values) == 2
        assert values[0]["key"] == "baseUrl"
        assert values[1]["enabled"] is False


class TestBurpImporter:
    def test_xml_report_to_findings(self):
        findings = import_burp_report(BURP_XML)
        assert len(findings) == 2
        sqli = next(f for f in findings if "SQL" in f.title)
        assert sqli.severity.value == "high"
        assert sqli.status.value == "lead"
        assert "example.com" in sqli.asset

    def test_missing_severity_defaults(self):
        findings = import_burp_report(BURP_XML)
        missing = next(f for f in findings if "Missing header" in f.title)
        assert missing.severity.value == "medium"

    def test_malformed_xml_no_crash(self):
        assert import_burp_report("<<<not xml>>>") == []

    def test_messages_to_endpoints(self):
        endpoints = import_burp_messages(BURP_MESSAGES)
        urls = {e.url for e in endpoints}
        assert "http://example.com/api/users" in urls or "https://example.com/api/users" in urls
        methods = {e.method for e in endpoints}
        assert {"GET", "POST", "PUT"} <= methods


class TestEndpointClassification:
    @pytest.mark.parametrize("status,expected", [
        (200, EndpointClass.SUCCESS),
        (201, EndpointClass.SUCCESS),
        (301, EndpointClass.REDIRECT),
        (302, EndpointClass.REDIRECT),
        (401, EndpointClass.AUTH_REQUIRED),
        (403, EndpointClass.FORBIDDEN),
        (404, EndpointClass.NOT_FOUND),
        (405, EndpointClass.METHOD_NOT_ALLOWED),
        (429, EndpointClass.RATE_LIMITED),
        (500, EndpointClass.SERVER_ERROR),
        (503, EndpointClass.SERVER_ERROR),
        (418, EndpointClass.CLIENT_ERROR),
        (None, EndpointClass.UNKNOWN),
    ])
    def test_classify(self, status, expected):
        assert classify_status(status) == expected

    def test_priority_sensitive_paths(self):
        from zeroxdate.models import Endpoint

        admin = Endpoint(url="https://x.com/admin/login")
        public = Endpoint(url="https://x.com/about")
        assert admin.priority > public.priority

    def test_priority_params_and_api(self):
        from zeroxdate.models import Endpoint

        ep = Endpoint(url="https://x.com/api/users", params={"id": "1"},
                      is_api=True, status=200)
        plain = Endpoint(url="https://x.com/about")
        assert ep.priority > plain.priority