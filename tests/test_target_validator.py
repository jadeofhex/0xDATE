"""Tests for zeroxdate.core.target_validator."""

from __future__ import annotations

import pytest

from zeroxdate.core.target_validator import validate_target, validate_target_list


class TestValidateTarget:
    def test_https_url(self):
        v = validate_target("https://example.com")
        assert v.ok
        assert v.host == "example.com"
        assert v.scheme == "https"
        assert v.base_url == "https://example.com"
        assert not v.is_ip

    def test_bare_host_gets_https(self):
        v = validate_target("example.com")
        assert v.ok
        assert v.scheme == "https"
        assert v.host == "example.com"

    def test_host_with_path(self):
        v = validate_target("https://example.com/admin/login")
        assert v.ok
        assert v.host == "example.com"

    def test_port_parsed(self):
        v = validate_target("http://example.com:8443/x")
        assert v.ok
        assert v.port == 8443
        assert v.base_url == "http://example.com:8443"

    def test_ip_target(self):
        v = validate_target("https://1.2.3.4", allow_private=False)
        assert v.ok
        assert v.is_ip

    def test_private_allowed_with_warning_by_default(self):
        # Private/loopback targets are allowed (explicitly targeted) but warn.
        v = validate_target("http://127.0.0.1:8080")
        assert v.ok
        assert v.is_private
        assert any("private" in w.lower() for w in v.warnings)
        assert not v.errors

    def test_private_acknowledged_with_flag(self):
        v = validate_target("http://127.0.0.1:8080", allow_private=True)
        assert v.ok
        assert v.is_private
        assert any("acknowledged" in w.lower() for w in v.warnings)

    def test_localhost_allowed_with_warning(self):
        v = validate_target("http://localhost:3000")
        assert v.ok
        assert v.is_private
        assert any("private" in w.lower() for w in v.warnings)

    def test_empty_target(self):
        v = validate_target("")
        assert not v.ok
        assert v.errors

    def test_unsupported_scheme(self):
        v = validate_target("ftp://example.com")
        assert not v.ok
        assert any("scheme" in e for e in v.errors)

    def test_shell_injection_rejected(self):
        v = validate_target("https://example.com/$(whoami)")
        assert not v.ok

    def test_backtick_rejected(self):
        v = validate_target("https://example.com/`id`")
        assert not v.ok

    def test_newline_rejected(self):
        v = validate_target("https://example.com\nX-Injected: 1")
        assert not v.ok

    def test_credentials_in_url_rejected(self):
        v = validate_target("https://user:pass@example.com")
        assert not v.ok
        assert any("credential" in e.lower() for e in v.errors)

    def test_invalid_hostname(self):
        v = validate_target("https://-bad..host")
        assert not v.ok

    def test_http_warning(self):
        v = validate_target("http://example.com")
        assert v.ok
        assert v.warnings

    def test_validate_target_list(self):
        valid, invalid = validate_target_list(
            ["https://good.example.com", "http://127.0.0.1", "not a url at all"]
        )
        # Private targets are valid (with warning); only the malformed one fails.
        assert len(valid) == 2
        assert len(invalid) == 1