"""Tests for zeroxdate.core.scope_manager - the safety-critical layer."""

from __future__ import annotations

import pytest

from zeroxdate.core.scope_manager import ScopeManager, ScopeViolation


class TestDomainRules:
    def test_exact_domain(self):
        sm = ScopeManager(["example.com"])
        assert sm.is_in_scope("https://example.com/x")
        assert sm.is_in_scope("http://example.com")

    def test_subdomains_included(self):
        sm = ScopeManager(["example.com"])
        assert sm.is_in_scope("https://api.example.com/v1/users")
        assert sm.is_in_scope("https://deep.sub.example.com")

    def test_wildcard_syntax(self):
        sm = ScopeManager(["*.example.com"])
        assert sm.is_in_scope("https://api.example.com")
        assert sm.is_in_scope("https://example.com")

    def test_other_domain_out(self):
        sm = ScopeManager(["example.com"])
        assert not sm.is_in_scope("https://evil.com")
        assert not sm.is_in_scope("https://notexample.com")

    def test_empty_scope_denies(self):
        sm = ScopeManager([])
        assert not sm.is_in_scope("https://example.com")

    def test_case_insensitive(self):
        sm = ScopeManager(["Example.COM"])
        assert sm.is_in_scope("https://API.EXAMPLE.COM/path")


class TestOutOfScope:
    def test_out_wins_over_in(self):
        sm = ScopeManager(["example.com"], ["api.example.com"])
        assert sm.is_in_scope("https://www.example.com")
        assert not sm.is_in_scope("https://api.example.com/x")

    def test_out_rule_description(self):
        sm = ScopeManager(["example.com"], ["internal.example.com"])
        reason = sm.is_out_of_scope("https://internal.example.com")
        assert reason is not None
        assert "internal.example.com" in reason


class TestCidrRules:
    def test_cidr_in_range(self):
        sm = ScopeManager(["10.0.0.0/8"])
        assert sm.is_in_scope("http://10.1.2.3/x")

    def test_cidr_out_of_range(self):
        sm = ScopeManager(["10.0.0.0/8"])
        assert not sm.is_in_scope("http://11.1.2.3/")

    def test_ipv6_cidr(self):
        sm = ScopeManager(["fd00::/8"])
        assert sm.is_in_scope("http://[fd00::1]/")


class TestUrlPrefixRules:
    def test_prefix_match(self):
        sm = ScopeManager(["https://example.com/admin"])
        assert sm.is_in_scope("https://example.com/admin/users")
        assert not sm.is_in_scope("https://example.com/public")

    def test_prefix_not_host_wide(self):
        sm = ScopeManager(["https://example.com/admin"])
        assert not sm.is_in_scope("https://example.com/anything")


class TestCheckUrl:
    def test_check_url_raises_on_out(self):
        sm = ScopeManager(["example.com"])
        with pytest.raises(ScopeViolation):
            sm.check_url("https://evil.com")

    def test_check_url_raises_on_empty(self):
        sm = ScopeManager(["example.com"])
        with pytest.raises(ScopeViolation):
            sm.check_url("")

    def test_guard_tool_target(self):
        sm = ScopeManager(["example.com"])
        assert sm.guard_tool_target("https://example.com") == "https://example.com"
        with pytest.raises(ScopeViolation):
            sm.guard_tool_target("https://other.com")


class TestRedirectValidation:
    def test_in_scope_redirect_ok(self):
        sm = ScopeManager(["example.com"])
        result = sm.check_redirect("https://example.com/a", "/b")
        assert result == "https://example.com/b"

    def test_subdomain_redirect_ok(self):
        sm = ScopeManager(["example.com"])
        result = sm.check_redirect("https://example.com/a", "https://api.example.com/b")
        assert result == "https://api.example.com/b"

    def test_out_of_scope_redirect_blocked(self):
        sm = ScopeManager(["example.com"])
        with pytest.raises(ScopeViolation):
            sm.check_redirect("https://example.com/a", "https://evil.com/b")

    def test_protocol_relative_redirect_blocked_when_out(self):
        sm = ScopeManager(["example.com"], ["cdn.evil.com"])
        with pytest.raises(ScopeViolation):
            sm.check_redirect("https://example.com/a", "//cdn.evil.com/x")


class TestFromTarget:
    def test_target_becomes_in_scope(self):
        sm = ScopeManager.from_target("https://target.example.com/path")
        assert sm.is_in_scope("https://target.example.com")
        assert sm.is_in_scope("https://sub.target.example.com")
        assert not sm.is_in_scope("https://other.com")

    def test_extra_rules(self):
        sm = ScopeManager.from_target(
            "https://target.example.com",
            extra_in=["extra.example.org"],
            extra_out=["secret.extra.example.org"],
        )
        assert sm.is_in_scope("https://extra.example.org")
        assert not sm.is_in_scope("https://secret.extra.example.org")

    def test_describe(self):
        sm = ScopeManager(["a.com"], ["b.com"])
        d = sm.describe()
        assert "a.com" in d and "b.com" in d