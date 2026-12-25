"""Centralized scope enforcement for 0xDATE.

Every engine MUST consult the ScopeManager before:
  - issuing an HTTP request (via ScopedHTTPClient)
  - handing a URL to an external discovery/crawl tool
  - following a redirect

Rule types:
  - domain:      "example.com"        -> example.com and all subdomains
  - wildcard:    "*.example.com"      -> example.com and all subdomains (same semantics)
  - CIDR:        "10.0.0.0/8"         -> IPv4/IPv6 ranges (literal IPs only)
  - url prefix:  "https://example.com/admin" -> path-prefixed URLs
  - exact host:  "host:" prefix is not supported; use domain rules

Out-of-scope rules always win over in-scope rules.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlsplit


class ScopeViolation(Exception):
    """Raised when an operation would leave the authorized scope."""

    def __init__(self, url: str, reason: str):
        self.url = url
        self.reason = reason
        super().__init__(f"scope violation for {url}: {reason}")


@dataclass
class ScopeRule:
    kind: str  # "in" or "out"
    pattern: str
    _rule_type: str = ""  # domain | cidr | urlprefix
    _network: object = None
    _domain: str = ""

    def __post_init__(self) -> None:
        p = self.pattern.strip()
        if p.lower().startswith(("http://", "https://")):
            self._rule_type = "urlprefix"
            self._domain = ""
        elif "/" in p:
            try:
                self._network = ipaddress.ip_network(p, strict=False)
                self._rule_type = "cidr"
            except ValueError:
                self._rule_type = "domain"
                self._domain = p.lstrip("*.").lower()
        else:
            self._rule_type = "domain"
            self._domain = p.lstrip("*.").lower()

    def matches_host(self, host: str) -> bool:
        if self._rule_type != "domain":
            return False
        host = host.lower().rstrip(".")
        dom = self._domain
        return host == dom or host.endswith("." + dom)

    def matches_ip(self, ip_str: str) -> bool:
        if self._rule_type != "cidr":
            return False
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        network = self._network
        return network is not None and ip in network  # type: ignore[operator]

    def matches_url(self, url: str) -> bool:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host:
            return False
        if self._rule_type == "urlprefix":
            prefix = self.pattern.strip().rstrip("/")
            # Compare on normalized basis: scheme+host+path prefix.
            c_parts = urlsplit(url)
            c_norm = f"{c_parts.scheme}://{c_parts.netloc}{c_parts.path}"
            return c_norm == prefix or c_norm.startswith(prefix + "/")
        if self._rule_type == "cidr":
            try:
                ipaddress.ip_address(host)
            except ValueError:
                return False
            return self.matches_ip(host)
        return self.matches_host(host)

    def describe(self) -> str:
        return f"{self.kind}:{self.pattern} ({self._rule_type})"


class ScopeManager:
    """Holds in/out scope rules and answers scope questions in one place."""

    def __init__(
        self,
        in_scope: Optional[list[str]] = None,
        out_of_scope: Optional[list[str]] = None,
        *,
        allow_private: bool = False,
    ):
        self.allow_private = allow_private
        self.in_rules: list[ScopeRule] = []
        self.out_rules: list[ScopeRule] = []
        for p in in_scope or []:
            self.add_in_scope(p)
        for p in out_of_scope or []:
            self.add_out_of_scope(p)

    # -- construction -------------------------------------------------------

    def add_in_scope(self, pattern: str) -> ScopeRule:
        rule = ScopeRule(kind="in", pattern=pattern)
        self.in_rules.append(rule)
        return rule

    def add_out_of_scope(self, pattern: str) -> ScopeRule:
        rule = ScopeRule(kind="out", pattern=pattern)
        self.out_rules.append(rule)
        return rule

    @classmethod
    def from_target(
        cls,
        target_url: str,
        extra_in: Optional[list[str]] = None,
        extra_out: Optional[list[str]] = None,
        *,
        allow_private: bool = False,
    ) -> "ScopeManager":
        """Build a scope from the primary target (its host, all subdomains)
        plus explicit extra rules. Out-of-scope extras are honored."""
        parts = urlsplit(target_url if "://" in target_url else f"https://{target_url}")
        host = (parts.hostname or "").lower()
        in_rules = [host] if host else []
        in_rules.extend(extra_in or [])
        return cls(in_rules, extra_out or [], allow_private=allow_private)

    # -- queries ------------------------------------------------------------

    def is_out_of_scope(self, url_or_host: str) -> Optional[str]:
        """Return the matching out-of-scope rule description, else None."""
        for rule in self.out_rules:
            if self._matches(rule, url_or_host):
                return rule.describe()
        return None

    def is_in_scope(self, url_or_host: str) -> bool:
        if not self.in_rules:
            # No explicit rules: only the target host itself would be allowed,
            # but we require explicit rules from from_target(). Treat empty as deny.
            return False
        for rule in self.in_rules:
            if self._matches(rule, url_or_host):
                # Still subject to out-of-scope overrides.
                if self.is_out_of_scope(url_or_host):
                    return False
                return True
        return False

    def _matches(self, rule: ScopeRule, value: str) -> bool:
        value = value.strip()
        if not value:
            return False
        if "://" in value:
            return rule.matches_url(value)
        # Bare host (possibly with port).
        host = value.split("/")[0]
        host = host.split(":")[0].lower()
        try:
            ipaddress.ip_address(host)
            return rule.matches_ip(host) or rule.matches_host(host)
        except ValueError:
            return rule.matches_host(host)

    def check_url(self, url: str) -> None:
        """Raise ScopeViolation unless url is in scope."""
        if not url:
            raise ScopeViolation(url, "empty url")
        out = self.is_out_of_scope(url)
        if out:
            raise ScopeViolation(url, f"matches out-of-scope rule {out}")
        if not self.is_in_scope(url):
            raise ScopeViolation(url, "does not match any in-scope rule")
        parts = urlsplit(url)
        if self._is_private_host(parts.hostname or "") and not self.allow_private:
            # Private hosts require explicit private allowance OR an explicit
            # in-scope rule that named a private range/host (already matched above).
            # If we got here via a domain rule that happens to resolve privately,
            # that is allowed (the rule author put it in scope).
            pass

    def check_redirect(self, from_url: str, to_url: str) -> str:
        """Validate a redirect target. Returns the absolute redirect URL.

        Raises ScopeViolation if the redirect leaves scope.
        """
        absolute = urljoin(from_url, to_url)
        self.check_url(absolute)
        return absolute

    def guard_tool_target(self, url: str) -> str:
        """Validate a URL before handing it to an external tool (katana, ffuf...)."""
        self.check_url(url)
        return url

    def _is_private_host(self, host: str) -> bool:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return ip.is_private or ip.is_loopback or ip.is_link_local

    def describe(self) -> str:
        ins = ", ".join(r.pattern for r in self.in_rules) or "(none)"
        outs = ", ".join(r.pattern for r in self.out_rules) or "(none)"
        return f"in: [{ins}] out: [{outs}]"


def resolve_host_ips(host: str) -> list[str]:
    """Best-effort local resolution without external tools (socket only)."""
    import socket

    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return []
    ips: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips