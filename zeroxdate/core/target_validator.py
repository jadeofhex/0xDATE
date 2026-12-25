"""Target validation: parse and sanity-check user-supplied targets before any
network activity. This module never touches the network."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

# Reasonable hostname: labels of alnum/hyphen, TLD alpha (or localhost).
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:localhost|"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r")$"
)

# Reject anything that could break out into shell/URL injection contexts.
_DANGEROUS_RE = re.compile(r"[`$;|&<>\n\r\t\x00]|%00|\.\./")


@dataclass
class TargetValidation:
    ok: bool
    url: str = ""
    scheme: str = ""
    host: str = ""
    port: Optional[int] = None
    is_ip: bool = False
    is_private: bool = False
    base_url: str = ""  # scheme://host[:port]
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _is_private_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def validate_target(raw: str, *, allow_private: bool = False) -> TargetValidation:
    """Validate a target URL or bare host.

    Rules:
      - scheme must be http(s) when a scheme is present (default https if none)
      - host must be a valid hostname or IP literal
      - no shell/host header injection characters anywhere (hard errors: these
        prevent command/host-header injection into subprocesses and tools)
      - private/loopback/link-local hosts are ALLOWED (the operator explicitly
        targeted them) but always produce a prominent warning unless
        allow_private acknowledges them. Scope rules are enforced separately
        by the ScopeManager and are unaffected by this check.
    """
    errors: list[str] = []
    warnings: list[str] = []

    if not raw or not raw.strip():
        return TargetValidation(ok=False, errors=["empty target"])

    target = raw.strip()
    if _DANGEROUS_RE.search(target):
        errors.append("target contains dangerous characters (shell/host injection risk)")
        return TargetValidation(ok=False, url=target, errors=errors)

    # Bare host without scheme?
    if "://" not in target:
        # Could be host:port or host/path
        target = "https://" + target

    try:
        parts = urlsplit(target)
    except ValueError as exc:
        return TargetValidation(ok=False, url=target, errors=[f"unparseable URL: {exc}"])

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        errors.append(f"unsupported scheme '{scheme}' (http/https only)")

    host = parts.hostname
    if not host:
        errors.append("missing host")
        return TargetValidation(ok=False, url=target, scheme=scheme, errors=errors)

    host = host.lower().rstrip(".")

    is_ip = False
    is_private = False
    try:
        ip = ipaddress.ip_address(host)
        is_ip = True
        is_private = _is_private_ip(ip)
    except ValueError:
        if not _HOSTNAME_RE.match(host):
            errors.append(f"invalid host: {host}")
        # localhost and *.localhost resolve to loopback: treat as private.
        if host == "localhost" or host.endswith(".localhost"):
            is_private = True

    port: Optional[int] = None
    try:
        port = parts.port
    except ValueError:
        errors.append("invalid port")

    if parts.username or parts.password:
        errors.append("credentials in target URL are not allowed")

    if is_private:
        if allow_private:
            warnings.append(f"host {host} is private/loopback/link-local (acknowledged via --allow-private-target)")
        else:
            warnings.append(
                f"host {host} is private/loopback/link-local - proceeding because it was "
                "explicitly targeted; ensure you are authorized to test it "
                "(pass --allow-private-target to acknowledge)"
            )

    if scheme == "http":
        warnings.append("target uses plain http")

    netloc = host if port is None else f"{host}:{port}"
    base_url = f"{scheme}://{netloc}" if scheme else ""

    return TargetValidation(
        ok=not errors,
        url=target,
        scheme=scheme,
        host=host,
        port=port,
        is_ip=is_ip,
        is_private=is_private,
        base_url=base_url,
        errors=errors,
        warnings=warnings,
    )


def validate_target_list(targets: list[str], *, allow_private: bool = False) -> tuple[list[TargetValidation], list[TargetValidation]]:
    """Return (valid, invalid) lists."""
    valid: list[TargetValidation] = []
    invalid: list[TargetValidation] = []
    for t in targets:
        v = validate_target(t, allow_private=allow_private)
        (valid if v.ok else invalid).append(v)
    return valid, invalid