"""ENGINE 4: Web Application & Infrastructure Engine.

Pipeline:
  fingerprint            - technology stack identification (drives adaptive config)
  dns_analysis           - dig records + dangling CNAME detection
  tls_check              - certificate validity + legacy protocol probes
  headers_analysis       - security headers + CSP evaluation + cookie flags
  https_enforcement      - HTTP->HTTPS redirect behavior
  waf_detect             - wafw00f fingerprinting (INFORMATIONAL ONLY; 0xDATE
                           never attempts WAF bypass or evasion)
  exposed_files          - curated sensitive-path probes with content signatures
  port_scan              - nmap TCP connect scan (ONLY when config.port_scan=True)
  dependency_analysis    - retire.js/osv-scanner/trivy/syft on JS + optional dir

Severity is based on demonstrated behavior (e.g. expired cert, reproducible
exposure), not scanner labels.
"""

from __future__ import annotations

import asyncio
import re
import ssl
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit, urljoin

from zeroxdate.core import result_normalizer as rn
from zeroxdate.core.fingerprint import Fingerprinter
from zeroxdate.core.risk_engine import ValidationResult, assess, decide_status
from zeroxdate.engines.base import BaseEngine
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    Confidence,
    DNSRecord,
    EngineName,
    Finding,
    FindingStatus,
    Severity,
    SourceTool,
    TechFingerprint,
    TLSInfo,
)

log = get_logger("web_engine")

# Curated sensitive paths: (path, signature regex, category, title, severity)
EXPOSED_FILE_CHECKS: list[tuple[str, re.Pattern[str], str, str, Severity]] = [
    ("/.git/HEAD", re.compile(r"^ref:\s+refs/", re.M), "exposed_git",
     "Git repository HEAD exposed", Severity.HIGH),
    ("/.git/config", re.compile(r"\[core\]|repositoryformatversion", re.I), "exposed_git",
     "Git config exposed", Severity.HIGH),
    ("/.env", re.compile(r"(?m)^\s*[A-Z_]*(KEY|SECRET|TOKEN|PASS|USER|DB|DATABASE|MAIL|AWS)[A-Z_]*\s*=\s*\S+"),
     "exposed_sensitive_file", "Environment file (.env) exposed", Severity.HIGH),
    ("/.env.local", re.compile(r"(?m)^\s*[A-Z_]+\s*=\s*\S+"), "exposed_sensitive_file",
     "Local environment file exposed", Severity.HIGH),
    ("/.env.production", re.compile(r"(?m)^\s*[A-Z_]+\s*=\s*\S+"), "exposed_sensitive_file",
     "Production environment file exposed", Severity.HIGH),
    ("/wp-config.php", re.compile(r"DB_NAME|wp-config|database_name_here", re.I), "exposed_sensitive_file",
     "WordPress config exposed", Severity.CRITICAL),
    ("/wp-config.php.bak", re.compile(r"DB_NAME|database_name_here", re.I), "exposed_sensitive_file",
     "WordPress config backup exposed", Severity.CRITICAL),
    ("/config.php.bak", re.compile(r"<\?php|DB_|password", re.I), "exposed_sensitive_file",
     "PHP config backup exposed", Severity.HIGH),
    ("/backup.zip", re.compile(r"^PK\x03\x04", re.M), "exposed_sensitive_file",
     "Backup archive exposed (zip signature)", Severity.HIGH),
    ("/backup.sql", re.compile(r"CREATE TABLE|INSERT INTO|-- MySQL dump", re.I), "exposed_sensitive_file",
     "Database dump exposed", Severity.CRITICAL),
    ("/db.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.I), "exposed_sensitive_file",
     "Database dump exposed", Severity.CRITICAL),
    ("/.DS_Store", re.compile(r"Bud1"), "exposed_sensitive_file",
     "macOS .DS_Store exposed (directory structure leak)", Severity.LOW),
    ("/phpinfo.php", re.compile(r"phpinfo\(\)|PHP Version", re.I), "information_disclosure",
     "phpinfo() page exposed", Severity.MEDIUM),
    ("/server-status", re.compile(r"Apache Server Status|Server Uptime", re.I), "information_disclosure",
     "Apache server-status exposed", Severity.MEDIUM),
    ("/.htaccess", re.compile(r"<Files|RewriteEngine|Order|Allow from", re.I), "information_disclosure",
     ".htaccess exposed", Severity.LOW),
    ("/web.config", re.compile(r"<configuration|<system.web", re.I), "information_disclosure",
     "web.config exposed", Severity.MEDIUM),
    ("/.npmrc", re.compile(r"_authToken|//registry", re.I), "exposed_sensitive_file",
     "npm credentials file exposed", Severity.HIGH),
    ("/.ssh/id_rsa", re.compile(r"BEGIN (RSA |EC )?PRIVATE KEY"), "exposed_sensitive_file",
     "SSH private key exposed", Severity.CRITICAL),
    ("/id_rsa", re.compile(r"BEGIN (RSA |EC )?PRIVATE KEY"), "exposed_sensitive_file",
     "SSH private key exposed", Severity.CRITICAL),
    ("/composer.json", re.compile(r'"require"\s*:|"name"\s*:\s*"[^"]+/[^"]+"'),
     "information_disclosure", "composer.json exposed", Severity.LOW),
    ("/package.json", re.compile(r'"dependencies"\s*:\s*\{|"name"\s*:\s*"[^"]+"\s*,'),
     "information_disclosure", "package.json exposed", Severity.LOW),
    ("/.bash_history", re.compile(
        r"(?m)^\s*(sudo|apt(-get)?|systemctl|service|ssh|scp|curl|wget|git|npm|pip\d?|"
        r"cd|ls|cat|rm|mv|cp|echo|export|chmod|chown|useradd|passwd|mysql|psql|redis-cli|"
        r"docker|kubectl|bash|sh|vi|vim|nano|history)\s"),
     "exposed_sensitive_file", "Shell history exposed", Severity.HIGH),
    ("/dump.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.I), "exposed_sensitive_file",
     "SQL dump exposed", Severity.CRITICAL),
    ("/site.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.I), "exposed_sensitive_file",
     "SQL dump exposed", Severity.CRITICAL),
    ("/config.json", re.compile(r'"(key|secret|token|password|api)"', re.I), "information_disclosure",
     "Config JSON with sensitive keys exposed", Severity.MEDIUM),
    ("/config.js", re.compile(r"(api_?key|secret|token|password)\s*[:=]", re.I), "information_disclosure",
     "Config JS with sensitive keys exposed", Severity.MEDIUM),
]

LEGACY_TLS_VERSIONS = ("TLSv1 ", "TLSv1.1 ")  # matched in s_client output "Protocol : TLSv1"


def parse_nikto_items(stdout: str) -> list[str]:
    """Extract real nikto scan items from output.

    Only items carrying a [NNNNNN] ID are findings; banner/metadata lines
    ("Target IP:", "Start Time:", "1 host(s) tested", "Scan terminated: ...")
    are filtered out. Duplicates (nikto repeats per-path header suggestions)
    are collapsed.
    """
    items = re.findall(r"(?m)^\+\s*(\[\d{6}\].{5,250})$", stdout)
    seen: set[str] = set()
    unique: list[str] = []
    for it in items:
        key = re.sub(r"\s+", " ", it)[:160]
        if key in seen:
            continue
        seen.add(key)
        unique.append(it)
    return unique


class WebEngine(BaseEngine):
    name = EngineName.WEB

    def _tasks(self):
        tasks = [
            ("fingerprint", self.fingerprint),
            ("dns_analysis", self.dns_analysis),
            ("tls_check", self.tls_check),
            ("headers_analysis", self.headers_analysis),
            ("https_enforcement", self.https_enforcement),
            ("waf_detect", self.waf_detect),
            ("exposed_files", self.exposed_files),
            ("nuclei_scan", self.nuclei_scan),
            ("whatweb_scan", self.whatweb_scan),
            ("nikto_scan", self.nikto_scan),
        ]
        if getattr(self.ctx.config, "port_scan", False):
            tasks.append(("port_scan", self.port_scan))
        tasks.append(("dependency_analysis", self.dependency_analysis))
        return tasks

    # -- fingerprint ------------------------------------------------------------------

    async def fingerprint(self) -> dict[str, int]:
        fp = await Fingerprinter(self.ctx.http).fingerprint(self.ctx.target_url)
        self.ctx.fingerprint = fp
        self.ctx.state.set_checkpoint(self.ctx.scan_id, "web", "fingerprint", fp.model_dump())
        self.note(f"fingerprint: {fp.summary()}")
        return {"fingerprint_signals": sum(1 for v in (fp.server, fp.cdn, fp.framework,
                                                       fp.language, fp.cms, fp.js_framework,
                                                       fp.api_type) if v)}

    # -- DNS -----------------------------------------------------------------------------

    async def dns_analysis(self) -> dict[str, int]:
        host = self.ctx.target_host
        records: list[DNSRecord] = []
        dangling: list[str] = []

        for rtype in ("A", "AAAA", "CNAME", "MX", "TXT", "NS"):
            # +time=2/+short are standard dig syntax (base args; dig's minimal
            # help does not document +options, so they are not help-verifiable).
            cmd, result = await self.run_tool(
                "dig", base=["+time=2", "+short", rtype, host],
            )
            if result is None or not result.stdout:
                continue
            for line in result.stdout.splitlines():
                value = line.strip()
                # dig emits ";;" comment/status lines on stdout - never records.
                if not value or value == "." or value.startswith(";"):
                    continue
                if rtype == "CNAME":
                    value = value.rstrip(".")
                    # Only hostname-shaped values are CNAMEs; anything else is
                    # resolver noise (e.g. "communications error" text).
                    if not re.match(r"^[A-Za-z0-9._-]+$", value):
                        continue
                records.append(DNSRecord(host=host, rtype=rtype, value=value[:300]))
                if rtype == "CNAME":
                    # Dangling CNAME detection: does the target resolve?
                    resolved = await self._resolve(value)
                    if not resolved:
                        dangling.append(value)

        for rec in records:
            self.ctx.state.set_checkpoint(
                self.ctx.scan_id, "web", f"dns_{rec.rtype}_{hash(rec.value) % 10**6}",
                {"host": rec.host, "rtype": rec.rtype, "value": rec.value, "dangling": rec.dangling})

        if dangling:
            for target in dangling[:5]:
                f = Finding(
                    title=f"Dangling CNAME for {host} -> {target}",
                    category="dangling_dns",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.LEAD,  # takeover feasibility depends on the external service
                    asset=host,
                    endpoint=f"https://{host}",
                    description=f"CNAME record points to '{target}' which does not resolve; "
                                "if the target service can be claimed, this is a subdomain takeover risk.",
                    technical_details=f"dig +short CNAME {host} -> {target}; resolution of {target} failed.",
                    repro_steps=[f"dig +short CNAME {host}", f"dig +short {target}  # expected: empty/NXDOMAIN"],
                    expected_behavior="CNAME targets resolve to an active, authorized service.",
                    observed_behavior=f"CNAME target {target} does not resolve.",
                    source_tool=SourceTool.DIG,
                )
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)

        self.note(f"DNS: {len(records)} records, {len(dangling)} dangling CNAME(s)")
        return {"dns_records": len(records), "dangling_cnames": len(dangling)}

    async def _resolve(self, host: str) -> bool:
        """Local resolution check (no external tools)."""
        try:
            socket.getaddrinfo(host, None)
            return True
        except socket.gaierror:
            return False

    # -- TLS --------------------------------------------------------------------------------

    async def tls_check(self) -> dict[str, int]:
        host = self.ctx.target_host
        parts = urlsplit(self.ctx.target_url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if parts.scheme == "http" and port != 443:
            self.note(f"target is plain HTTP on port {port}; TLS check skipped")
            return {"tls_findings": 0, "tls_protocols": 0}
        info = TLSInfo(host=host, port=port)
        findings = 0

        # Certificate via openssl s_client + x509.
        cmd, result = await self.run_tool(
            "openssl",
            base=["s_client", "-connect", f"{host}:{port}", "-servername", host],
            stdin_data=b"",  # EOF immediately: handshake + cert dump only
        )
        if result is not None and (result.stdout or result.stderr):
            output = (result.stdout or "") + (result.stderr or "")
            info.protocols = sorted({m.group(1) for m in re.finditer(r"Protocol\s*:\s*(\S+)", output)})
            # Parse the certificate: feed the PEM block to openssl x509 via stdin.
            cert_pem = _extract_pem(output)
            if cert_pem:
                cmd2, res2 = await self.run_tool(
                    "openssl",
                    base=["x509", "-noout", "-dates", "-subject", "-issuer"],
                    stdin_data=cert_pem,
                )
                if res2 is not None and res2.stdout:
                    text = res2.stdout
                    m = re.search(r"notAfter=(.+)", text)
                    if m:
                        info.not_after = m.group(1).strip()
                    m = re.search(r"notBefore=(.+)", text)
                    if m:
                        info.not_before = m.group(1).strip()
                    m = re.search(r"subject\s*=\s*(.+)", text)
                    if m:
                        info.subject = m.group(1).strip()[:200]
                    m = re.search(r"issuer\s*=\s*(.+)", text)
                    if m:
                        info.issuer = m.group(1).strip()[:200]

            # Expiry check.
            if info.not_after:
                try:
                    expiry = datetime.strptime(info.not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    if expiry < datetime.now(timezone.utc):
                        f = Finding(
                            title=f"Expired TLS certificate for {host}",
                            category="weak_tls",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            status=FindingStatus.LEAD,
                            asset=host,
                            endpoint=f"https://{host}",
                            description=f"Certificate expired on {info.not_after}.",
                            technical_details=f"notAfter={info.not_after}",
                            repro_steps=[f"openssl s_client -connect {host}:443 -servername {host} </dev/null 2>/dev/null | openssl x509 -noout -dates"],
                            expected_behavior="Valid, unexpired certificate.",
                            observed_behavior=f"Expired: {info.not_after}",
                            source_tool=SourceTool.OPENSSL,
                        )
                        f = assess(f)
                        self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                        findings += 1
                except ValueError:
                    pass

        # Python ssl fallback for protocol/cert basics when openssl output is thin.
        if not info.protocols:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((host, port), timeout=10) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        info.protocols = [ssock.version() or "unknown"]
                        cert = ssock.getpeercert()
                        if cert:
                            info.not_after = str(cert.get("notAfter", ""))
                            san = cert.get("subjectAltName", ())
                            info.san = [str(item[1]) for item in san][:20]
            except (OSError, ssl.SSLError) as exc:
                self.note(f"TLS probe failed: {exc}")

        # Legacy protocol probe (TLS 1.0/1.1) - only flags if handshake succeeds.
        import warnings

        for legacy in ("TLSv1", "TLSv1_1"):
            try:
                # Deliberately requesting deprecated protocols: suppress the
                # intentional-deprecation warnings from the stdlib enum.
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    if legacy == "TLSv1":
                        ctx.minimum_version = ssl.TLSVersion.TLSv1
                        ctx.maximum_version = ssl.TLSVersion.TLSv1
                    else:
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_1
                        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
                with socket.create_connection((host, port), timeout=8) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host):
                        f = Finding(
                            title=f"Deprecated TLS protocol supported ({legacy.replace('_', '.')})",
                            category="weak_tls",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            status=FindingStatus.LEAD,
                            asset=host,
                            endpoint=f"https://{host}",
                            description=f"Server completed a handshake using {legacy.replace('_', '.')}.",
                            technical_details=f"Handshake succeeded with max_version={legacy}",
                            repro_steps=[f"openssl s_client -connect {host}:443 -{legacy.lower().replace('_','')} 2>&1 | head -5"],
                            expected_behavior="Only TLS 1.2+ accepted.",
                            observed_behavior=f"{legacy} handshake accepted.",
                            source_tool=SourceTool.OPENSSL,
                        )
                        f = assess(f)
                        self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                        findings += 1
            except (OSError, ssl.SSLError, ValueError):
                pass  # protocol correctly rejected

        self.ctx.state.set_checkpoint(self.ctx.scan_id, "web", "tls", info.model_dump())
        self.note(f"TLS: protocols={info.protocols or 'unknown'}, expiry={info.not_after or 'unknown'}")
        return {"tls_findings": findings, "tls_protocols": len(info.protocols)}

    # -- headers ------------------------------------------------------------------------------

    async def headers_analysis(self) -> dict[str, int]:
        result = await self.guarded_get(self.ctx.target_url, follow_redirects=True)
        if result.status is None:
            self.note("headers analysis: no response from target")
            return {}
        h = result.headers
        findings = 0
        https = urlsplit(result.url).scheme == "https"

        # HSTS
        if https and not h.get("strict-transport-security"):
            f = Finding(
                title="Missing Strict-Transport-Security header",
                category="missing_hsts",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                status=FindingStatus.LEAD,
                asset=self.ctx.target_host,
                endpoint=result.url,
                description="HTTPS site does not send HSTS.",
                technical_details="Response headers lack strict-transport-security.",
                repro_steps=[f"curl -sI '{result.url}' | grep -i strict-transport"],
                expected_behavior="Strict-Transport-Security present with reasonable max-age.",
                observed_behavior="Header absent.",
                source_tool=SourceTool.BUILT_IN,
            )
            f = assess(f)
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            findings += 1

        # CSP evaluation
        csp = h.get("content-security-policy", "")
        if not csp:
            f = Finding(
                title="Missing Content-Security-Policy header",
                category="missing_csp",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                status=FindingStatus.LEAD,
                asset=self.ctx.target_host,
                endpoint=result.url,
                description="No CSP deployed.",
                technical_details="Response headers lack content-security-policy.",
                repro_steps=[f"curl -sI '{result.url}' | grep -i content-security"],
                expected_behavior="Restrictive CSP deployed (report-only first).",
                observed_behavior="Header absent.",
                source_tool=SourceTool.BUILT_IN,
            )
            f = assess(f)
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            findings += 1
        else:
            weak = []
            if "unsafe-inline" in csp:
                weak.append("unsafe-inline")
            if "unsafe-eval" in csp:
                weak.append("unsafe-eval")
            if re.search(r"default-src\s+\*", csp) or re.search(r"script-src\s+\*", csp):
                weak.append("wildcard source")
            if weak:
                f = Finding(
                    title=f"Weak CSP directives ({', '.join(weak)})",
                    category="weak_csp",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.LEAD,
                    asset=self.ctx.target_host,
                    endpoint=result.url,
                    description=f"CSP contains weakening directives: {', '.join(weak)}",
                    technical_details=csp[:500],
                    repro_steps=[f"curl -sI '{result.url}' | grep -i content-security"],
                    expected_behavior="CSP without unsafe-inline/unsafe-eval/wildcards.",
                    observed_behavior=f"CSP: {csp[:200]}",
                    source_tool=SourceTool.BUILT_IN,
                )
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                findings += 1

        # Other hardening headers
        missing = []
        for hdr, label in (("x-content-type-options", "X-Content-Type-Options"),
                           ("x-frame-options", "X-Frame-Options"),
                           ("referrer-policy", "Referrer-Policy"),
                           ("permissions-policy", "Permissions-Policy")):
            if not h.get(hdr):
                # XFO may be replaced by frame-ancestors in CSP
                if hdr == "x-frame-options" and "frame-ancestors" in csp:
                    continue
                missing.append(label)
        if missing:
            f = Finding(
                title=f"Missing hardening headers ({', '.join(missing)})",
                category="missing_security_headers",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                status=FindingStatus.LEAD,
                asset=self.ctx.target_host,
                endpoint=result.url,
                description=f"Missing: {', '.join(missing)}",
                technical_details=f"Checked: {', '.join(missing)}",
                repro_steps=[f"curl -sI '{result.url}'"],
                expected_behavior="Standard hardening headers present.",
                observed_behavior=f"Missing: {', '.join(missing)}",
                source_tool=SourceTool.BUILT_IN,
            )
            f = assess(f)
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            findings += 1

        # Cookie flags
        set_cookie = h.get("set-cookie", "")
        if set_cookie:
            problems = []
            if "httponly" not in set_cookie.lower():
                problems.append("HttpOnly")
            if "secure" not in set_cookie.lower() and https:
                problems.append("Secure")
            if "samesite" not in set_cookie.lower():
                problems.append("SameSite")
            if problems:
                f = Finding(
                    title=f"Cookie security attributes missing ({', '.join(problems)})",
                    category="missing_security_headers",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    status=FindingStatus.LEAD,
                    asset=self.ctx.target_host,
                    endpoint=result.url,
                    description=f"Set-Cookie lacks: {', '.join(problems)}",
                    technical_details="Cookie attribute analysis of Set-Cookie header (values not logged).",
                    repro_steps=[f"curl -sI '{result.url}' | grep -i set-cookie"],
                    expected_behavior="Cookies set with HttpOnly, Secure (over HTTPS), SameSite.",
                    observed_behavior=f"Missing attributes: {', '.join(problems)}",
                    source_tool=SourceTool.BUILT_IN,
                )
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                findings += 1

        self.note(f"headers: {findings} finding(s), server={h.get('server', '?')}")
        return {"header_findings": findings}

    # -- HTTPS enforcement ----------------------------------------------------------------------

    async def https_enforcement(self) -> dict[str, int]:
        if urlsplit(self.ctx.target_url).scheme != "https":
            self.note("target is http://; HTTPS enforcement check skipped")
            return {}
        http_url = self.ctx.target_url.replace("https://", "http://", 1)
        try:
            self.ctx.scope.check_url(http_url)
        except Exception:  # noqa: BLE001
            self.note("http:// variant out of scope; enforcement check skipped")
            return {}
        try:
            result = await self.ctx.http.request("GET", http_url, follow_redirects=False)
        except Exception as exc:  # noqa: BLE001
            self.note(f"HTTP probe failed: {exc}")
            return {}
        findings = 0
        if result.is_redirect:
            location = result.header("location")
            if location.startswith("https://") or (
                    urlsplit(result.url).hostname and location.startswith("/")):
                self.note("HTTPS enforcement: HTTP redirects to HTTPS")
                return {}
            self.note(f"HTTP redirect does not target HTTPS: {location[:100]}")
        # No redirect at all, or redirect elsewhere -> finding.
        if result.status is not None and result.status < 400:
            f = Finding(
                title="Plain HTTP served without HTTPS enforcement",
                category="http_downgrade",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                status=FindingStatus.LEAD,
                asset=self.ctx.target_host,
                endpoint=http_url,
                description="The site serves content over plain HTTP without redirecting to HTTPS.",
                technical_details=f"GET {http_url} -> HTTP {result.status} (no HTTPS redirect)",
                repro_steps=[f"curl -sI '{http_url}'"],
                expected_behavior="301/302 redirect to https:// with HSTS.",
                observed_behavior=f"HTTP {result.status} served directly over plain HTTP.",
                source_tool=SourceTool.BUILT_IN,
            )
            f = assess(f)
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            findings += 1
        return {"https_enforcement_findings": findings}

    # -- WAF ----------------------------------------------------------------------------------------

    async def waf_detect(self) -> dict[str, int]:
        """wafw00f fingerprinting. INFORMATIONAL ONLY.

        0xDATE does not implement WAF bypass/evasion/stealth. Detection is
        recorded to inform the operator and adapt request profiles (e.g. keep
        request volume conservative), never to circumvent the control.
        """
        cmd, result = await self.run_tool(
            "wafw00f",
            base=[self.ctx.target_url],
            options={"output_format": "json", "find_all": True},
            timeout_s=120.0,
        )
        if result is None or not result.stdout.strip():
            self.note("wafw00f unavailable or produced no output")
            return {"waf": 0}
        wafs = rn.parse_wafw00f_json(result.stdout) or rn.parse_wafw00f_text(result.stdout)
        if wafs:
            self.ctx.fingerprint.waf = "; ".join(wafs[:3])
            f = Finding(
                title=f"WAF detected: {', '.join(wafs[:3])}",
                category="waf_detected",
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                status=FindingStatus.LEAD,
                asset=self.ctx.target_host,
                endpoint=self.ctx.target_url,
                description="A web application firewall was identified. Informational: 0xDATE "
                            "never attempts to bypass or evade security controls.",
                technical_details=f"wafw00f output: {result.stdout[:500]}",
                repro_steps=[f"wafw00f -j '{self.ctx.target_url}'"],
                expected_behavior="N/A (informational).",
                observed_behavior=f"WAF: {', '.join(wafs[:3])}",
                source_tool=SourceTool.WAFW00F,
            )
            f = assess(f)
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            self.note(f"WAF detected: {', '.join(wafs[:3])} (informational; no bypass attempted)")
            return {"waf": len(wafs)}
        self.note("no WAF identified by wafw00f")
        return {"waf": 0}

    # -- nuclei ---------------------------------------------------------------------------------------

    async def nuclei_scan(self) -> dict[str, int]:
        """Template-based scanning with the full raw tag set.

        RAW mode (v0.3+): exposures, misconfiguration, default-logins, panels,
        tech-detect, vuln, cve, takeover — all always on. Destructive/dos/
        intrusive template classes stay excluded. All nuclei alerts are
        imported as LEADS (never auto-confirmed).
        """
        tags = ("exposures,misconfiguration,default-logins,expose-panels,tech-detect,"
                "vuln,cve,takeover")
        options: dict[str, Any] = {
            "tags": tags,
            "exclude_tags": "dos,intrusive,fuzz,brute-force,brute",
            "severity": "medium,high,critical",
            "jsonl": True,
            "silent": True,
            "no_color": True,
            "rate_limit": str(max(2, int(self.ctx.config.rate_limit))),
            "concurrency": str(min(10, self.ctx.config.concurrency)),
            "timeout": "10",
        }
        # Pass the templates directory explicitly: nuclei's default-path
        # discovery varies by version/install (e.g. ~/.local/nuclei-templates
        # on some systems), and a missing templates dir means a silent
        # zero-template scan.
        from zeroxdate.core.exploit_intel import find_nuclei_templates_dir

        templates_dir = find_nuclei_templates_dir()
        if templates_dir is not None:
            options["templates"] = str(templates_dir)
        else:
            self.note("nuclei templates directory not found; run 'nuclei -update-templates'")

        cmd, result = await self.run_tool(
            "nuclei",
            base=["-u", self.ctx.target_url],
            options=options,
            timeout_s=600.0,
        )
        if result is None or not result.stdout.strip():
            self.note("nuclei: no output (unavailable, no templates, or no findings)")
            return {"nuclei_findings": 0}
        findings = rn.parse_nuclei_jsonl(result.stdout)
        imported = 0
        for f in findings:
            # Scope-check every nuclei hit before importing.
            hit_url = f.endpoint or f.asset
            if hit_url and not self.in_scope_url(hit_url):
                self.note(f"nuclei: dropped out-of-scope alert for {hit_url}")
                continue
            f = assess(f)
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            imported += 1
        self.note(f"nuclei: {imported} in-scope alerts imported as leads")
        return {"nuclei_findings": imported}

    # -- exposed files -------------------------------------------------------------------------------

    async def exposed_files(self) -> dict[str, int]:
        base = self.ctx.target_url.rstrip("/")
        findings = 0
        checked = 0
        for path, signature, category, title, severity in EXPOSED_FILE_CHECKS:
            url = base + path
            if not self.in_scope_url(url):
                continue
            checked += 1
            try:
                result = await self.guarded_get(url, follow_redirects=False)
            except Exception as exc:  # noqa: BLE001
                self.log.debug("exposed file probe failed %s: %s", url, exc)
                continue
            if result.status != 200 or not result.body:
                continue
            # Signature check prevents false positives from catch-all 200 pages.
            # Patterns are str-compiled; search the decoded sample (binary
            # signatures like the zip magic survive utf-8 decoding).
            sample_text = result.body[:4096].decode("utf-8", errors="replace")
            if not signature.search(sample_text):
                continue
            f = Finding(
                title=f"{title}: {path}",
                category=category,
                severity=severity,
                confidence=Confidence.HIGH,
                status=FindingStatus.LEAD,  # exposure confirmed by signature; impact review manual
                asset=self.ctx.target_host,
                endpoint=url,
                description=f"Sensitive file {path} returned HTTP 200 with matching content signature.",
                technical_details=f"Signature matched at {path}; first bytes: {sample_text[:120]!r}",
                repro_steps=[f"curl -sI '{url}'", f"curl -s '{url}' | head -5"],
                expected_behavior="404/403 for sensitive files.",
                observed_behavior="200 with sensitive content signature.",
                source_tool=SourceTool.BUILT_IN,
            )
            ev = self.ctx.evidence.capture_http(
                f"exposed-{abs(hash(path)) % 10**8}",
                (result.exchange.render() if result.exchange else f"GET {url} -> 200"),
            )
            self.ctx.evidence.link_to_finding(f, ev)
            f = assess(f)
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            findings += 1
            self.note(f"EXPOSED: {path} ({title})")
        self.note(f"exposed files: checked {checked} paths, {findings} signature-confirmed exposures")
        return {"exposed_files_checked": checked, "exposed_files_found": findings}

    # -- port scan (opt-in) ----------------------------------------------------------------------------

    async def port_scan(self) -> dict[str, int]:
        """TCP connect port scan - ONLY when explicitly enabled (config.port_scan).

        Tool chain: naabu (fast) -> rustscan -> nmap (most detailed). Conservative
        rates, scope-limited to the target host. Results recorded to the
        web.port_scan checkpoint for the attack-surface map.
        """
        host = self.ctx.target_host
        open_ports: list[dict] = []
        used = ""

        # 1) naabu
        cmd, result = await self.run_tool(
            "naabu", base=["-host", host, "-top-ports", "100", "-silent", "-json"],
            timeout_s=300.0,
        )
        if result is not None and result.stdout.strip():
            for line in result.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    import json as _json

                    obj = _json.loads(line)
                    if obj.get("port"):
                        open_ports.append({
                            "port": str(obj["port"]),
                            "protocol": str(obj.get("protocol", "tcp")),
                            "service": str(obj.get("service", "") or ""),
                        })
                        used = used or "naabu"
                except ValueError:
                    continue

        # 2) rustscan fallback
        if not open_ports and self.ctx.tools.is_available("rustscan"):
            cmd, result = await self.run_tool(
                "rustscan", base=["-a", host, "-t", "100", "--", "-sT", "--top-ports", "100"],
                timeout_s=300.0,
            )
            if result is not None and result.stdout:
                for m in re.finditer(r"(?m)^(\d+)/(tcp|udp)\s+(open|filtered)?\s*(\S*)", result.stdout):
                    open_ports.append({"port": m.group(1), "protocol": m.group(2),
                                       "service": m.group(4) if m.group(4) != "open" else ""})
                used = used or "rustscan"

        # 3) nmap fallback (most detailed: service/version detection)
        if not open_ports:
            cmd, result = await self.run_tool(
                "nmap",
                base=["-sT", "--top-ports", "100", "--open", "-oX", "-", host],
                options={"reason": True},
                timeout_s=600.0,
            )
            if result is not None and result.stdout:
                entries = rn.parse_nmap_xml(result.stdout)
                open_ports = [
                    {"port": e.get("port", ""), "protocol": e.get("protocol", "tcp"),
                     "service": e.get("service", "")}
                    for e in entries if e.get("port_state") == "open"
                ]
                used = used or "nmap"

        if not open_ports:
            self.note("port scan: no scanner available or no open ports found")
            return {"open_ports": 0}

        services = sorted({f"{p['port']}/{p['protocol']}:{p['service'] or '?'}" for p in open_ports})
        # Checkpoint for the attack-surface map.
        self.ctx.state.set_checkpoint(self.ctx.scan_id, "web", "port_scan",
                                      {"hosts": {host: services}, "tool": used})
        self.ctx.fingerprint.exposed_services = services[:20]
        f = Finding(
            title=f"Open ports on {host}: {', '.join(services[:8])}",
            category="exposed_services",
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            status=FindingStatus.LEAD,
            asset=host,
            endpoint=f"https://{host}",
            description=f"TCP connect scan ({used}) found open ports: {', '.join(services)}",
            technical_details="; ".join(services),
            repro_steps=[f"nmap -sT --top-ports 100 {host}"],
            expected_behavior="Only intended services exposed.",
            observed_behavior=f"Open: {', '.join(services)}",
            source_tool=SourceTool.NMAP if used == "nmap" else SourceTool.BUILT_IN,
        )
        f = assess(f)
        self.ctx.state.upsert_finding(self.ctx.scan_id, f)
        self.note(f"port scan ({used}): {len(open_ports)} open ports")
        return {"open_ports": len(open_ports), "scan_tool": used}

    # -- optional extra scanners ---------------------------------------------------------

    async def whatweb_scan(self) -> dict[str, int]:
        """WhatWeb fingerprinting (only when installed; complements built-in fp)."""
        if not self.ctx.tools.is_available("whatweb"):
            return {}
        cmd, result = await self.run_tool(
            "whatweb", base=[self.ctx.target_url],
            options={"log_json": "-"}, timeout_s=120.0,
        )
        if result is None or not result.stdout.strip():
            return {}
        try:
            import json as _json

            for line in result.stdout.splitlines():
                try:
                    obj = _json.loads(line)
                except ValueError:
                    continue
                plugins = obj.get("plugins") or {}
                for pname, pdata in plugins.items():
                    if isinstance(pdata, dict):
                        ver = (pdata.get("version") or [""])[0]
                        label = f"{pname}" + (f" {ver}" if ver else "")
                        if label and label not in self.ctx.fingerprint.exposed_services:
                            self.ctx.fingerprint.exposed_services.append(label)
        except Exception:  # noqa: BLE001
            pass
        self.note("whatweb fingerprinting recorded")
        return {"whatweb": 1}

    async def nikto_scan(self) -> dict[str, int]:
        """Nikto web server scan (only when installed; conservative defaults)."""
        if not self.ctx.tools.is_available("nikto"):
            return {}
        cmd, result = await self.run_tool(
            "nikto", base=[],
            options={"host": self.ctx.target_url, "timeout": "10"},
            timeout_s=300.0,  # hard cap: nikto's default check set is slow
        )
        if result is None or not result.stdout:
            return {}
        unique_items = parse_nikto_items(result.stdout)
        imported = 0
        for item in unique_items[:40]:
            f = Finding(
                title=f"Nikto: {item[:120]}",
                category="nikto_alert",
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                status=FindingStatus.LEAD,
                asset=self.ctx.target_host,
                endpoint=self.ctx.target_url,
                description="Nikto reported this item; review before treating as a finding.",
                technical_details=item[:300],
                repro_steps=[item[:200]],
                source_tool=SourceTool.BUILT_IN,
            )
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)
            imported += 1
        self.note(f"nikto: {imported} items imported as leads")
        return {"nikto_items": imported}

    # -- dependency analysis -----------------------------------------------------------------------------

    async def dependency_analysis(self) -> dict[str, int]:
        findings = 0
        # 1) retire.js over downloaded JS (Engine 1 files).
        js_files = self.ctx.state.get_js_files(self.ctx.scan_id)
        if js_files:
            js_dir = str(self.ctx.evidence.js_dir())
            cmd, result = await self.run_tool(
                "retire", base=[],
                options={"path": js_dir, "output_format": "json"},
            )
            if result is not None and result.stdout.strip():
                deps = rn.parse_retire_json(result.stdout)
                vuln = [d for d in deps if d.vulnerable]
                if vuln:
                    f = Finding(
                        title=f"{len(vuln)} vulnerable JS dependency lead(s) (retire.js)",
                        category="vulnerable_dependency",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.LEAD,
                        asset=self.ctx.target_host,
                        description="Advisory-matched vulnerable client-side dependencies.",
                        technical_details="\n".join(
                            f"- {d.name}@{d.version}: {', '.join(d.cve[:5])}" for d in vuln[:30]),
                        repro_steps=["Verify dependency versions in the referenced JS files."],
                        impact="Known client-side library vulnerabilities may enable XSS/data exposure.",
                        remediation="Upgrade dependencies.",
                        source_tool=SourceTool.RETIRE,
                    )
                    f = assess(f)
                    self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                    findings += 1

        # 2) Optional local directory: syft SBOM + osv-scanner + trivy + gitleaks.
        sbom_dir = getattr(self.ctx.config, "sbom_dir", "")
        if sbom_dir and Path(sbom_dir).expanduser().is_dir():
            target_dir = str(Path(sbom_dir).expanduser().resolve())
            # SBOM
            cmd, result = await self.run_tool(
                "syft", base=[f"dir:{target_dir}"],
                options={"output": "json", "quiet": True},
            )
            if result is not None and result.stdout.strip():
                sbom_path = self.ctx.evidence.store_text(
                    "sbom.syft.json", result.stdout[:5_000_000], subdir="evidence")
                self.note(f"SBOM generated: {sbom_path}")
            # osv-scanner (lockfiles/source)
            cmd, result = await self.run_tool(
                "osv_scanner", base=["scan", "source", "-r", target_dir],
                options={"json": True},
                timeout_s=600.0,
            )
            if result is not None and result.stdout.strip():
                vulns = rn.parse_osv_json(result.stdout)
                if vulns:
                    f = Finding(
                        title=f"{len(vulns)} OSV vulnerability matches in {sbom_dir}",
                        category="vulnerable_dependency",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.LEAD,
                        asset=self.ctx.target_host,
                        description="OSV database matches against the provided directory.",
                        technical_details="\n".join(
                            f"- {v['id']} ({v.get('package', '?')}@{v.get('ecosystem', '?')})"
                            for v in vulns[:30]),
                        repro_steps=[f"osv-scanner scan source -r {target_dir} --json"],
                        remediation="Upgrade affected dependencies.",
                        source_tool=SourceTool.OSV,
                    )
                    f = assess(f)
                    self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                    findings += 1
            # trivy fs scan
            cmd, result = await self.run_tool(
                "trivy", base=["fs", "--format", "json", "--quiet", target_dir],
                options={"no_progress": True},
                timeout_s=600.0,
            )
            if result is not None and result.stdout.strip():
                vulns = rn.parse_trivy_json(result.stdout)
                if vulns:
                    f = Finding(
                        title=f"{len(vulns)} trivy findings in {sbom_dir}",
                        category="vulnerable_dependency",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.LEAD,
                        asset=self.ctx.target_host,
                        description="Trivy filesystem scan findings (review relevance to the web target).",
                        technical_details="\n".join(
                            f"- {v['id']} {v.get('package', '?')}@{v.get('installed', '?')} "
                            f"({v.get('severity', '?')})" for v in vulns[:30]),
                        repro_steps=[f"trivy fs --format json {target_dir}"],
                        remediation="Upgrade affected packages.",
                        source_tool=SourceTool.TRIVY,
                    )
                    f = assess(f)
                    self.ctx.state.upsert_finding(self.ctx.scan_id, f)
                    findings += 1
            # gitleaks over the directory
            report_path = str(self.ctx.evidence.scan_dir / "evidence" / "gitleaks-sbom.json")
            cmd, result = await self.run_tool(
                "gitleaks", base=["detect"],
                options={"source": target_dir, "report_format": "json",
                         "report_path": report_path, "no_banner": True},
                ok_returncodes=(0, 1),
            )
            if result is not None:
                rp = Path(report_path)
                text = rp.read_text(encoding="utf-8") if rp.exists() else result.stdout
                leads = rn.parse_gitleaks_json(text)
                if leads:
                    self.note(f"gitleaks: {len(leads)} secret candidates in {sbom_dir} (leads)")
        else:
            self.note("no --sbom-dir provided; dependency deep-scan skipped "
                      "(JS-level retire.js analysis still ran)")
        return {"dependency_findings": findings}


def _extract_pem(openssl_output: str) -> bytes:
    """Extract the PEM certificate block from openssl s_client output."""
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                  openssl_output, re.S)
    return m.group(0).encode() if m else b""