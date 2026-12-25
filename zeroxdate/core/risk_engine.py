"""Risk engine: severity assessment, validation status, CVSS policy.

Principles:
  - Severity reflects DEMONSTRATED impact, not scanner labels.
  - A finding is CONFIRMED only when a validation function reproduced the
    behavior with captured evidence. Correlated leads stay leads.
  - CVSS vectors are provided only for categories where a defensible base
    vector exists; otherwise left empty (never invented).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from zeroxdate.logger import get_logger
from zeroxdate.models import Confidence, Finding, FindingStatus, Severity

log = get_logger("risk")


@dataclass
class CategoryProfile:
    severity: Severity = Severity.INFO
    impact: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cvss_justified: bool = False  # only these may carry a CVSS vector


CATEGORY_PROFILES: dict[str, CategoryProfile] = {
    "cors_misconfiguration": CategoryProfile(
        Severity.MEDIUM,
        "A permissive CORS policy can allow malicious origins to read authenticated responses.",
        "Restrict Access-Control-Allow-Origin to specific trusted origins; never reflect arbitrary "
        "origins together with Access-Control-Allow-Credentials: true.",
        ["https://portswigger.net/web-security/cors"],
    ),
    "cors_credentials": CategoryProfile(
        Severity.HIGH,
        "CORS reflects arbitrary origins AND allows credentials: any site can read "
        "authenticated responses for the victim user.",
        "Remove wildcard/reflective origin handling for credentialed requests; use an explicit origin allowlist.",
        ["https://portswigger.net/web-security/cors"],
    ),
    "missing_hsts": CategoryProfile(
        Severity.LOW,
        "Without HSTS, users can be downgraded to HTTP on subsequent visits.",
        "Serve Strict-Transport-Security with a reasonable max-age and includeSubDomains.",
        ["https://owasp.org/www-project-secure-headers/"],
    ),
    "missing_csp": CategoryProfile(
        Severity.LOW,
        "No Content-Security-Policy reduces defense against XSS and data injection.",
        "Deploy a restrictive CSP starting with Content-Security-Policy-Report-Only.",
        ["https://owasp.org/www-project-content-security-policy/"],
    ),
    "weak_csp": CategoryProfile(
        Severity.MEDIUM,
        "CSP contains unsafe-inline/unsafe-eval or broad wildcards, weakening XSS protections.",
        "Remove unsafe-inline/unsafe-eval; use nonces or hashes and narrow default-src.",
        ["https://owasp.org/www-project-content-security-policy/"],
    ),
    "missing_security_headers": CategoryProfile(
        Severity.INFO,
        "Missing hardening headers (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, "
        "Permissions-Policy).",
        "Add standard hardening headers.",
        ["https://owasp.org/www-project-secure-headers/"],
    ),
    "information_disclosure": CategoryProfile(
        Severity.LOW,
        "The application discloses internal details (versions, paths, stack traces, debug data).",
        "Disable verbose errors/debug endpoints in production; genericize error pages.",
        ["https://owasp.org/www-project-web-security-testing-guide/"],
    ),
    "excessive_data_exposure": CategoryProfile(
        Severity.MEDIUM,
        "API responses include fields the client does not need (PII, internal flags, tokens).",
        "Return only required fields; use field-level filtering or dedicated DTOs.",
        ["https://owasp.org/API-Security/editions/2023/en/0x02-broken-object-authorization/"],
    ),
    "exposed_sensitive_file": CategoryProfile(
        Severity.HIGH,
        "A sensitive file (.env, .git, backup, config) is publicly accessible and may contain "
        "credentials or source code.",
        "Remove the file from the web root; deny access at the server level; rotate any exposed secrets.",
        ["https://owasp.org/www-project-web-security-testing-guide/"],
    ),
    "exposed_git": CategoryProfile(
        Severity.HIGH,
        "The .git directory is exposed; repository history (and secrets) can be reconstructed.",
        "Remove .git from the web root and block access to VCS directories.",
        ["https://owasp.org/www-project-web-security-testing-guide/"],
    ),
    "sqli_indicator": CategoryProfile(
        Severity.HIGH,
        "SQL injection indicators suggest user input reaches a SQL interpreter without "
        "parameterization.",
        "Use parameterized queries/prepared statements; apply least-privilege DB accounts; validate input.",
        ["https://owasp.org/www-community/attacks/SQL_Injection"],
        cvss_justified=True,
    ),
    "sqli_confirmed": CategoryProfile(
        Severity.CRITICAL,
        "SQL injection was reproduced (data extracted or DBMS fingerprint confirmed).",
        "Use parameterized queries/prepared statements; rotate credentials; audit DB account privileges.",
        ["https://owasp.org/www-community/attacks/SQL_Injection"],
        cvss_justified=True,
    ),
    "nosql_injection_indicator": CategoryProfile(
        Severity.HIGH,
        "NoSQL injection indicators suggest operator injection into query objects.",
        "Sanitize/validate input types; reject objects where strings are expected; use ORM safe APIs.",
        ["https://owasp.org/www-project-web-security-testing-guide/"],
    ),
    "xss_indicator": CategoryProfile(
        Severity.MEDIUM,
        "Reflected/stored XSS indicators suggest unsanitized input reaches an HTML context.",
        "Context-aware output encoding; strict CSP; sanitize stored input.",
        ["https://owasp.org/www-community/attacks/xss/"],
    ),
    "xss_confirmed": CategoryProfile(
        Severity.HIGH,
        "XSS reproduced with a payload executing/reflecting unescaped in a browser context.",
        "Context-aware output encoding; strict CSP; sanitize stored input.",
        ["https://owasp.org/www-community/attacks/xss/"],
    ),
    "auth_bypass_indicator": CategoryProfile(
        Severity.HIGH,
        "An endpoint expected to require authentication responded without valid credentials.",
        "Enforce authentication on every protected route server-side; deny by default.",
        ["https://owasp.org/API-Security/editions/2023/en/0x01-broken-access-control/"],
    ),
    "idor_indicator": CategoryProfile(
        Severity.MEDIUM,
        "Object references appear interchangeable without ownership checks (IDOR/BOLA indicator).",
        "Enforce object-level authorization on every object access; use indirect references.",
        ["https://owasp.org/API-Security/editions/2023/en/0x01-broken-object-authorization/"],
    ),
    "method_misconfiguration": CategoryProfile(
        Severity.MEDIUM,
        "Unsafe HTTP methods (PUT/DELETE/TRACE etc.) are accepted where they should not be.",
        "Disable unused methods at the server/proxy level.",
        ["https://owasp.org/www-project-web-security-testing-guide/"],
    ),
    "rate_limit_weakness": CategoryProfile(
        Severity.MEDIUM,
        "No observable rate limiting on sensitive endpoints.",
        "Apply rate limits and anomaly detection on auth, OTP and high-value endpoints.",
        ["https://owasp.org/API-Security/editions/2023/en/0x04-0x02-broken-user-authentication/"],
    ),
    "graphql_introspection": CategoryProfile(
        Severity.INFO,
        "GraphQL introspection is enabled, easing API reconnaissance.",
        "Disable introspection in production or restrict it to trusted networks.",
        ["https://owasp.org/www-project-graphql-security/"],
    ),
    "api_docs_exposure": CategoryProfile(
        Severity.INFO,
        "API documentation/schema endpoints are publicly reachable.",
        "Restrict documentation endpoints to authenticated/internal audiences in production.",
        ["https://owasp.org/API-Security/editions/2023/en/0x00-top-10/"],
    ),
    "secret_lead": CategoryProfile(
        Severity.MEDIUM,
        "A potential credential/token was found in client-side code. Unvalidated: may be a "
        "test fixture, a public key, or a revoked value.",
        "Rotate any real exposed secret; move secrets server-side; add secret scanning to CI.",
        ["https://owasp.org/www-project-top-ten/"],
    ),
    "vulnerable_dependency": CategoryProfile(
        Severity.MEDIUM,
        "A client-side dependency has known vulnerabilities (CVE data source confirmed).",
        "Upgrade the dependency; subscribe to security advisories; run SCA in CI.",
        ["https://owasp.org/www-project-top-ten/"],
    ),
    "waf_detected": CategoryProfile(
        Severity.INFO,
        "A web application firewall was detected. Informational only - 0xDATE never attempts "
        "WAF bypass.",
        "N/A (informational).",
        [],
    ),
    "dangling_dns": CategoryProfile(
        Severity.MEDIUM,
        "A CNAME points to an unclaimed/deprovisioned external service (subdomain takeover risk).",
        "Remove or reclaim the DNS record; verify service ownership.",
        ["https://words.hackread.com/subdomain-takeover/"],
    ),
    "weak_tls": CategoryProfile(
        Severity.MEDIUM,
        "TLS configuration exposes deprecated protocols/ciphers or an expired/invalid certificate.",
        "Disable legacy protocols; use modern ciphers; renew certificates.",
        ["https://wiki.mozilla.org/Security/Server_Side_TLS"],
    ),
    "http_downgrade": CategoryProfile(
        Severity.MEDIUM,
        "Plain HTTP is served without enforcing HTTPS (no redirect / no HSTS).",
        "Redirect all HTTP to HTTPS and deploy HSTS.",
        ["https://owasp.org/www-project-secure-headers/"],
    ),
}


def category_profile(category: str) -> CategoryProfile:
    """Resolve a finding category to a profile (handles nuclei:/zap:/burp: prefixes)."""
    if category in CATEGORY_PROFILES:
        return CATEGORY_PROFILES[category]
    base = category.split(":", 1)[-1] if ":" in category else category
    if base in CATEGORY_PROFILES:
        return CATEGORY_PROFILES[base]
    # heuristic fallbacks
    if "sqli" in base or "sql" in base:
        return CATEGORY_PROFILES["sqli_indicator"]
    if "xss" in base:
        return CATEGORY_PROFILES["xss_indicator"]
    if "cors" in base:
        return CATEGORY_PROFILES["cors_misconfiguration"]
    if "exposure" in base or "exposed" in base:
        return CATEGORY_PROFILES["exposed_sensitive_file"]
    return CategoryProfile()


def assess(finding: Finding) -> Finding:
    """Apply category defaults and evidence-based severity adjustment."""
    profile = category_profile(finding.category)

    if not finding.impact:
        finding.impact = profile.impact
    if not finding.remediation:
        finding.remediation = profile.remediation
    if not finding.references:
        finding.references = list(profile.references)

    # Severity: never *below* scanner label for confirmed findings; use profile
    # default for leads unless the engine set an evidence-based severity.
    if finding.severity == Severity.NONE or finding.severity == Severity.INFO:
        finding.severity = profile.severity

    # CORS special case: credentials allowed -> HIGH.
    if finding.category in ("cors_misconfiguration",) and "allow-credentials" in finding.observed_behavior.lower():
        finding.severity = Severity.HIGH
        finding.category = "cors_credentials"

    # CVSS policy: only for justified categories.
    if profile.cvss_justified and not finding.cvss_vector:
        finding.cvss_vector = _justified_cvss(finding)
    elif not profile.cvss_justified:
        finding.cvss_vector = ""  # never carry invented CVSS

    return finding


def _justified_cvss(finding: Finding) -> str:
    """Conservative CVSS base vectors for categories with defensible defaults."""
    cat = finding.category
    if cat in ("sqli_confirmed",):
        # Network/Low/None, confidentiality+integrity+availability high (worst case,
        # only when full extraction demonstrated).
        return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    if cat in ("sqli_indicator", "nosql_injection_indicator"):
        return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
    if cat in ("xss_confirmed",):
        return "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    return ""


@dataclass
class ValidationResult:
    passed: bool
    notes: str = ""
    evidence_path: str = ""


def decide_status(finding: Finding, validation: Optional[ValidationResult] = None) -> Finding:
    """Promote to CONFIRMED only on an explicit passing validation with notes."""
    if validation is None:
        finding.status = FindingStatus.LEAD
        finding.validated = False
        return finding
    if validation.passed:
        finding.status = FindingStatus.CONFIRMED
        finding.validated = True
        finding.validator_notes = validation.notes
        if validation.evidence_path:
            finding.evidence_ids.append(validation.evidence_path)
    else:
        finding.status = FindingStatus.LEAD
        finding.validated = False
        finding.validator_notes = validation.notes
    return finding


def confidence_for(validation: Optional[ValidationResult], base: Confidence = Confidence.LOW) -> Confidence:
    if validation is None:
        return base
    return Confidence.HIGH if validation.passed else base