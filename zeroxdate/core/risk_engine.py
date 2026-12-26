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


# Short exploitation-potential analyses per category (report content for the
# human researcher; 0xDATE never weaponizes anything itself).
_EXPLOITATION_NOTES: dict[str, str] = {
    "sqli_indicator": "An attacker could manipulate backend queries through this parameter: "
                      "extract credentials/PII, bypass authentication, or modify data, "
                      "depending on the DB account's privileges. Error-based confirmation "
                      "here usually means statement structure is controllable.",
    "sqli_confirmed": "Query structure is demonstrably controllable. Depending on DB privileges "
                      "and stack, this escalates to full data exfiltration, authentication "
                      "bypass, or (rarely, with FILE/OS privileges) code execution.",
    "nosql_injection_indicator": "Operator injection into query objects could let an attacker "
                                 "bypass authentication filters (e.g. $ne/$gt tricks) or dump "
                                 "collection contents if the driver passes user input through.",
    "xss_indicator": "Unencoded reflection could let an attacker run script in a victim's "
                     "session: steal cookies/tokens, perform actions as the victim, phishing, "
                     "or deface. Stored variants are far more severe than reflected.",
    "xss_confirmed": "Script execution in the victim context is reproducible. Escalation paths: "
                     "session/token theft, CSRF-style actions, keylogging, spread via stored "
                     "content or self-XSS lures.",
    "idor_indicator": "Object references appear interchangeable. If ownership checks are "
                      "missing server-side, an attacker could enumerate IDs to read/modify "
                      "other users' records (BOLA). Requires multi-identity confirmation.",
    "ssrf_indicator": "If the server fetches attacker-influenced URLs, an attacker could reach "
                      "internal services/metadata endpoints (cloud IAM credentials) or port-scan "
                      "the internal network through the target.",
    "path_traversal_indicator": "Path manipulation could expose files outside the web root: "
                                "source code, configs with credentials, or (with write "
                                "primitives) overwrite executable files.",
    "lfi_indicator": "File inclusion could expose local sensitive files; with log poisoning or "
                     "upload primitives it can escalate toward code execution.",
    "cmd_injection_indicator": "Command metacharacter handling could allow arbitrary command "
                               "execution on the host with the service account's privileges.",
    "ssti_indicator": "Template expression evaluation could allow reading server internals and, "
                      "with dangerous template features, code execution.",
    "open_redirect": "An attacker could weaponize the trusted domain for phishing: links appear "
                     "to come from the real site but land on attacker-controlled pages; also "
                     "usable to steal OAuth tokens via redirect_uri chaining.",
    "crlf_injection_indicator": "Header/response splitting could enable cache poisoning, "
                                "cookie injection, or XSS via injected response content.",
    "cors_credentials": "Any website could make authenticated cross-origin reads: a victim "
                        "visiting an attacker page would have their session data (messages, "
                        "PII, account state) exfiltrated silently.",
    "cors_misconfiguration": "Cross-origin reads are possible for the reflected/wildcard origin; "
                             "impact scales with what the endpoint exposes and whether "
                             "credentials are involved.",
    "auth_bypass_indicator": "If the endpoint truly serves protected data without "
                             "authentication, an attacker could access account/admin "
                             "functionality directly; verify with unauthenticated requests "
                             "before reporting as exploitable.",
    "access_control_lead": "Inconsistent enforcement between routes could let an attacker reach "
                           "protected functionality via the weaker path (horizontal/vertical "
                           "privilege escalation). Confirm with two test identities.",
    "access_control_inconsistency": "A variation returned protected content: if confirmed with "
                                    "proper identities, this is an authorization bypass "
                                    "reachable by any unauthenticated/low-priv user.",
    "exposed_sensitive_file": "Publicly readable sensitive file: direct credential/config "
                              "leak. Rotate anything found; attackers routinely harvest these.",
    "exposed_git": "Exposed VCS metadata allows full source reconstruction (history, branches, "
                   "secrets committed in the past) — treat every credential in it as leaked.",
    "secret_lead": "If a candidate secret is real and active, an attacker gains whatever "
                   "the credential grants (API access, data, billing). Validate before use "
                   "or reporting; rotate immediately if real.",
    "information_disclosure": "Verbose errors leak internals (paths, versions, SQL, stack "
                              "frames) that sharpen other attacks: version-specific exploits, "
                              "query manipulation, and targeted payloads.",
    "excessive_data_exposure": "Over-broad responses leak fields clients don't need (PII, "
                               "internal flags, tokens) — bulk-harvestable by any caller and "
                               "a frequent source of GDPR-style incidents.",
    "method_misconfiguration": "Unsafe enabled methods may allow state-changing operations "
                               "(PUT/DELETE) or cross-site tracing attacks the app doesn't "
                               "expect; exploitability depends on server-side checks.",
    "rate_limit_weakness": "Without rate limits, credential stuffing, brute force, OTP "
                           "breaking, and bulk scraping become practical at scale.",
    "graphql_introspection": "Full schema disclosure accelerates targeted attacks: hidden "
                             "mutations/admin fields become discoverable for enumeration.",
    "api_docs_exposure": "Public docs reveal the complete attack surface (endpoints, params, "
                         "auth schemes) — reduces attacker reconnaissance cost to zero.",
    "cve_intelligence": "If the matched advisory applies to the deployed version and "
                        "configuration, the vulnerability is exploitable per the advisory; "
                        "verify version + preconditions before treating as confirmed.",
    "dangling_dns": "If the referenced service can be claimed, an attacker controls content "
                    "served under the trusted subdomain (cookie theft, phishing, OAuth takeover).",
    "subdomain_takeover": "Service under the target domain can be claimed by an attacker: "
                          "full content/credential control under a trusted hostname.",
    "weak_tls": "Downgrade/cipher weaknesses allow MITM interception or modification of "
                "traffic between client and server for on-path attackers.",
    "http_downgrade": "Plain-HTTP content enables on-path interception/modification (session "
                      "theft, content injection) without any client-side flaw.",
    "missing_hsts": "On-path attackers can SSL-strip subsequent visits: sessions exposed to "
                    "interception on hostile networks.",
    "port_knocking": "Informational record of an authorized, operator-configured action; "
                     "interpret availability changes in context.",
    "exposed_services": "Unintended open ports expand the attack surface; each service is a "
                        "potential entry point needing its own assessment.",
    "nikto_alert": "Scanner-reported item; verify manually before treating as exploitable.",
    "injection_probe_sqli": "Parameter reaches a SQL-controllable context: error/boolean "
                            "deltas suggest query manipulation. Confirm with safe, "
                            "non-destructive techniques and a DBA before reporting severity.",
    "injection_probe_xss": "Input reflects unencoded into the response: a browser would "
                           "execute attacker-supplied script in this context. Confirm context "
                           "(HTML/JS/attribute) manually.",
    "injection_probe_ssti": "Expression evaluation artifacts in the response: template "
                            "injection likely. Assess sandbox features before escalation.",
    "injection_probe_lfi": "Local file content appeared in the response: traversal reaches "
                           "the filesystem. Assess writability/inclusion escalation paths.",
    "injection_probe_cmd": "Command-output marker appeared in the response: OS command "
                           "execution likely. Treat as critical pending manual confirmation.",
    "injection_probe_open_redirect": "Attacker-influenced URL accepted into a redirect "
                                     "location: phishing/token-theft vector.",
    "injection_probe_crlf": "Injected header/canary reflected into response structure: "
                            "response splitting possible.",
    "injection_probe_nosql": "Operator-injection behavior change observed: query-object "
                             "injection likely; confirm with safe probes.",
}


def _exploitation_default(finding: Finding) -> str:
    """Best available exploitation-potential note for a finding."""
    cat = finding.category
    if cat in _EXPLOITATION_NOTES:
        return _EXPLOITATION_NOTES[cat]
    # Scanner-prefixed categories: strip prefix and retry.
    base = cat.split(":", 1)[-1] if ":" in cat else cat
    if base in _EXPLOITATION_NOTES:
        return _EXPLOITATION_NOTES[base]
    # Generic fallback derived from the profile impact.
    profile = category_profile(cat)
    if profile.impact:
        return (f"Exploitation potential follows from the impact above: "
                f"{profile.impact.rstrip('.')} — verify applicability manually before "
                f"reporting as exploitable.")
    return ("Verify manually: reproduce the observed behavior, confirm the security "
            "boundary that was crossed, and assess what an attacker could reach with it.")


def assess(finding: Finding) -> Finding:
    """Apply category defaults and evidence-based severity adjustment."""
    profile = category_profile(finding.category)

    if not finding.impact:
        finding.impact = profile.impact
    if not finding.remediation:
        finding.remediation = profile.remediation
    if not finding.references:
        finding.references = list(profile.references)

    # v0.4 rich-detail defaults (engines may set these explicitly).
    if not finding.location:
        finding.location = (finding.endpoint or finding.asset
                            or f"category:{finding.category}")
    if not finding.access_method:
        curl_steps = [s for s in finding.repro_steps if s.strip().startswith(("curl", "GET", "POST", "http"))]
        if curl_steps:
            finding.access_method = curl_steps[0][:400]
        elif finding.endpoint:
            method = "request"
            finding.access_method = (f"Send a {method} to {finding.endpoint} "
                                     f"(see reproduction steps for exact request).")
        else:
            finding.access_method = "See reproduction steps below."
    if not finding.exploitation_notes:
        finding.exploitation_notes = _exploitation_default(finding)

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