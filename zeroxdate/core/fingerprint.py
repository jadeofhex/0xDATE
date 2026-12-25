"""Target fingerprinting: identify the technology stack BEFORE engines run.

Fingerprint results drive tool selection (adaptive configuration) and engine
behavior (e.g. GraphQL-specific checks when a GraphQL endpoint is found).

Sources: HTTP headers, cookies, HTML body signals, URL conventions, and
optional tool output (wafw00f). All passive where possible.
"""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlsplit

from zeroxdate.core.http_client import ScopedHTTPClient
from zeroxdate.logger import get_logger
from zeroxdate.models import Confidence, HTTPObservation, TechFingerprint

log = get_logger("fingerprint")

# Cookie name -> backend hints
_COOKIE_HINTS = {
    "phpsessid": ("language", "PHP"),
    "jsessionid": ("language", "Java"),
    "connect.sid": ("framework", "Express"),
    "laravel_session": ("framework", "Laravel"),
    "csrftoken": ("framework", "Django"),
    "django_language": ("framework", "Django"),
    "asp.net_sessionid": ("language", "ASP.NET"),
    "ci_session": ("framework", "CodeIgniter"),
    "symfony": ("framework", "Symfony"),
    "_rails": ("framework", "Ruby on Rails"),
    "session_id": ("language", "Python/Flask-ish"),
    "xsrftoken": ("framework", "Django"),
}

# HTML/body regexes -> (field, value)
_BODY_SIGNALS = [
    (re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.I), "cms", 1),
    (re.compile(r"wp-content/", re.I), "cms", "WordPress"),
    (re.compile(r"/sites/default/files/", re.I), "cms", "Drupal"),
    (re.compile(r"com_content|joomla!", re.I), "cms", "Joomla"),
    (re.compile(r"__NUXT__|_nuxt/", re.I), "js_framework", "Nuxt"),
    (re.compile(r"__NEXT_DATA__|/_next/", re.I), "js_framework", "Next.js"),
    (re.compile(r"ng-version=|data-reactroot", re.I), "js_framework", "Angular/React"),
    (re.compile(r"data-v-[a-f0-9]+", re.I), "js_framework", "Vue"),
    (re.compile(r"csrf-token|authenticity_token", re.I), "framework", "CSRF-token framework"),
    (re.compile(r"swagger-ui", re.I), "api_type", "REST+Swagger"),
    (re.compile(r"/graphql", re.I), "api_type", "GraphQL"),
]

_CDN_HEADERS = {
    "cf-ray": "Cloudflare",
    "x-amz-cf-id": "CloudFront",
    "x-served-by": "Fastly/Varnish-ish",
    "x-cache": "CDN cache",
    "via": "proxy/CDN",
    "x-cdn": "CDN",
    "x-akamai-transformed": "Akamai",
    "server-timing": "edge timing",
}


class Fingerprinter:
    def __init__(self, http: ScopedHTTPClient):
        self.http = http

    async def fingerprint(self, base_url: str) -> TechFingerprint:
        fp = TechFingerprint(host=urlsplit(base_url).hostname or "", url=base_url)
        result = await self.http.get(base_url, follow_redirects=True)
        if result.error and result.status is None:
            log.warning("fingerprint probe failed for %s: %s", base_url, result.error)
            return fp

        headers = result.headers
        fp.headers = {k: v for k, v in headers.items() if k in (
            "server", "x-powered-by", "via", "cf-ray", "x-amz-cf-id", "x-served-by",
            "x-cache", "content-security-policy", "strict-transport-security",
            "x-content-type-options", "x-frame-options", "referrer-policy",
            "permissions-policy", "set-cookie", "www-authenticate", "x-request-id",
            "x-runtime", "x-drupal-cache", "x-generator",
        )}

        fp.server = headers.get("server", "")
        powered_by = headers.get("x-powered-by", "")
        if powered_by:
            if "php" in powered_by.lower():
                fp.language = fp.language or "PHP"
            elif "asp.net" in powered_by.lower():
                fp.language = fp.language or "ASP.NET"
            else:
                fp.framework = fp.framework or powered_by
        if headers.get("x-runtime"):
            fp.framework = fp.framework or "Ruby on Rails (x-runtime)"
            fp.language = fp.language or "Ruby"
        if headers.get("x-drupal-cache"):
            fp.cms = fp.cms or "Drupal"
        if "cloudflare" in fp.server.lower() or headers.get("cf-ray"):
            fp.cdn = fp.cdn or "Cloudflare"
        for hdr, name in _CDN_HEADERS.items():
            if hdr in headers and not fp.cdn:
                fp.cdn = f"{name} ({hdr})"

        # Cookies in the response (raw header, names only - no values logged).
        set_cookie = headers.get("set-cookie", "").lower()
        for cookie, (field, value) in _COOKIE_HINTS.items():
            if cookie in set_cookie:
                if field == "language":
                    fp.language = fp.language or value
                elif field == "framework":
                    fp.framework = fp.framework or value
                elif field == "cms":
                    fp.cms = fp.cms or value
                break

        # Body signals
        body = result.text[:200_000]
        for pattern, field, value in _BODY_SIGNALS:
            m = pattern.search(body)
            if m:
                if isinstance(value, int):
                    val = m.group(value).strip()[:80]
                else:
                    val = value
                current = getattr(fp, field)
                if not current:
                    setattr(fp, field, val)

        # Auth indicators
        auth_indicators: list[str] = []
        if headers.get("www-authenticate"):
            auth_indicators.append(f"WWW-Authenticate: {headers['www-authenticate'][:80]}")
        if result.status == 401:
            auth_indicators.append("root URL returns 401")
        if re.search(r"(?i)<form[^>]+(password|login|signin)", body):
            auth_indicators.append("login form present")
        if re.search(r"(?i)(jwt|bearer|authorization)", body[:50_000]):
            auth_indicators.append("JWT/bearer references in page")
        fp.auth_indicators = auth_indicators

        # API type from URL conventions
        if not fp.api_type:
            probe_paths = {"/graphql": "GraphQL", "/openapi.json": "REST+OpenAPI",
                           "/swagger.json": "REST+Swagger", "/api": "REST-ish"}
            for path, api in probe_paths.items():
                try:
                    probe = await self.http.get(base_url.rstrip("/") + path, follow_redirects=False)
                except Exception:  # noqa: BLE001 - probing is best effort
                    continue
                if probe.status is not None and probe.status < 500:
                    if probe.status not in (404, 405):
                        fp.api_type = api
                        break

        # Confidence heuristic
        signals = sum(1 for v in (fp.server, fp.cdn, fp.framework, fp.language, fp.cms,
                                  fp.js_framework, fp.api_type) if v)
        fp.confidence = (Confidence.HIGH if signals >= 3 else
                         Confidence.MEDIUM if signals >= 1 else Confidence.LOW)
        return fp

    async def probe_observation(self, url: str) -> HTTPObservation:
        """Single lightweight probe returning a normalized observation."""
        result = await self.http.get(url, follow_redirects=True)
        return HTTPObservation(
            url=result.url,
            status=result.status,
            content_type=result.header("content-type").split(";")[0],
            content_length=len(result.body) if result.body else None,
            server=result.header("server"),
            location=result.header("location"),
            headers=dict(result.headers),
            title=_extract_title(result.text),
            error=result.error,
        )


def _extract_title(html: str) -> str:
    m = re.search(r"<title[^>]*>([^<]{0,200})", html or "", re.I)
    return m.group(1).strip() if m else ""