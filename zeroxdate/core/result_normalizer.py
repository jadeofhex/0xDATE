"""Result normalization: parse external tool output into 0xDATE models.

Every parser is defensive: tool output formats drift between versions, so
parsers use .get() chains and never raise on unexpected shapes. Malformed
lines are counted and dropped, not fatal.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit

from zeroxdate.logger import get_logger
from zeroxdate.models import (
    Confidence,
    DependencyLead,
    Endpoint,
    Finding,
    FindingStatus,
    HTTPObservation,
    JSFileRecord,
    SecretLead,
    Severity,
    SourceSinkObservation,
    SourceTool,
)

log = get_logger("normalize")


# ---------------------------------------------------------------------------
# Severity mapping
# ---------------------------------------------------------------------------

_SEV_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "unknown": Severity.INFO,
}


def map_severity(value: Optional[str]) -> Severity:
    if not value:
        return Severity.INFO
    return _SEV_MAP.get(str(value).strip().lower(), Severity.INFO)


# ---------------------------------------------------------------------------
# Simple line/list parsers
# ---------------------------------------------------------------------------


def parse_url_lines(text: str) -> list[str]:
    """gau / waymore / waybackurls style: one URL per line."""
    out: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("http://", "https://")):
            out.append(line)
    return out


def parse_subfinder(text: str) -> list[str]:
    """subfinder -silent: one hostname per line."""
    hosts: list[str] = []
    for line in text.splitlines():
        h = line.strip().lower()
        if h and " " not in h and "/" not in h:
            hosts.append(h)
    return hosts


def parse_dnsx_jsonl(text: str) -> list[str]:
    hosts: list[str] = []
    for line in _jsonl_lines(text):
        host = line.get("host") or line.get("input")
        if host:
            hosts.append(str(host).lower())
    return hosts


def _jsonl_lines(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                out.append(obj)
        except ValueError:
            continue
    return out


# ---------------------------------------------------------------------------
# httpx (projectdiscovery)
# ---------------------------------------------------------------------------


def parse_httpx_jsonl(text: str, source: SourceTool = SourceTool.HTTPX) -> list[HTTPObservation]:
    obs: list[HTTPObservation] = []
    for d in _jsonl_lines(text):
        url = d.get("url") or d.get("input")
        if not url:
            continue
        headers = d.get("header") or {}
        if isinstance(headers, list):
            headers = {str(h).split(":", 1)[0].lower(): str(h).split(":", 1)[1].strip()
                       for h in headers if isinstance(h, str) and ":" in h}
        elif isinstance(headers, dict):
            headers = {str(k).lower(): str(v) for k, v in headers.items()}
        title = d.get("title") or ""
        obs.append(HTTPObservation(
            url=str(url),
            status=d.get("status_code"),
            content_type=str(d.get("content_type") or d.get("content-type") or ""),
            content_length=d.get("content_length"),
            server=str(d.get("server") or d.get("webserver") or ""),
            location=str(d.get("location") or ""),
            headers=headers,
            title=str(title),
            source=source,
        ))
    return obs


# ---------------------------------------------------------------------------
# katana
# ---------------------------------------------------------------------------


def parse_katana_jsonl(text: str) -> list[dict[str, Any]]:
    """Returns dicts with url/method/status when available."""
    out: list[dict[str, Any]] = []
    for d in _jsonl_lines(text):
        req = d.get("request") or {}
        url = req.get("endpoint") or d.get("url") or d.get("input")
        if not url:
            continue
        entry: dict[str, Any] = {"url": str(url)}
        if req.get("method"):
            entry["method"] = str(req["method"]).upper()
        resp = d.get("response") or {}
        if resp.get("status_code") is not None:
            entry["status"] = resp.get("status_code")
        out.append(entry)
    # katana also prints plain URLs in non-JSON mode
    if not out:
        for line in text.splitlines():
            line = line.strip()
            if line.startswith(("http://", "https://")) and " " not in line:
                out.append({"url": line})
    return out


# ---------------------------------------------------------------------------
# ffuf
# ---------------------------------------------------------------------------


def parse_ffuf_json(text: str, base_url: str = "") -> list[Endpoint]:
    """ffuf -of json output -> endpoints. base_url used to rebuild full URLs."""
    eps: list[Endpoint] = []
    try:
        data = json.loads(text)
    except ValueError:
        return eps
    results = data.get("results") or []
    for r in results:
        if not isinstance(r, dict):
            continue
        inp = r.get("input") or {}
        value = inp.get("value") if isinstance(inp, dict) else str(inp)
        if value is None:
            continue
        value = str(value)
        status = r.get("status")
        length = r.get("length")
        url = value if value.startswith(("http://", "https://")) else urljoin(base_url, value.lstrip("/"))
        eps.append(Endpoint(
            url=url, status=status, content_length=length,
            sources=[SourceTool.FFUF],
            discovery_notes="ffuf bruteforce",
            confidence=Confidence.MEDIUM,
        ))
    return eps


# ---------------------------------------------------------------------------
# nuclei
# ---------------------------------------------------------------------------


def _nuclei_category(tags: list[str], template_id: str) -> str:
    tag_set = {t.lower() for t in tags}
    mapping = {
        "xss": "xss",
        "sqli": "sqli",
        "sql-injection": "sqli",
        "lfi": "lfi",
        "rfi": "rfi",
        "ssrf": "ssrf",
        "redirect": "open_redirect",
        "exposure": "exposure",
        "exposures": "exposure",
        "token": "exposure",
        "misconfig": "misconfiguration",
        "default-logins": "default_credentials",
        "default": "misconfiguration",
        "panel": "exposed_panel",
        "takeover": "subdomain_takeover",
        "cve": "cve",
        "rce": "rce",
        "auth-bypass": "auth_bypass",
        "idor": "idor",
        "rate-limit": "rate_limit",
        "cors": "cors",
        "csrf": "csrf",
        "info-disclosure": "information_disclosure",
        "vuln": "vulnerability",
    }
    for t in tag_set:
        for key, cat in mapping.items():
            if key in t:
                return cat
    if template_id:
        tail = template_id.rsplit("-", 1)[-1].lower()
        return tail or "scanner_alert"
    return "scanner_alert"


def parse_nuclei_jsonl(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for d in _jsonl_lines(text):
        info = d.get("info") or {}
        if not isinstance(info, dict):
            continue
        title = str(info.get("name") or d.get("template-id") or d.get("templateID") or "nuclei alert")
        severity = map_severity(info.get("severity"))
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",")]
        category = _nuclei_category([str(t) for t in tags],
                                    str(d.get("template-id") or d.get("templateID") or ""))
        host = str(d.get("host") or "")
        matched_at = str(d.get("matched-at") or d.get("matched") or "")
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        classification = info.get("classification") or {}
        cve_ids = []
        if isinstance(classification, dict):
            cve_ids = [str(c) for c in (classification.get("cve-id") or [])]
        f = Finding(
            title=title[:300],
            category=f"nuclei:{category}",
            severity=severity,
            confidence=Confidence.MEDIUM,
            status=FindingStatus.LEAD,  # scanner alert != confirmed
            asset=host,
            endpoint=matched_at or host,
            description=str(info.get("description") or "")[:2000],
            technical_details=(
                f"Template: {d.get('template-id') or d.get('templateID') or '?'}; "
                f"matcher: {d.get('matcher-name') or '?'}; "
                f"matched: {d.get('extracted-results') or matched_at}"
            )[:1000],
            impact=str(info.get("description") or "")[:500],
            remediation=str(info.get("remediation") or "")[:1000],
            references=[str(r) for r in refs if r][:20],
            raw_request=str(d.get("request") or "")[:8000],
            raw_response=str(d.get("response") or "")[:8000],
            source_tool=SourceTool.NUCLEI,
        )
        if cve_ids:
            f.technical_details += f"; CVEs: {', '.join(cve_ids)}"
            f.references.extend(cve_ids)
        findings.append(f)
    return findings


# ---------------------------------------------------------------------------
# wafw00f
# ---------------------------------------------------------------------------


def parse_wafw00f_json(text: str) -> list[str]:
    """wafw00f -j output: {"waf": "...", ...} or list."""
    wafs: list[str] = []
    try:
        data = json.loads(text)
    except ValueError:
        # fall back to text scan
        for line in text.splitlines():
            m = re.search(r"is behind\s+(.+?)\s*firewall", line, re.I)
            if m:
                wafs.append(m.group(1).strip())
        return wafs
    if isinstance(data, dict):
        waf = data.get("waf")
        if waf:
            if isinstance(waf, list):
                wafs.extend(str(w) for w in waf)
            else:
                wafs.append(str(waf))
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item.get("waf"):
                wafs.append(str(item["waf"]))
    return wafs


def parse_wafw00f_text(text: str) -> list[str]:
    wafs: list[str] = []
    for line in text.splitlines():
        m = re.search(r"(?:is behind|Looks for)\s+(?:a\s+)?(.+?)\s*(?:firewall|WAF)", line, re.I)
        if m:
            wafs.append(m.group(1).strip())
    return wafs


# ---------------------------------------------------------------------------
# dalfox
# ---------------------------------------------------------------------------


def parse_dalfox_output(text: str) -> list[dict[str, Any]]:
    """Best-effort: text output lines marking vulnerable params, or JSON lines."""
    hits: list[dict[str, Any]] = []
    for line in _jsonl_lines(text):
        if line.get("vulnerable") or line.get("type") == "xss":
            hits.append({
                "url": line.get("url") or line.get("input") or "",
                "param": line.get("param") or line.get("parameter") or "",
                "payload": line.get("payload") or "",
                "evidence": line.get("evidence") or "",
            })
    if hits:
        return hits
    # Text mode: dalfox marks findings with "[V]" or "Vulnerable"
    for line in text.splitlines():
        if re.search(r"\[V\]|Vulnerable", line, re.I):
            m = re.search(r"(https?://\S+)", line)
            hits.append({"url": m.group(1) if m else "", "raw": line.strip()[:300]})
    return hits


# ---------------------------------------------------------------------------
# sqlmap
# ---------------------------------------------------------------------------


def parse_sqlmap_stdout(text: str) -> list[dict[str, Any]]:
    """Extract injection-point summaries from sqlmap stdout."""
    out: list[dict[str, Any]] = []
    lines = text.splitlines()
    current: dict[str, Any] = {}
    in_section = False
    for line in lines:
        if re.search(r"identified the following injection point", line):
            in_section = True
            continue
        if in_section and re.match(r"\s*Parameter:\s*(\S+)", line):
            if current:
                out.append(current)
            m = re.match(r"\s*Parameter:\s*(\S+)(?:\s*\(([^)]*)\))?", line)
            current = {"parameter": m.group(1) if m else "?",
                       "place": (m.group(2) if m and m.group(2) else "")}
            continue
        if in_section and current:
            m = re.match(r"\s*Type:\s*(.+)", line)
            if m:
                current["type"] = m.group(1).strip()
                continue
            m = re.match(r"\s*Title:\s*(.+)", line)
            if m:
                current["title"] = m.group(1).strip()
                continue
            m = re.match(r"\s*Payload:\s*(.+)", line)
            if m:
                current["payload"] = m.group(1).strip()[:500]
                continue
    if current:
        out.append(current)
    return out


# ---------------------------------------------------------------------------
# retire.js
# ---------------------------------------------------------------------------


def parse_retire_json(text: str) -> list[DependencyLead]:
    """retire --outputformat json output.

    retire.js 6.x wraps results in {"version":..., "data":[...], ...};
    older versions emitted a bare list or {"results": [...]}.
    """
    leads: list[DependencyLead] = []
    try:
        data = json.loads(text)
    except ValueError:
        return leads
    if isinstance(data, dict):
        items = data.get("data") or data.get("results") or data.get("components") or []
    elif isinstance(data, list):
        items = data
    else:
        items = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("component") or item.get("name") or item.get("lib") or "")
        version = str(item.get("version") or item.get("v") or "")
        if not name:
            continue
        vulns = item.get("vulnerabilities") or []
        cves = []
        for v in vulns:
            if isinstance(v, dict):
                ident = str(v.get("identifier") or v.get("id") or "")
                if ident:
                    cves.append(ident)
            elif isinstance(v, str):
                cves.append(v)
        leads.append(DependencyLead(
            name=name, version=version,
            vulnerable=bool(cves) if vulns else None,
            cve=cves[:20],
            tool=SourceTool.RETIRE,
        ))
    return leads


# ---------------------------------------------------------------------------
# gitleaks
# ---------------------------------------------------------------------------

_SECRET_TYPES = {
    "aws-access-token": "aws",
    "aws-secret-access-key": "aws",
    "generic-api-key": "api_key",
    "private-key": "private_key",
    "password-in-url": "password",
}


def parse_gitleaks_json(text: str) -> list[SecretLead]:
    leads: list[SecretLead] = []
    try:
        data = json.loads(text)
    except ValueError:
        return leads
    items = data if isinstance(data, list) else data.get("findings") or []
    for item in items:
        if not isinstance(item, dict):
            continue
        secret = str(item.get("Secret") or item.get("secret") or "")
        rule = str(item.get("RuleID") or item.get("rule") or "generic")
        redacted = _redact_secret(secret)
        from zeroxdate.models import sha256_text

        leads.append(SecretLead(
            kind=_SECRET_TYPES.get(rule, "generic"),
            file_url=str(item.get("File") or item.get("file") or ""),
            local_path=str(item.get("File") or item.get("file") or ""),
            line=int(item.get("Line") or item.get("line") or 0),
            value_hash=sha256_text(secret) if secret else "",
            value_redacted=redacted,
            confidence=Confidence.LOW,  # gitleaks hits are leads until validated
            tool=SourceTool.GITLEAKS,
            context=f"rule={rule}",
        ))
    return leads


def _redact_secret(secret: str) -> str:
    if not secret:
        return ""
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}****{secret[-4:]}"


# ---------------------------------------------------------------------------
# osv-scanner / trivy
# ---------------------------------------------------------------------------


def parse_osv_json(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for result in data.get("results") or []:
        if not isinstance(result, dict):
            continue
        pkg_path = ""
        source = result.get("source") or {}
        if isinstance(source, dict):
            pkg_path = str(source.get("path") or source.get("package") or "")
        for vuln in result.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            pkg = vuln.get("package")
            pkg = pkg if isinstance(pkg, dict) else {}
            out.append({
                "id": str(vuln.get("id") or ""),
                "aliases": [str(a) for a in (vuln.get("aliases") or [])],
                "package": str(pkg.get("name") or ""),
                "ecosystem": str(pkg.get("ecosystem") or ""),
                "severity": str(vuln.get("severity") or ""),
                "source_path": pkg_path,
            })
    return out


def parse_trivy_json(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for result in data.get("Results") or []:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or "")
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            out.append({
                "id": str(vuln.get("VulnerabilityID") or ""),
                "package": str(vuln.get("PkgName") or ""),
                "installed": str(vuln.get("InstalledVersion") or ""),
                "fixed": str(vuln.get("FixedVersion") or ""),
                "severity": str(vuln.get("Severity") or ""),
                "target": target,
                "title": str(vuln.get("Title") or "")[:300],
            })
    return out


# ---------------------------------------------------------------------------
# ZAP
# ---------------------------------------------------------------------------


def parse_zap_report(text: str) -> list[Finding]:
    """Parse ZAP JSON full report (defensive across ZAP versions)."""
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except ValueError:
        return findings
    sites = data.get("site") or []
    if isinstance(sites, dict):
        sites = [sites]
    for site in sites:
        if not isinstance(site, dict):
            continue
        host = str(site.get("@host") or site.get("host") or "")
        alerts = site.get("alert") or site.get("alerts") or []
        if isinstance(alerts, dict):
            alerts = [alerts]
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            riskdesc = str(alert.get("riskdesc") or "")
            sev_word = riskdesc.split("(")[0].strip().lower()
            severity = map_severity(sev_word or alert.get("risk") or "info")
            name = str(alert.get("alert") or alert.get("name") or "ZAP alert")
            instances = alert.get("instances") or []
            uri = ""
            if instances and isinstance(instances[0], dict):
                uri = str(instances[0].get("uri") or "")
            findings.append(Finding(
                title=name[:300],
                category=f"zap:{_zap_category(alert)}",
                severity=severity,
                confidence=Confidence.MEDIUM,
                status=FindingStatus.LEAD,
                asset=host,
                endpoint=uri or host,
                description=str(alert.get("description") or "")[:2000],
                technical_details=(
                    f"Plugin: {alert.get('pluginId') or '?'}; "
                    f"param: {alert.get('param') or '-'}; "
                    f"evidence: {str(alert.get('evidence') or '')[:200]}"
                ),
                impact=str(alert.get("description") or "")[:500],
                remediation=str(alert.get("solution") or "")[:1000],
                references=[r for r in str(alert.get("reference") or "").split("\n") if r.strip()][:20],
                source_tool=SourceTool.ZAP,
            ))
    return findings


def _zap_category(alert: dict[str, Any]) -> str:
    name = str(alert.get("alert") or "").lower()
    for key, cat in {
        "cross site scripting": "xss", "xss": "xss",
        "sql injection": "sqli",
        "csrf": "csrf",
        "content security policy": "csp",
        "strict-transport-security": "hsts",
        "information disclosure": "information_disclosure",
        "cookie": "cookie",
        "header": "header",
        "path traversal": "lfi",
        "remote file inclusion": "rfi",
        "server side": "ssrf",
    }.items():
        if key in name:
            return cat
    wasc = str(alert.get("wascid") or "")
    return f"wasc-{wasc}" if wasc else "scanner_alert"


# ---------------------------------------------------------------------------
# Burp XML issue report
# ---------------------------------------------------------------------------


def parse_burp_xml(text: str) -> list[Finding]:
    """Parse a Burp Suite XML issue report (defensive; format varies by version)."""
    findings: list[Finding] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return findings
    for issue in root.iter("issue"):
        def _find(tag: str) -> str:
            el = issue.find(tag)
            return (el.text or "").strip() if el is not None and el.text else ""

        name = _find("name") or "Burp issue"
        path = _find("path")
        host_el = issue.find("host")
        host = ""
        if host_el is not None:
            host = (host_el.text or "").strip() or host_el.attrib.get("ip", "")
        severity_word = (_find("severity") or _find("issueSeverity") or "medium").lower()
        confidence_el = _find("confidence") or ""
        conf = Confidence.HIGH if "certain" in confidence_el.lower() else (
            Confidence.MEDIUM if "firm" in confidence_el.lower() else Confidence.LOW)
        findings.append(Finding(
            title=name[:300],
            category=f"burp:{re.sub(r'[^a-z0-9]+', '_', name.lower())[:40]}",
            severity=map_severity(severity_word),
            confidence=conf,
            status=FindingStatus.LEAD,
            asset=host,
            endpoint=urljoin(f"https://{host}" if host and "://" not in host else host, path or "/"),
            description=_find("issueBackground")[:2000] if _find("issueBackground") else "",
            technical_details=f"Burp issue; path={path}; confidence={confidence_el or 'unknown'}",
            remediation=_find("remediationBackground")[:1000] if _find("remediationBackground") else "",
            source_tool=SourceTool.BURP,
        ))
    return findings


# ---------------------------------------------------------------------------
# Newman (Postman collection runner)
# ---------------------------------------------------------------------------


def parse_newman_json(text: str) -> list[dict[str, Any]]:
    """Normalize newman --reporter-json-export output to request-level results."""
    out: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return out

    runs = data.get("runs") or (data.get("execution") or {}).get("runs") or []
    if not runs and isinstance(data.get("run"), dict):
        runs = data["run"].get("executions") or []

    for run in runs:
        if not isinstance(run, dict):
            continue
        req = run.get("request") or run.get("executionRequest") or {}
        resp = run.get("response") or {}
        url = ""
        method = "GET"
        if isinstance(req, dict):
            url_obj = req.get("url")
            if isinstance(url_obj, dict):
                url = str(url_obj.get("raw") or url_obj.get("href") or "")
            else:
                url = str(url_obj or "")
            method = str(req.get("method") or "GET").upper()
        elif isinstance(req, str):
            url = req
        status = None
        if isinstance(resp, dict):
            status = resp.get("code") or resp.get("status")
        assertion_results = run.get("assertions") or []
        failures = [a for a in assertion_results
                    if isinstance(a, dict) and a.get("assertion") and not a.get("skipped")]
        out.append({
            "url": url, "method": method, "status": status,
            "assertions": len(assertion_results),
            "assertion_failures": len([f for f in assertion_results
                                       if isinstance(f, dict) and f.get("error")]),
            "raw": str(run)[:500],
        })
    return out


# ---------------------------------------------------------------------------
# nmap XML
# ---------------------------------------------------------------------------


def parse_nmap_xml(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return out
    for host in root.iter("host"):
        addr_el = host.find("address[@addrtype='ipv4']")
        addr = addr_el.attrib.get("addr", "") if addr_el is not None else ""
        status = host.find("status")
        state = status.attrib.get("state", "") if status is not None else ""
        ports_el = host.find("ports")
        if ports_el is None:
            out.append({"host": addr, "state": state, "ports": []})
            continue
        for port in ports_el.iter("port"):
            portid = port.attrib.get("portid", "")
            protocol = port.attrib.get("protocol", "tcp")
            pstate = port.find("state")
            psvc = port.find("service")
            out.append({
                "host": addr, "state": state, "port": portid, "protocol": protocol,
                "port_state": pstate.attrib.get("state", "") if pstate is not None else "",
                "service": psvc.attrib.get("name", "") if psvc is not None else "",
                "product": psvc.attrib.get("product", "") if psvc is not None else "",
                "version": psvc.attrib.get("version", "") if psvc is not None else "",
            })
    return out


# ---------------------------------------------------------------------------
# sitemap / robots
# ---------------------------------------------------------------------------


def parse_sitemap(text: str, base_url: str = "") -> list[str]:
    urls: list[str] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        # Fallback: regex for <loc>
        for m in re.finditer(r"<loc>\s*([^<\s]+)\s*</loc>", text, re.I):
            urls.append(m.group(1).strip())
        return urls
    for el in root.iter():
        if el.tag.lower().endswith("loc") and el.text:
            urls.append(el.text.strip())
    return [urljoin(base_url, u) if base_url and not u.startswith("http") else u for u in urls]


def parse_robots(text: str) -> list[str]:
    paths: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"(?i)^(allow|disallow):\s*(\S+)", line)
        if m and m.group(2) not in ("", "*"):
            paths.append(m.group(2))
    return paths


# ---------------------------------------------------------------------------
# HTML extraction (BeautifulSoup)
# ---------------------------------------------------------------------------


def extract_script_urls(html: str, base_url: str) -> list[str]:
    """Extract absolute <script src> URLs from HTML."""
    from bs4 import BeautifulSoup

    urls: list[str] = []
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:  # noqa: BLE001 - lxml parse failures must not kill engines
        for m in re.finditer(r"<script[^>]+src=[\"']([^\"']+)[\"']", html, re.I):
            urls.append(urljoin(base_url, m.group(1)))
        return urls
    for tag in soup.find_all("script", src=True):
        src = str(tag["src"]).strip()
        if src and not src.startswith(("data:", "javascript:")):
            urls.append(urljoin(base_url, src))
    return urls


def extract_form_urls(html: str, base_url: str) -> list[str]:
    """Extract absolute form action URLs from HTML."""
    from bs4 import BeautifulSoup

    urls: list[str] = []
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:  # noqa: BLE001
        for m in re.finditer(r"<form[^>]+action=[\"']([^\"']+)[\"']", html, re.I):
            action = m.group(1)
            if action.startswith(("http://", "https://")):
                urls.append(action)
            elif action.startswith("/") and base_url:
                urls.append(urljoin(base_url, action))
        return urls
    for tag in soup.find_all("form", action=True):
        action = str(tag["action"]).strip()
        if action.startswith(("http://", "https://")):
            urls.append(action)
        elif action.startswith("/") and base_url:
            urls.append(urljoin(base_url, action))
    return urls


def extract_link_urls(html: str, base_url: str) -> list[str]:
    """Extract absolute a[href] URLs from HTML (same-origin filtering left to caller)."""
    from bs4 import BeautifulSoup

    urls: list[str] = []
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:  # noqa: BLE001
        for m in re.finditer(r"<a[^>]+href=[\"']([^\"']+)[\"']", html, re.I):
            href = m.group(1)
            if href.startswith(("http://", "https://")):
                urls.append(href)
        return urls
    for tag in soup.find_all("a", href=True):
        href = str(tag["href"]).strip()
        if href.startswith(("http://", "https://")):
            urls.append(href)
        elif href.startswith("/") and base_url:
            urls.append(urljoin(base_url, href))
    return urls


# ---------------------------------------------------------------------------
# Generic URL extraction from arbitrary text (JS, HTML, logs)
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"""https?://[^\s"'<>)\]}]+""")


def extract_urls_from_text(text: str) -> list[str]:
    return _URL_RE.findall(text)


# ---------------------------------------------------------------------------
# URL plausibility (historical-source hygiene)
# ---------------------------------------------------------------------------

# Wayback/OTX archives contain request-log garbage (quotes, user-agents,
# injection probes). These pollute endpoint inventories; reject them.
_JUNK_URL_RE = re.compile(
    r"(%22|%27|%3C|%3E|\"|'|<|>|Mozilla|Opera/|compatible;|Linux;|Windows NT|"
    r"\$\{|%00|[\x00-\x08\x0b\x0c\x0e-\x1f]|javascript:|data:)"
)


def is_plausible_url(url: str, *, max_length: int = 2000) -> bool:
    """Heuristic: reject archive-garbage URLs before they enter the inventory."""
    if not url or not url.startswith(("http://", "https://")):
        return False
    if len(url) > max_length:
        return False
    if _JUNK_URL_RE.search(url):
        return False
    return True