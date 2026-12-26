"""ENGINE 2: Endpoint Discovery Engine.

Pipeline:
  subdomain_discovery - subfinder (domain targets only)
  resolve_and_probe   - dnsx + httpx liveness probing -> live host inventory
  historical_urls     - gau / waybackurls historical URLs
  crawl               - katana crawl for links/forms
  sitemap_robots      - sitemap.xml / robots.txt parsing
  js_endpoints        - endpoints extracted from JS analyses (Engine 1 output)
  common_routes       - conservative ffuf directory discovery (bundled wordlist)
  method_discovery    - OPTIONS probes for Allow methods (safe)
  classify_inventory  - probe + classify + prioritize every discovered endpoint

All discovered hosts/URLs pass scope checks BEFORE active probing.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit, parse_qsl

from zeroxdate.config import PROJECT_ROOT
from zeroxdate.core import result_normalizer as rn
from zeroxdate.core.deduplicator import dedupe_endpoints, dedupe_hosts, dedupe_strings
from zeroxdate.core.http_client import BudgetExceeded
from zeroxdate.core.scope_manager import ScopeViolation
from zeroxdate.engines.base import BaseEngine
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    Confidence,
    Endpoint,
    EndpointClass,
    EngineName,
    HTTPObservation,
    SourceTool,
    classify_status,
    normalize_url,
    utcnow,
)

log = get_logger("endpoint_engine")

WORDLIST = PROJECT_ROOT / "data" / "wordlists" / "common-paths.txt"
MAX_PROBES = 400  # cap active probing per scan
MAX_METHOD_PROBES = 30

# Heuristic parameter-name -> investigation categories. These PRIORITIZE
# investigation; they never determine a vulnerability.
_PARAM_CATEGORY_HINTS: dict[str, list[str]] = {
    "sqli": ["id", "user_id", "pid", "oid", "order_id", "cat", "category_id", "product_id",
             "item_id", "account_id", "num", "ref", "rid"],
    "xss": ["q", "query", "search", "s", "keyword", "keywords", "term", "text", "name",
            "title", "comment", "message", "msg", "body", "content", "description"],
    "ssrf": ["url", "uri", "src", "source", "dest", "destination", "load", "fetch",
             "proxy", "link", "href", "site", "webhook"],
    "open_redirect": ["redirect", "redirect_uri", "redirect_url", "next", "target", "dest",
                      "destination", "return", "return_url", "returnTo", "continue", "url",
                      "window", "rurl"],
    "path_traversal": ["file", "filename", "path", "doc", "document", "folder", "dir",
                       "page", "template", "tpl", "include", "inc", "read", "load"],
    "command_injection": ["cmd", "command", "exec", "execute", "run", "ping", "ip", "host",
                          "domain", "target"],
    "ssti": ["template", "tpl", "render", "engine", "format"],
    "idor": ["id", "user_id", "account_id", "order_id", "file_id", "object_id", "uid",
             "pid", "invoice_id"],
    "xxe": ["xml", "doc", "document", "feed", "rss", "svg", "xsl"],
    "mass_assignment": ["role", "is_admin", "admin", "permissions", "balance", "credits"],
    "auth": ["token", "session", "sid", "auth", "password", "code", "otp", "otp", "mfa"],
}


def classify_params(params: list[str]) -> dict[str, list[str]]:
    """Map parameter names to heuristic investigation categories."""
    out: dict[str, list[str]] = {}
    for p in params:
        pl = p.lower()
        cats = []
        for cat, hints in _PARAM_CATEGORY_HINTS.items():
            if pl in hints or any(pl.startswith(h) or pl.endswith(h) for h in hints if len(h) > 3):
                cats.append(cat)
        if cats:
            out[p] = cats
    return out


_PARAM_FOUND_RE = re.compile(r"(?i)found(?:\s+parameters)?\s*:?\s*([A-Za-z0-9_,\-\s]+)")


def extract_param_names_from_line(line: str) -> list[str]:
    """Harvest parameter names from one arjun/x8-style output line.

    Handles "Found parameters: a, b", "found: a, b", "[PARAMS] found: a, b".
    """
    m = _PARAM_FOUND_RE.search(line)
    if not m:
        return []
    names = []
    for p in re.split(r"[,\s]+", m.group(1)):
        p = p.strip()
        if (p and p.isalpha() and len(p) < 40 and p.lower() != "parameters"):
            names.append(p)
    return names


def _extract_error_message(text: str) -> str:
    """Pull a short error message out of an error response (for intel)."""
    m = re.search(r"(?i)(error|exception|fatal)[^<\n]{0,160}", text)
    if m:
        return re.sub(r"\s+", " ", m.group(0))[:160]
    m = re.search(r"<title[^>]*>([^<]{0,120})", text, re.I)
    return m.group(1).strip() if m else ""


def _ffuf_param_names(stdout: str) -> list[str]:
    """Extract fuzzed keyword values (parameter NAMES) from ffuf JSON output.

    Used by param_fuzz: each result's ``input.value`` is the candidate
    parameter name that changed the response. URL-shaped values are ignored
    (they would indicate dir-fuzz contamination, not param hits).
    """
    names: list[str] = []
    text = (stdout or "").strip()
    if not text:
        return names
    try:
        data = json.loads(text)
    except ValueError:
        return names
    results = data.get("results") or []
    for r in results:
        if not isinstance(r, dict):
            continue
        inp = r.get("input") or {}
        value = inp.get("value") if isinstance(inp, dict) else str(inp)
        if value is None:
            continue
        value = str(value).strip()
        if (value and len(value) < 60
                and not value.startswith(("http://", "https://", "/"))
                and value not in names):
            names.append(value)
    return names


class EndpointEngine(BaseEngine):
    name = EngineName.ENDPOINT

    def _tasks(self):
        tasks = [
            ("subdomain_discovery", self.subdomain_discovery),
            ("resolve_and_probe", self.resolve_and_probe),
            ("historical_urls", self.historical_urls),
            ("crawl", self.crawl),
            ("html_links", self.html_links),
            ("sitemap_robots", self.sitemap_robots),
            ("js_endpoints", self.js_endpoints),
            ("common_routes", self.common_routes),
            ("method_discovery", self.method_discovery),
            ("classify_inventory", self.classify_inventory),
        ]
        # v0.3 RAW mode: parameter discovery always runs (throttled, capped).
        tasks.append(("param_discovery", self.param_discovery))
        # v0.4: hidden-parameter fuzzing (ffuf + curated parameter names).
        tasks.append(("param_fuzz", self.param_fuzz))
        return tasks

    # -- helpers ------------------------------------------------------------------

    def _add_endpoint(self, url: str, *, source: SourceTool, method: str = "GET",
                      notes: str = "", status: Optional[int] = None) -> Optional[Endpoint]:
        if not url or not url.startswith(("http://", "https://")):
            return None
        if not self.in_scope_url(url):
            return None
        parts = urlsplit(url)
        ep = Endpoint(
            url=normalize_url(url),
            method=method,
            status=status,
            sources=[source],
            discovery_notes=notes,
            is_api=self._looks_like_api(url),
            confidence=Confidence.MEDIUM,
        )
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        if query:
            ep.params = query
        self.ctx.state.upsert_endpoint(self.ctx.scan_id, ep)
        return ep

    @staticmethod
    def _looks_like_api(url: str) -> bool:
        path = urlsplit(url).path.lower()
        return bool(re.match(r"^/(api|v\d+|graphql|rest|svc|rpc|json)/", path)
                    or "/api/" in path
                    or path.endswith((".json", ".graphql")))

    def _host_is_ip(self) -> bool:
        import ipaddress

        try:
            ipaddress.ip_address(self.ctx.target_host)
            return True
        except ValueError:
            return False

    # -- tasks -----------------------------------------------------------------------

    async def subdomain_discovery(self) -> dict[str, int]:
        """Passive-first subdomain enumeration across available tools.

        Chain: subfinder -> assetfinder -> amass(passive) -> findomain ->
        puredns/shuffledns -> chaos -> theHarvester. Every tool is optional;
        results are merged, scope-filtered, and source-attributed. DNS records
        from external infrastructure (NS/MX targets etc.) are NOT auto-scanned:
        only hosts matching scope rules proceed.
        """
        if self._host_is_ip():
            self.note("target is an IP address; subdomain discovery skipped")
            return {"subdomains": 0}
        if not self.ctx.config.subdomain_scan:
            self.note("subdomain scan disabled by config")
            return {"subdomains": 0}

        host = self.ctx.target_host
        found: dict[str, str] = {}  # host -> source tool

        def _merge(text: str, source: str, parser=None):
            hosts = (parser or rn.parse_subfinder)(text)
            for h in hosts:
                h = h.strip().lower().rstrip(".")
                if h and h not in found and " " not in h and "/" not in h:
                    found[h] = source

        # 1) subfinder (primary)
        cmd, result = await self.run_tool(
            "subfinder", base=[],
            options={"domain": host, "silent": True,
                     "concurrency": min(10, self.ctx.config.concurrency), "timeout": "10"},
        )
        if result is not None and result.stdout:
            _merge(result.stdout, "subfinder")

        # 2) assetfinder (prints "host source" lines)
        cmd, result = await self.run_tool("assetfinder", base=[host])
        if result is not None and result.stdout:
            _merge(result.stdout, "assetfinder",
                   parser=lambda t: [line.split()[0] for line in t.splitlines() if line.strip()])

        # 3) amass (passive mode; slower - capped timeout)
        cmd, result = await self.run_tool(
            "amass", base=["enum", "-passive", "-d", host],
            options={"nocolor": True}, timeout_s=300.0,
        )
        if result is not None and result.stdout:
            _merge(result.stdout, "amass",
                   parser=lambda t: re.findall(r"\b[a-z0-9][a-z0-9.-]*\." + re.escape(host), t, re.I))

        # 4) findomain / puredns / shuffledns / chaos / theHarvester (optional)
        for tool_id, base, parser in (
            ("findomain", ["-t", host, "-q"], None),
            ("chaos", None, None),  # chaos requires project API key; adapter only
            ("theHarvester", ["-d", host, "-b", "certspotter,hackertarget", "-q"], None),
        ):
            if base is None:
                continue
            cmd, result = await self.run_tool(tool_id, base=base, timeout_s=240.0)
            if result is not None and result.stdout:
                if tool_id == "theHarvester":
                    _merge(result.stdout, tool_id,
                           parser=lambda t: [
                               line.split()[0] for line in t.splitlines()
                               if line.strip() and line.split()[0].lower().endswith(host)
                           ])
                else:
                    _merge(result.stdout, tool_id)

        in_scope_hosts = [h for h in dedupe_hosts(found) if self.in_scope_url(f"https://{h}")]
        for h in in_scope_hosts:
            self.ctx.state.upsert_asset(self.ctx.scan_id, "subdomain", h, found.get(h, "subfinder"))
        tools_used = sorted({s for s in found.values()})
        self.note(f"subdomain discovery: {len(in_scope_hosts)} in-scope hosts "
                  f"(tools: {', '.join(tools_used) or 'none'})")
        return {"subdomains": len(in_scope_hosts)}

    async def resolve_and_probe(self) -> dict[str, int]:
        """dnsx resolution + httpx liveness probing for target + subdomains."""
        hosts = [self.ctx.target_host]
        subs = [a.value for a in self.ctx.state.get_assets(self.ctx.scan_id, "subdomain")]
        hosts.extend(s for s in subs if s != self.ctx.target_host)
        hosts = dedupe_hosts(hosts)
        if not hosts:
            return {"live_hosts": 0}

        observations: list[HTTPObservation] = []
        # dnsx for resolution info (optional; hosts fed via stdin).
        cmd, result = await self.run_tool(
            "dnsx", base=[], options={"silent": True, "a_records": True},
            stdin_data="\n".join(hosts[:500]) + "\n",
        )
        if result is not None and result.stdout:
            resolved = rn.parse_dnsx_jsonl(result.stdout)
            if resolved:
                self.ctx.results.setdefault("resolved_hosts", []).extend(resolved)

        # httpx probes via stdin (projectdiscovery tools read stdin).
        # Note: the server header comes through the JSON output ("webserver"),
        # so no explicit flag is needed for it.
        cmd, result = await self.run_tool(
            "httpx",
            base=[],
            options={
                "silent": True,
                "json": True,
                "follow_redirects": True,
                "status_code": True,
                "content_length": True,
                "location": True,
                "title": True,
                "threads": min(25, self.ctx.config.concurrency * 2),
                "timeout": "10",
                "no_color": True,
                "max_redirects": "5",
            },
            stdin_data="\n".join(f"https://{h}\nhttp://{h}" for h in hosts[:500]),
        )
        if result is not None and result.stdout:
            observations = rn.parse_httpx_jsonl(result.stdout)

        live: list[str] = []
        for obs in observations:
            host = obs.host
            if not host or not self.in_scope_url(obs.url):
                continue
            if obs.status is not None and obs.status < 500:
                live.append(host)
                self.ctx.state.upsert_asset(self.ctx.scan_id, "host", host, "httpx")
        self.ctx.live_hosts = dedupe_hosts(live) or [self.ctx.target_host]
        self.ctx.results["http_observations"] = observations
        self.note(f"httpx probing: {len(self.ctx.live_hosts)} live hosts of {len(hosts)} probed")
        return {"live_hosts": len(self.ctx.live_hosts), "observations": len(observations)}

    async def historical_urls(self) -> dict[str, int]:
        host = self.ctx.target_host
        if self._host_is_ip():
            self.note("historical URL collection skipped (IP target: archives are noise)")
            return {"historical_urls": 0}
        found: list[str] = []
        cmd, result = await self.run_tool("gau", base=[host])
        if result is not None and result.stdout:
            found.extend(rn.parse_url_lines(result.stdout))
        cmd, result = await self.run_tool("waybackurls", stdin_data=f"{host}\n")
        if result is not None and result.stdout:
            found.extend(rn.parse_url_lines(result.stdout))
        cmd, result = await self.run_tool("waymore", base=["-i", host], options={"mode": "U"})
        if result is not None and result.stdout:
            found.extend(rn.parse_url_lines(result.stdout))

        # Plausibility filter (archive garbage) + ingestion cap.
        found = [u for u in dedupe_strings(found) if rn.is_plausible_url(u)][:2000]
        added = 0
        for u in found:
            if self._add_endpoint(u, source=SourceTool.GAU, notes="historical (passive)"):
                added += 1
        self.note(f"historical sources: {added} in-scope URLs")
        return {"historical_urls": added}

    async def crawl(self) -> dict[str, int]:
        """JS-aware crawling with tool fallback: katana -> hakrawler -> gospider.

        The built-in html_links task provides a no-tool baseline; this task adds
        depth, forms and JS parsing when a crawler is installed.
        """
        added = 0
        used_tool = ""

        # 1) katana (primary: depth, forms, JS parsing)
        cmd, result = await self.run_tool(
            "katana",
            base=["-u", self.ctx.target_url],
            options={
                "depth": 3,
                "concurrency": min(10, self.ctx.config.concurrency),
                "timeout": "10",
                "silent": True,
                "js_crawl": True,
                "form_extraction": True,
            },
        )
        if result is not None and result.stdout:
            entries = rn.parse_katana_jsonl(result.stdout)
            for e in entries:
                url = e.get("url", "")
                if url and self._add_endpoint(url, source=SourceTool.KATANA,
                                              method=e.get("method", "GET"),
                                              status=e.get("status"), notes="crawled"):
                    added += 1
            if added or entries:
                used_tool = "katana"

        # 2) hakrawler fallback
        if not used_tool and self.ctx.tools.is_available("hakrawler"):
            cmd, result = await self.run_tool(
                "hakrawler", base=["-u", self.ctx.target_url],
                options={"depth": 3, "silent": True},
            )
            if result is not None and result.stdout:
                urls = rn.parse_url_lines(result.stdout)
                for u in urls:
                    if self._add_endpoint(u, source=SourceTool.KATANA, notes="crawled (hakrawler)"):
                        added += 1
                used_tool = "hakrawler"

        # 3) gospider fallback
        if not used_tool and self.ctx.tools.is_available("gospider"):
            cmd, result = await self.run_tool(
                "gospider", base=["-u", self.ctx.target_url],
                options={"depth": 2, "no_color": True}, timeout_s=300.0,
            )
            if result is not None and result.stdout:
                urls = rn.extract_urls_from_text(result.stdout)
                for u in dedupe_strings(urls):
                    if self._add_endpoint(u, source=SourceTool.KATANA, notes="crawled (gospider)"):
                        added += 1
                used_tool = "gospider"

        if not used_tool:
            self.note("crawl: no crawler tool available; relying on built-in html_links task")
        self.note(f"crawl ({used_tool or 'none'}): {added} in-scope URLs")
        return {"crawled_urls": added, "crawl_tool": used_tool or "none"}

    async def html_links(self) -> dict[str, int]:
        """Built-in lightweight same-origin link/form crawl (works without katana).

        Fetches the base page, extracts a[href] and form[action] URLs, follows
        same-origin links one level deep (capped), all scope-checked.
        """
        added = 0
        seen: set[str] = set()
        queue = [self.ctx.target_url]
        max_pages = 15

        while queue and max_pages > 0:
            url = queue.pop(0)
            nu = normalize_url(url)
            if nu in seen:
                continue
            seen.add(nu)
            max_pages -= 1
            if not self.in_scope_url(url):
                continue
            try:
                result = await self.guarded_get(url, follow_redirects=True)
            except Exception as exc:  # noqa: BLE001
                self.log.debug("html_links fetch failed %s: %s", url, exc)
                continue
            if result.status != 200 or "html" not in (result.header("content-type") or ""):
                continue
            html = result.text[:1_500_000]
            links = rn.extract_link_urls(html, result.url) + rn.extract_form_urls(html, result.url)
            for link in dedupe_strings(links):
                if not self.in_scope_url(link):
                    continue  # silently skip external links
                if self._add_endpoint(link, source=SourceTool.BUILT_IN, notes="html link crawl"):
                    added += 1
                if link not in seen and len(seen) < 60:
                    queue.append(link)
        self.note(f"html link crawl: {added} new endpoints ({len(seen)} pages)")
        return {"html_link_endpoints": added, "html_pages": len(seen)}

    async def sitemap_robots(self) -> dict[str, int]:
        added = 0
        base = self.ctx.target_url.rstrip("/")
        for path in ("/sitemap.xml", "/sitemap_index.xml", "/sitemap.txt", "/robots.txt"):
            url = base + path
            if not self.in_scope_url(url):
                continue
            try:
                result = await self.guarded_get(url, follow_redirects=True)
            except Exception as exc:  # noqa: BLE001
                self.log.debug("sitemap/robots probe failed %s: %s", url, exc)
                continue
            if result.status != 200 or not result.body:
                continue
            text = result.text[:1_000_000]
            if path.endswith(".txt") and "robots" in path:
                paths = rn.parse_robots(text)
                for p in paths:
                    if p.startswith("/"):
                        if self._add_endpoint(urljoin(base, p), source=SourceTool.BUILT_IN,
                                              notes="robots.txt"):
                            added += 1
            else:
                urls = rn.parse_sitemap(text, base)
                for u in urls[:2000]:
                    if self._add_endpoint(u, source=SourceTool.BUILT_IN, notes="sitemap"):
                        added += 1
        self.note(f"sitemap/robots: {added} URLs")
        return {"sitemap_robots_urls": added}

    async def js_endpoints(self) -> dict[str, int]:
        """Consume Engine 1 (JS) analyses into the endpoint inventory."""
        added = 0
        base = self.ctx.target_url
        analyses = self.ctx.state.get_js_analyses(self.ctx.scan_id)
        for a in analyses:
            for ep_url in a.endpoints:
                if not ep_url:
                    continue
                url = ep_url if ep_url.startswith(("http://", "https://")) else urljoin(base, ep_url)
                if self._add_endpoint(url, source=SourceTool.BUILT_IN,
                                      notes=f"js analysis ({Path(a.local_path).name if a.local_path else a.js_url})"):
                    added += 1
            for ws in a.websockets:
                # Record websocket references as notes on a synthetic endpoint.
                self.ctx.results.setdefault("websocket_endpoints", []).append(ws)

        # Browser-observed dynamic endpoints (compare static vs runtime).
        for call in self.ctx.results.get("js_dynamic_endpoints", []):
            if self._add_endpoint(call["url"], source=SourceTool.PLAYWRIGHT,
                                  method=call.get("method", "GET"),
                                  notes="browser-observed API call"):
                added += 1
        self.note(f"js endpoints: {added} added to inventory")
        return {"js_endpoints": added}

    async def common_routes(self) -> dict[str, int]:
        """Directory/file discovery against the target host only.

        v0.4: curated SecLists-grade wordlists (local SecLists checkout ->
        hash-verified download cache -> bundled fallback), selected by
        fingerprint + depth, merged + budget-capped into ONE ffuf run.
        Provenance (source, hash, entry count) is recorded in state/report.
        """
        from zeroxdate.core.wordlist_manager import WordlistManager

        cfg = self.ctx.config
        manager = WordlistManager(
            seclists_dir=str(getattr(cfg, "wordlists_seclists_dir", "") or "") or None)
        # Optional externally-configured wordlists (explicit opt-in only).
        extra_specs = getattr(cfg, "wordlists_external", None) or []
        for spec in extra_specs:
            if isinstance(spec, dict) and spec.get("name") and spec.get("url"):
                info = manager.ensure_external(
                    str(spec["name"]), str(spec["url"]),
                    expected_sha256=str(spec.get("expected_sha256", "")),
                )
                if info:
                    self.note(f"external wordlist ready: {info.name} ({info.entries} entries, "
                              f"sha256:{info.sha256[:12]}...)")
        offline = bool(getattr(cfg, "offline", False))
        deep = bool(getattr(cfg, "wordlists_deep", False))
        selected = manager.select(self.ctx.fingerprint, self.ctx.profile,
                                  deep=deep, offline=offline)
        if not selected:
            self.note("no wordlists available; route discovery skipped")
            return {"ffuf_found": 0}
        self.ctx.state.set_checkpoint(
            self.ctx.scan_id, "endpoint", "wordlists", [w.record() for w in selected])

        merged_path = self.ctx.evidence.scan_dir / "work" / "wordlists_merged.txt"
        budget = int(getattr(cfg, "wordlists_max_entries", 40000))
        merged, written, truncated = manager.merge_path_lists(
            selected, merged_path, budget=budget)
        if merged is None:
            self.note("wordlists resolved but empty; route discovery skipped")
            return {"ffuf_found": 0}
        path_names = sorted({w.name for w in selected
                             if w.role in WordlistManager.PATH_ROLES})
        self.note(f"route discovery wordlists: {written} entries merged"
                  f"{' (TRUNCATED to budget)' if truncated else ''} "
                  f"from [{', '.join(path_names)}]")

        base = self.ctx.target_url.rstrip("/")
        _cmd, result = await self.run_tool(
            "ffuf",
            base=["-u", f"{base}/FUZZ"],
            options={
                "wordlist": str(merged_path),
                "match_codes": "all",
                "filter_codes": "404",
                "output_format": "json",
                "threads": min(10, cfg.concurrency),
                "rate": min(50, int(cfg.rate_limit)),
                "timeout": "10",
                "silent": True,
                "follow_redirects": True,
                "extended_match": True,
            },
        )
        found_total = 0
        if result is not None:
            endpoints = rn.parse_ffuf_json(result.stdout, base_url=base + "/")
            if not endpoints:
                for line in (result.stdout or "").splitlines():
                    line = line.strip()
                    if line.startswith("http") or "/" in line:
                        url = line if line.startswith("http") else urljoin(base + "/", line.lstrip("/"))
                        endpoints.append(Endpoint(url=url, sources=[SourceTool.FFUF],
                                                  discovery_notes="ffuf"))
            for ep in endpoints:
                if self._add_endpoint(ep.url, source=SourceTool.FFUF,
                                      notes="ffuf:merged-wordlists"):
                    found_total += 1
        self.note(f"route discovery: {found_total} new endpoints "
                  f"({written} wordlist entries tested)")
        return {"ffuf_found": found_total, "wordlist_entries": written,
                "wordlists_used": len(path_names)}

    async def method_discovery(self) -> dict[str, int]:
        """OPTIONS probes on top-priority endpoints (safe, read-only)."""
        endpoints = self.ctx.state.get_endpoints(self.ctx.scan_id)
        endpoints = [e for e in endpoints if e.status is None or e.status < 500]
        endpoints.sort(key=lambda e: -e.priority)
        probed = 0
        for ep in endpoints[:MAX_METHOD_PROBES]:
            if not self.in_scope_url(ep.url):
                continue
            # OPTIONS via the shared client (scope + rate limited).
            try:
                options_result = await self.ctx.http.request("OPTIONS", ep.url, follow_redirects=False)
            except Exception as exc:  # noqa: BLE001
                self.log.debug("OPTIONS failed %s: %s", ep.url, exc)
                continue
            allow = options_result.header("allow")
            if allow:
                ep.discovery_notes = (ep.discovery_notes + "; " if ep.discovery_notes else "") + f"Allow: {allow}"
                self.ctx.state.upsert_endpoint(self.ctx.scan_id, ep)
                probed += 1
        self.note(f"method discovery: {probed} endpoints expose Allow header")
        return {"method_discovered": probed}

    async def param_discovery(self) -> dict[str, int]:
        """Parameter discovery on top-priority endpoints.

        RAW mode: always runs, throttled and capped. Tool chain: arjun -> x8
        (first available wins per endpoint; both optional).
        """
        endpoints = self.ctx.state.get_endpoints(self.ctx.scan_id)
        endpoints.sort(key=lambda e: -e.priority)
        found_total = 0
        probed = 0
        use_x8 = not self.ctx.tools.is_available("arjun") and self.ctx.tools.is_available("x8")
        arjun_empty_runs = 0
        arjun_switched = use_x8
        for ep in endpoints[:6]:
            if ep.method != "GET" or not self.in_scope_url(ep.url):
                continue
            if use_x8:
                _cmd, result = await self._x8_discover(ep.url)
            else:
                # NOTE: do NOT pass -q/--quiet: arjun must produce visible
                # output so "empty stdout" reliably means a broken install
                # (triggers the x8 fallback), not merely "no params found".
                _cmd, result = await self.run_tool(
                    "arjun",
                    base=["-u", ep.url],
                    options={"stable": True},
                    timeout_s=180.0,
                )
            if result is None or not (result.stdout or "").strip():
                # arjun can fail silently (broken install / incompatible
                # Python); after 2 empty runs fall back to x8 when available.
                if not use_x8:
                    arjun_empty_runs += 1
                    if arjun_empty_runs >= 2 and self.ctx.tools.is_available("x8"):
                        use_x8 = True
                        arjun_switched = True
                        self.note("arjun produced no output; falling back to x8")
                continue
            probed += 1
            # arjun: "[*] Found parameters: a, b" / "[PARAMS] found: a, b";
            # x8: URL lines with query params.
            new_params: list[str] = []
            for line in result.stdout.splitlines():
                # arjun format: "Found parameters: a, b" / "found: a, b"
                for p in extract_param_names_from_line(line):
                    if p not in ep.params and p not in new_params:
                        new_params.append(p)
                if use_x8:
                    # x8 format: candidate URLs; harvest their query params.
                    from urllib.parse import parse_qsl as _pql

                    for found_url in rn.extract_urls_from_text(line):
                        for qk, _ in _pql(urlsplit(found_url).query):
                            if qk and qk not in ep.params and qk not in new_params:
                                new_params.append(qk)
            if new_params:
                ep.params = {**ep.params, **{p: "" for p in new_params[:20]}}
                ep.discovery_notes = (ep.discovery_notes + "; " if ep.discovery_notes else "") + \
                    f"param discovery: {', '.join(new_params[:10])}"
                self.ctx.state.upsert_endpoint(self.ctx.scan_id, ep)
                found_total += len(new_params)
        tool_name = "x8" if use_x8 else "arjun"
        self.note(f"param discovery ({tool_name}): {found_total} new params on {probed} endpoints")
        return {"param_discovery_found": found_total,
                "param_discovery_endpoints": probed,
                "param_discovery_tool": tool_name,
                "param_discovery_switched": arjun_switched}

    async def param_fuzz(self) -> dict[str, int]:
        """Hidden-parameter fuzzing with ffuf + a curated parameter-name list.

        v0.4: for top-priority GET endpoints, every candidate parameter NAME
        is probed once with a harmless value; names that change the response
        size vs. baseline are merged into the endpoint inventory (so the
        injection prober, JS analysis and reports see them). Detection-only:
        no payload content, one request per name, rate/budget/scope enforced.
        """
        cfg = self.ctx.config
        if not getattr(cfg, "param_fuzz", True):
            self.note("param fuzz disabled by config")
            return {}
        from zeroxdate.core.wordlist_manager import WordlistManager

        manager = WordlistManager(
            seclists_dir=str(getattr(cfg, "wordlists_seclists_dir", "") or "") or None)
        params_info = manager.resolve_role(
            "params", reason="hidden-parameter fuzzing",
            offline=bool(getattr(cfg, "offline", False)))
        if params_info is None:
            self.note("no parameter wordlist available; param fuzz skipped")
            return {}
        cap = int(getattr(cfg, "param_fuzz_list_cap", 1200))
        list_path = self.ctx.evidence.scan_dir / "work" / "param_names_capped.txt"
        manager.capped_copy(params_info, list_path, cap)

        endpoints = [e for e in self.ctx.state.get_endpoints(self.ctx.scan_id)
                     if e.method == "GET" and self.in_scope_url(e.url)
                     and (e.status is None or e.status < 500)]
        endpoints.sort(key=lambda e: -e.priority)
        max_eps = int(getattr(cfg, "param_fuzz_max_endpoints", 4))
        fuzzed = 0
        found_total = 0
        for ep in endpoints[:max_eps]:
            try:
                base_res = await self.ctx.http.request("GET", ep.url,
                                                       follow_redirects=True)
            except (BudgetExceeded, ScopeViolation):
                raise  # safety/budget events propagate; base engine halts
            except Exception as exc:  # noqa: BLE001 - transient errors only
                log.debug("param fuzz baseline failed %s: %s", ep.url, exc)
                continue
            base_len = len(base_res.body or b"")
            sep = "&" if "?" in ep.url else "?"
            fuzz_url = f"{ep.url}{sep}FUZZ=0xdatepf"
            _cmd, result = await self.run_tool(
                "ffuf",
                base=["-u", fuzz_url],
                options={
                    "wordlist": str(list_path),
                    "match_codes": "all",
                    "filter_size": str(base_len),
                    "output_format": "json",
                    "threads": min(10, cfg.concurrency),
                    "rate": min(50, int(cfg.rate_limit)),
                    "timeout": "10",
                    "silent": True,
                },
            )
            if result is None:
                continue
            fuzzed += 1
            known = {k.lower() for k in (ep.params or {})}
            new_names = [n for n in _ffuf_param_names(result.stdout)
                         if n and n.lower() not in known]
            if new_names:
                ep.params = {**(ep.params or {}), **{n: "" for n in new_names[:25]}}
                ep.discovery_notes = ((ep.discovery_notes + "; ") if ep.discovery_notes else "") + \
                    f"param-fuzz: {', '.join(new_names[:10])}"
                self.ctx.state.upsert_endpoint(self.ctx.scan_id, ep)
                found_total += len(new_names)
        self.note(f"param fuzz: {found_total} candidate params on {fuzzed} endpoints "
                  f"(list: {params_info.name}, cap {cap})")
        return {"param_fuzz_found": found_total, "param_fuzz_endpoints": fuzzed,
                "param_fuzz_list": params_info.name}

    async def _x8_discover(self, url: str):
        """x8 parameter-fuzz fallback. Returns (BuiltCommand, ExecResult|None)."""
        from zeroxdate.core.wordlist_manager import WordlistManager

        wm = WordlistManager()
        params_wl = wm.bundled_path("parameters")
        return await self.run_tool(
            "x8",
            base=["-u", url],
            options={"wordlist": str(params_wl)} if params_wl.exists() else {},
            timeout_s=180.0,
        )

    async def classify_inventory(self) -> dict[str, int]:
        """Probe + classify every discovered endpoint (capped, scope-checked).

        Response intelligence collected per endpoint (stored in endpoint_intel):
        timing, cookie attributes, body hash, baseline-difference on repeat,
        and heuristic parameter-category classification.
        """
        endpoints = self.ctx.state.get_endpoints(self.ctx.scan_id)
        # Prioritize: unprobed first, then by priority score.
        endpoints.sort(key=lambda e: (0 if e.status is None else 1, -e.priority))
        probed = 0
        classified: dict[EndpointClass, int] = {}
        for ep in endpoints[:MAX_PROBES]:
            if not self.in_scope_url(ep.url):
                continue
            if ep.method != "GET":
                # Only GET probes for classification; other methods were discovered
                # via OPTIONS/crawl metadata and are not re-probed destructively.
                continue
            try:
                result = await self.guarded_get(ep.url, follow_redirects=True)
            except ScopeViolation:
                raise
            except Exception as exc:  # noqa: BLE001
                self.log.debug("probe failed %s: %s", ep.url, exc)
                continue
            ep.status = result.status
            ep.content_type = result.header("content-type").split(";")[0]
            ep.content_length = len(result.body) if result.body else None
            if result.is_redirect:
                ep.redirect = result.header("location")
            indicators: list[str] = []
            if ep.status == 401:
                indicators.append("401 unauthorized")
                if result.header("www-authenticate"):
                    indicators.append(f"WWW-Authenticate: {result.header('www-authenticate')[:60]}")
            elif ep.status == 403:
                indicators.append("403 forbidden")
            if "login" in result.text[:5000].lower() and ep.status == 200 and \
                    re.search(r"(?i)<form[^>]+password", result.text[:20000]):
                indicators.append("login form on 200 response")
            ep.auth_indicators = indicators
            ep.classification = classify_status(ep.status)
            self.ctx.state.upsert_endpoint(self.ctx.scan_id, ep)
            classified[ep.classification] = classified.get(ep.classification, 0) + 1
            probed += 1

            # -- response intelligence ----------------------------------------
            import hashlib as _hashlib

            intel: dict[str, Any] = {
                "timing_ms": round(result.elapsed_s * 1000, 1),
                "body_hash": _hashlib.sha256(result.body).hexdigest()[:32] if result.body else "",
                "error_message": _extract_error_message(result.text[:20000]) if result.status and result.status >= 400 else "",
            }
            # Cookie attributes (names/flags only - values never stored).
            set_cookie = result.header("set-cookie")
            if set_cookie:
                sc_low = set_cookie.lower()
                intel["cookie_flags"] = {
                    "httponly": "httponly" in sc_low,
                    "secure": "secure" in sc_low,
                    "samesite": "samesite" in sc_low,
                }
            # Baseline difference: one repeat request for small 200 responses.
            if ep.status == 200 and result.body and len(result.body) < 200_000:
                try:
                    repeat = await self.guarded_get(ep.url, follow_redirects=False)
                    same = (repeat.status == ep.status and
                            intel["body_hash"] == (_hashlib.sha256(repeat.body).hexdigest()[:32] if repeat.body else ""))
                    intel["baseline_stable"] = same
                    if not same:
                        intel["baseline_note"] = f"repeat request differed (status {repeat.status}, len {len(repeat.body)})"
                except Exception:  # noqa: BLE001
                    intel["baseline_stable"] = None
            # Parameter classification (heuristic, for investigation prioritization).
            if ep.params:
                intel["param_categories"] = classify_params(list(ep.params))
            self.ctx.state.upsert_endpoint_intel(self.ctx.scan_id, ep.key, intel)

        summary = ", ".join(f"{k.value}:{v}" for k, v in sorted(classified.items()))
        self.note(f"classified {probed} endpoints ({summary})")
        return {"endpoints_probed": probed, **{f"class_{k.value}": v for k, v in classified.items()}}