"""ENGINE 1: JavaScript Intelligence Engine.

Pipeline:
  discover_scripts   - parse <script src> from the target page (built-in)
  discover_crawl     - katana crawl with JS handling (if installed)
  discover_historical- gau / waybackurls / waymore historical JS URLs (if installed)
  discover_browser   - Playwright network capture of dynamically loaded JS (if available)
  download_scripts   - fetch, hash, dedupe, store under results/<scan>/js/
  discover_sourcemaps- fetch publicly accessible .map references
  analyze_static     - jsluice + built-in extractors + gitleaks + retire (merged)
  analyze_dynamic    - compare browser-observed API calls with static findings
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit

from zeroxdate.core import result_normalizer as rn
from zeroxdate.core.deduplicator import dedupe_js_files, dedupe_strings
from zeroxdate.core.risk_engine import assess
from zeroxdate.engines.base import BaseEngine
from zeroxdate.engines.js_extract import analyze_js, extract_sourcemaps
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    Confidence,
    EngineName,
    EvidenceKind,
    Finding,
    FindingStatus,
    JSDiscoveryMethod,
    JSFileRecord,
    SecretLead,
    Severity,
    SourceTool,
    normalize_url,
)

log = get_logger("js_engine")

MAX_JS_BYTES = 5 * 1024 * 1024  # 5 MB per file cap
_JS_EXT_RE = re.compile(r"\.js(?:on)?(?:$|[?#])", re.I)


def gitleaks_lead_matches(lead: Any, js_url: str, local_path: str) -> bool:
    """Match a gitleaks lead to a downloaded JS record.

    gitleaks reports the scanned file path as given on its command line
    (absolute, e.g. /home/.../javascript/raw/<sha>-app.js) while the JS
    record stores a scan-relative path (javascript/raw/<sha>-app.js) plus the
    remote URL. Match on: empty lead path, remote URL, path suffix, or
    basename (download names carry a sha prefix, so basenames are unique).
    """
    lead_local = (getattr(lead, "local_path", "") or "").strip()
    lead_url = (getattr(lead, "file_url", "") or "").strip()

    if not lead_local and not lead_url:
        return True  # lead without location: attribute conservatively
    if lead_url and js_url and lead_url == js_url:
        return True
    if lead_local and local_path:
        if lead_local == local_path:
            return True
        if lead_local.endswith("/" + local_path):
            return True
        if Path(lead_local).name == Path(local_path).name:
            return True
    return False


class JSEngine(BaseEngine):
    name = EngineName.JS

    def _tasks(self):
        return [
            ("discover_scripts", self.discover_scripts),
            ("discover_crawl", self.discover_crawl),
            ("discover_historical", self.discover_historical),
            ("discover_browser", self.discover_browser),
            ("download_scripts", self.download_scripts),
            ("discover_sourcemaps", self.discover_sourcemaps),
            ("analyze_static", self.analyze_static),
            ("analyze_dynamic", self.analyze_dynamic),
        ]

    # -- discovery ---------------------------------------------------------------

    async def discover_scripts(self) -> dict[str, int]:
        """Parse script tags from the base page(s)."""
        base = self.ctx.target_url
        html = ""
        result = await self.guarded_get(base, follow_redirects=True)
        if result.status is not None and result.body:
            html = result.text[:2_000_000]
        urls = rn.extract_script_urls(html, result.url or base)
        # Also try common SPA entry points if the base page had nothing.
        if not urls:
            for path in ("/index.html", "/main.js", "/app.js", "/static/js/main.js", "/assets/index.js"):
                probe = await self.guarded_get(urljoin(base, path), follow_redirects=False)
                if probe.status == 200 and (path.endswith(".js")):
                    urls.append(probe.url)
        urls = [u for u in dedupe_strings(urls) if self.in_scope_url(u)]
        for u in urls:
            rec = JSFileRecord(url=u, source_url=base, discovery=JSDiscoveryMethod.HTML_PARSE)
            self.ctx.state.upsert_js_file(self.ctx.scan_id, rec)
        self.ctx.results["js_discovered"] = sorted({
            normalize_url(j.url) for j in self.ctx.state.get_js_files(self.ctx.scan_id)
        })
        self.note(f"discovered {len(urls)} script references from HTML")
        return {"scripts_from_html": len(urls)}

    async def discover_crawl(self) -> dict[str, int]:
        cmd, result = await self.run_tool(
            "katana",
            base=["-u", self.ctx.target_url],
            options={
                "depth": 3,
                "concurrency": min(10, self.ctx.config.concurrency),
                "timeout": "10",
                "js_crawl": True,
                "silent": True,
            },
        )
        if result is None or not result.stdout:
            return {"crawl_js_urls": 0}
        entries = rn.parse_katana_jsonl(result.stdout)
        js_urls = [e["url"] for e in entries if _JS_EXT_RE.search(e["url"])]
        js_urls = [u for u in dedupe_strings(js_urls) if self.in_scope_url(u)]
        for u in js_urls:
            self.ctx.state.upsert_js_file(self.ctx.scan_id, JSFileRecord(
                url=u, source_url=self.ctx.target_url, discovery=JSDiscoveryMethod.CRAWL))
        self.note(f"katana crawl found {len(js_urls)} JS urls")
        return {"crawl_js_urls": len(js_urls)}

    async def discover_historical(self) -> dict[str, int]:
        host = self.ctx.target_host
        import ipaddress

        try:
            ipaddress.ip_address(host)
            self.note("historical JS discovery skipped (IP target)")
            return {"historical_js_urls": 0}
        except ValueError:
            pass
        found: list[str] = []
        # gau
        cmd, result = await self.run_tool("gau", base=[host], options={"subs": True})
        if result is not None and result.stdout:
            found.extend(u for u in rn.parse_url_lines(result.stdout) if _JS_EXT_RE.search(u))
        # waybackurls (stdin)
        cmd, result = await self.run_tool("waybackurls", stdin_data=f"{host}\n")
        if result is not None and result.stdout:
            found.extend(u for u in rn.parse_url_lines(result.stdout) if _JS_EXT_RE.search(u))
        # waymore (optional)
        cmd, result = await self.run_tool("waymore", base=["-i", host], options={"mode": "U", "subs_mode": True})
        if result is not None and result.stdout:
            found.extend(u for u in rn.parse_url_lines(result.stdout) if _JS_EXT_RE.search(u))

        found = [u for u in dedupe_strings(found)
                 if rn.is_plausible_url(u) and self.in_scope_url(u)][:500]
        for u in found:
            self.ctx.state.upsert_js_file(self.ctx.scan_id, JSFileRecord(
                url=u, source_url="historical", discovery=JSDiscoveryMethod.HISTORICAL))
        self.note(f"historical sources found {len(found)} JS urls")
        return {"historical_js_urls": len(found)}

    async def discover_browser(self) -> dict[str, int]:
        """Playwright: load the page, capture dynamically loaded JS + API calls."""
        if not getattr(self.ctx.config, "browser", True):
            self.note("browser capture disabled by config")
            return {"browser_js_urls": 0, "browser_api_calls": 0}
        from zeroxdate.integrations.browser.capture import capture_browser

        captured = await capture_browser(self.ctx.target_url)
        if captured.get("error"):
            self.note(f"browser capture failed: {captured['error']}")
            return {"browser_js_urls": 0, "browser_api_calls": 0}

        js_urls = captured.get("js_urls", [])
        api_calls = captured.get("api_calls", [])
        js_urls = [u for u in dedupe_strings(js_urls) if self.in_scope_url(u)]
        for u in js_urls:
            self.ctx.state.upsert_js_file(self.ctx.scan_id, JSFileRecord(
                url=u, source_url=self.ctx.target_url, discovery=JSDiscoveryMethod.BROWSER_NETWORK))
        api_calls = [c for c in api_calls if self.in_scope_url(c["url"])]
        self.ctx.results["browser_api_calls"] = api_calls
        self.note(f"browser captured {len(js_urls)} JS files, {len(api_calls)} API calls")
        return {"browser_js_urls": len(js_urls), "browser_api_calls": len(api_calls)}

    # -- download ------------------------------------------------------------------

    async def download_scripts(self) -> dict[str, int]:
        js_dir = self.ctx.evidence.js_dir()
        files = self.ctx.state.get_js_files(self.ctx.scan_id)
        downloaded = 0
        failed = 0
        seen_hashes: dict[str, str] = {}  # sha256 -> local path (dedupe identical content)

        for rec in files:
            if not self.in_scope_url(rec.url):
                failed += 1
                continue
            if rec.local_path and (js_dir / Path(rec.local_path).name).exists():
                downloaded += 1
                continue
            try:
                result = await self.guarded_get(rec.url, follow_redirects=True)
            except Exception as exc:  # noqa: BLE001
                self.log.debug("download failed %s: %s", rec.url, exc)
                failed += 1
                continue
            if result.status != 200 or not result.body:
                failed += 1
                rec.error = result.error or f"HTTP {result.status}"
                self.ctx.state.upsert_js_file(self.ctx.scan_id, rec)
                continue
            if len(result.body) > MAX_JS_BYTES:
                rec.error = f"too large ({len(result.body)} bytes)"
                self.ctx.state.upsert_js_file(self.ctx.scan_id, rec)
                failed += 1
                continue

            sha = hashlib.sha256(result.body).hexdigest()
            if sha in seen_hashes:
                rec.local_path = seen_hashes[sha]
                rec.sha256 = sha
                rec.status = 200
                rec.size_bytes = len(result.body)
                self.ctx.state.upsert_js_file(self.ctx.scan_id, rec)
                continue

            basename = re.sub(r"[^A-Za-z0-9._-]", "_", urlsplit(rec.url).path.rsplit("/", 1)[-1] or "script.js")[:80]
            local = js_dir / f"{sha[:16]}-{basename}"
            local.write_bytes(result.body)
            rec.local_path = str(local.relative_to(self.ctx.evidence.scan_dir))
            rec.sha256 = sha
            rec.status = 200
            rec.size_bytes = len(result.body)
            rec.content_type = result.header("content-type").split(";")[0]
            self.ctx.state.upsert_js_file(self.ctx.scan_id, rec)
            seen_hashes[sha] = rec.local_path
            downloaded += 1

        self.note(f"downloaded {downloaded} unique JS files ({failed} failed)")
        return {"js_downloaded": downloaded, "js_failed": failed}

    # -- sourcemaps ------------------------------------------------------------------

    async def discover_sourcemaps(self) -> dict[str, int]:
        js_dir = self.ctx.evidence.js_dir()
        maps_found = 0
        for rec in self.ctx.state.get_js_files(self.ctx.scan_id):
            if not rec.local_path:
                continue
            local = self.ctx.evidence.scan_dir / rec.local_path
            if not local.exists() or local.stat().st_size > MAX_JS_BYTES:
                continue
            try:
                text = local.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for map_url in extract_sourcemaps(text, rec.url):
                if not self.in_scope_url(map_url):
                    continue
                maps_found += 1
                probe = await self.guarded_get(map_url, follow_redirects=False)
                if probe.status == 200 and probe.body:
                    map_local = self.ctx.evidence.store_text(
                        f"sourcemap-{hashlib.sha256(map_url.encode()).hexdigest()[:12]}.map",
                        probe.text[:MAX_JS_BYTES], subdir="javascript/source_maps")
                    self.ctx.state.upsert_js_file(self.ctx.scan_id, JSFileRecord(
                        url=map_url, local_path=map_local,
                        sha256=hashlib.sha256(probe.body).hexdigest(),
                        status=200, size_bytes=len(probe.body),
                        source_url=rec.url, discovery=JSDiscoveryMethod.SOURCEMAP))
                    self.note(f"source map accessible: {map_url}")
                else:
                    self.note(f"source map referenced but inaccessible: {map_url}")
        return {"sourcemaps": maps_found}

    # -- static analysis ----------------------------------------------------------------

    async def analyze_static(self) -> dict[str, int]:
        files = [f for f in self.ctx.state.get_js_files(self.ctx.scan_id) if f.local_path]
        analyzed = 0
        secret_total = 0
        endpoint_total = 0

        # Tool-level scans (directory-wide) first.
        gitleaks_leads = await self._gitleaks_scan(files)
        retire_deps = await self._retire_scan(files)
        jsluice_by_file = await self._jsluice_scan(files)

        for rec in files:
            local = self.ctx.evidence.scan_dir / rec.local_path
            if not local.exists():
                continue
            try:
                text = local.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if not text.strip():
                continue

            extra_secrets = [s for s in gitleaks_leads
                             if gitleaks_lead_matches(s, rec.url, rec.local_path)]
            jsl = jsluice_by_file.get(rec.local_path, {})
            extra_secrets = extra_secrets + list(jsl.get("secrets") or [])
            analysis = analyze_js(
                text,
                js_url=rec.url,
                local_path=rec.local_path,
                base_url=self.ctx.target_url,
                tools_used=[SourceTool.BUILT_IN],
                extra_endpoints=jsl.get("endpoints"),
                extra_secrets=extra_secrets,
                extra_deps=retire_deps,
            )
            if jsl.get("tools"):
                analysis.tools_used.extend(jsl["tools"])
            # Dedupe secrets across tools by value hash (built-in + jsluice +
            # gitleaks frequently find the same key).
            seen_hashes: set[str] = set()
            unique_secrets = []
            for s in analysis.secrets:
                if s.value_hash and s.value_hash in seen_hashes:
                    continue
                if s.value_hash:
                    seen_hashes.add(s.value_hash)
                unique_secrets.append(s)
            analysis.secrets = unique_secrets
            self.ctx.state.save_js_analysis(self.ctx.scan_id, analysis)
            # Per-file analysis artifact under javascript/analysis/
            try:
                self.ctx.evidence.store_text(
                    f"{(local.stem or 'analysis')}-analysis.json",
                    analysis.model_dump_json(indent=1)[:2_000_000],
                    subdir="javascript/analysis",
                )
            except OSError as exc:  # noqa: BLE001 - artifact writing is best effort
                self.log.debug("analysis artifact write failed: %s", exc)
            analyzed += 1
            secret_total += len(analysis.secrets)
            endpoint_total += len(analysis.endpoints)

        # Aggregate secret finding (lead, never auto-confirmed).
        all_analyses = self.ctx.state.get_js_analyses(self.ctx.scan_id)
        all_secrets: list[SecretLead] = []
        seen: set[str] = set()
        for a in all_analyses:
            for s in a.secrets:
                if s.value_hash not in seen:
                    seen.add(s.value_hash)
                    all_secrets.append(s)
        if all_secrets:
            f = Finding(
                title=f"{len(all_secrets)} potential secret(s) exposed in client-side JavaScript",
                category="secret_lead",
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                status=FindingStatus.LEAD,
                asset=self.ctx.target_host,
                endpoint=self.ctx.target_url,
                description=(
                    "Pattern/entropy-based detection found candidate credentials or tokens in "
                    "downloaded JavaScript. These are UNVALIDATED leads: they may be test "
                    "fixtures, public keys, or revoked values. Validate each before reporting."
                ),
                technical_details="\n".join(
                    f"- [{s.kind}] {s.value_redacted} (line {s.line}, {s.tool.value}) in {s.file_url or s.local_path}"
                    for s in all_secrets[:40]
                ),
                repro_steps=[
                    "Open the referenced JavaScript file(s) at the listed lines.",
                    "Compare the redacted value pattern against known service key formats.",
                    "If plausible, validate against the service in a controlled way (authorization required).",
                ],
                impact="If real, exposed credentials allow unauthorized access to the associated service.",
                remediation="Rotate any real exposed secrets; move secrets server-side; add secret scanning to CI.",
                source_tool=SourceTool.BUILT_IN,
            )
            f = assess(f)
            self.ctx.evidence.note(
                "secret-leads",
                "\n".join(f"{s.kind}: {s.value_redacted} ({s.file_url}:{s.line})" for s in all_secrets[:60]),
                finding=f,
            )
            self.ctx.state.upsert_finding(self.ctx.scan_id, f)

        # Aggregate vulnerable dependency finding.
        if retire_deps:
            vuln_deps = [d for d in retire_deps if d.vulnerable]
            if vuln_deps:
                f = Finding(
                    title=f"{len(vuln_deps)} vulnerable JavaScript dependency lead(s)",
                    category="vulnerable_dependency",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.LEAD,
                    asset=self.ctx.target_host,
                    description="Dependency versions matched against advisory data (retire.js).",
                    technical_details="\n".join(
                        f"- {d.name}@{d.version}: {', '.join(d.cve[:5])}" for d in vuln_deps[:30]
                    ),
                    repro_steps=["Verify the dependency version in the referenced JS file.",
                                 "Check the listed CVE identifiers against the deployed usage."],
                    impact="Known vulnerabilities in client-side libraries may enable XSS or data exposure depending on usage.",
                    remediation="Upgrade dependencies to patched versions.",
                    source_tool=SourceTool.RETIRE,
                )
                f = assess(f)
                self.ctx.state.upsert_finding(self.ctx.scan_id, f)

        # Aggregate artifacts + JS markdown report (spec layout).
        try:
            self._write_js_artifacts(all_analyses, gitleaks_leads, retire_deps)
        except Exception as exc:  # noqa: BLE001 - artifact writing must not fail the engine
            self.log.warning("js artifact writing failed: %s", exc)

        self.note(f"static analysis complete: {analyzed} files, {endpoint_total} endpoint refs, {secret_total} secret leads")
        return {"js_analyzed": analyzed, "js_endpoint_refs": endpoint_total, "secret_leads": secret_total}

    def _write_js_artifacts(self, analyses: list, gitleaks_leads: list, retire_deps: list) -> None:
        """Write javascript/{endpoints,parameters,secrets_candidates,dependencies,
        source_sinks}.json + javascript_report.md (spec-mandated layout)."""
        import json as _json

        root = self.ctx.evidence.js_root()

        endpoints: dict[str, list[str]] = {}
        parameters: dict[str, list[str]] = {}
        secrets: list[dict] = []
        deps: list[dict] = []
        sinks: list[dict] = []
        for a in analyses:
            for e in a.endpoints:
                endpoints.setdefault(e, []).append(a.js_url)
            for p in a.params:
                parameters.setdefault(p, []).append(a.js_url)
            for s in a.secrets:
                secrets.append(s.model_dump())
            for d in a.dependencies:
                entry = d.model_dump()
                entry["file"] = a.js_url
                deps.append(entry)
            for ss in a.source_sink:
                entry = ss.model_dump()
                entry["file"] = a.js_url
                sinks.append(entry)

        (root / "endpoints.json").write_text(
            _json.dumps(endpoints, indent=1), encoding="utf-8")
        (root / "parameters.json").write_text(
            _json.dumps(parameters, indent=1), encoding="utf-8")
        (root / "secrets_candidates.json").write_text(
            _json.dumps(secrets, indent=1, default=str), encoding="utf-8")
        (root / "dependencies.json").write_text(
            _json.dumps(deps, indent=1, default=str), encoding="utf-8")
        (root / "source_sinks.json").write_text(
            _json.dumps(sinks, indent=1, default=str), encoding="utf-8")

        # Markdown report
        lines = [
            "# JavaScript Intelligence Report",
            "",
            f"**Target:** {self.ctx.target_url}  ",
            f"**Files analyzed:** {len(analyses)}  ",
            f"**Unique endpoints extracted:** {len(endpoints)}  ",
            f"**Parameters extracted:** {len(parameters)}  ",
            f"**Secret candidates (UNVALIDATED):** {len(secrets)}  ",
            f"**Dependencies identified:** {len(deps)}  ",
            f"**Source/sink leads:** {len(sinks)}",
            "",
            "> Secret candidates are pattern/entropy-based leads. They are NOT confirmed",
            "> credentials - validate each against the service before reporting.",
            "",
            "## Endpoints by file",
            "",
        ]
        for a in analyses[:50]:
            lines.append(f"### {a.js_url}")
            lines.append(f"- endpoints: {len(a.endpoints)} | params: {len(a.params)} | "
                         f"secrets: {len(a.secrets)} | deps: {len(a.dependencies)} | "
                         f"confidence: {a.confidence.value}")
            if a.endpoints:
                lines.append("")
                lines.append("```")
                for e in a.endpoints[:40]:
                    lines.append(e)
                lines.append("```")
            if a.secrets:
                lines.append("")
                lines.append("**Secret candidates (redacted):**")
                for s in a.secrets[:15]:
                    lines.append(f"- [{s.kind}] {s.value_redacted} (line {s.line}, tool: {s.tool.value})")
            lines.append("")
        vuln_deps = [d for d in deps if isinstance(d, dict) and d.get("vulnerable")]
        if vuln_deps:
            lines.append("## Vulnerable dependencies (advisory-matched)")
            lines.append("")
            for d in vuln_deps[:30]:
                lines.append(f"- {d.get('name')}@{d.get('version')}: {', '.join(d.get('cve', [])[:5])}")
            lines.append("")
        lines += [
            "## Method & limitations",
            "",
            "- Static analysis: built-in extractors + jsluice + gitleaks + retire.js (merged, deduped by hash).",
            "- Extraction is regex/tree-sitter based: minified/obfuscated code may reduce recall.",
            "- Source/sink observations are heuristic leads within a proximity window - not taint-proven.",
            "- No code from the target is executed; analysis is static + browser-observed network only.",
            "",
        ]
        (root / "javascript_report.md").write_text("\n".join(lines), encoding="utf-8")

    async def _gitleaks_scan(self, files: list[JSFileRecord]) -> list[SecretLead]:
        if not files:
            return []
        js_dir = str(self.ctx.evidence.js_dir())
        report_path = str(self.ctx.evidence.scan_dir / "evidence" / "gitleaks-report.json")
        cmd, result = await self.run_tool(
            "gitleaks",
            base=["detect"],
            options={
                "source": js_dir,
                "report_format": "json",
                "report_path": report_path,
                "no_banner": True,
            },
            # gitleaks exits 1 when leaks are found - that is a working scan.
            ok_returncodes=(0, 1),
        )
        if result is None:
            return []
        report = Path(report_path)
        text = report.read_text(encoding="utf-8") if report.exists() else result.stdout
        leads = rn.parse_gitleaks_json(text)
        if leads:
            self.note(f"gitleaks flagged {len(leads)} secret candidate(s) (leads)")
        return leads

    async def _retire_scan(self, files: list[JSFileRecord]) -> list[Any]:
        if not files:
            return []
        js_dir = str(self.ctx.evidence.js_dir())
        cmd, result = await self.run_tool(
            "retire",
            base=[],
            options={"path": js_dir, "output_format": "json"},
        )
        if result is None or not result.stdout.strip():
            return []
        deps = rn.parse_retire_json(result.stdout)
        if deps:
            self.note(f"retire.js identified {len(deps)} dependency/dependencies")
        return deps

    async def _jsluice_scan(self, files: list[JSFileRecord]) -> dict[str, dict[str, Any]]:
        """Run jsluice urls/secrets per file (JSON lines output by default).

        Returns {local_path: {"endpoints": [...], "secrets": [SecretLead], "tools": [...]}}.
        """
        out: dict[str, dict[str, Any]] = {}
        if not files:
            return out

        # Single availability check up front (avoids one skip-note per file).
        skip_tools = set(getattr(self.ctx.config, "skip_tools", None) or [])
        if "jsluice" in skip_tools or not self.ctx.tools.is_available("jsluice"):
            reason = "disabled by config (skip_tools)" if "jsluice" in skip_tools else "not installed"
            if self.ctx.ui is not None:
                self.ctx.ui.tool_skipped("jsluice", reason)
            return out

        for rec in files:
            local = self.ctx.evidence.scan_dir / rec.local_path if rec.local_path else None
            if local is None or not local.exists():
                continue
            entry: dict[str, Any] = {"endpoints": [], "secrets": [], "tools": []}
            for sub in ("extract_urls", "extract_secrets"):
                cmd, result = await self.run_tool(
                    "jsluice", subcommand=sub, base=[str(local)],
                )
                if result is None or not result.stdout:
                    continue
                if SourceTool.JSLUICE not in entry["tools"]:
                    entry["tools"].append(SourceTool.JSLUICE)
                if sub == "extract_urls":
                    entry["endpoints"].extend(self._parse_jsluice_urls(result.stdout))
                else:
                    entry["secrets"].extend(
                        self._parse_jsluice_secrets(
                            result.stdout, js_url=rec.url, local_path=rec.local_path))
            out[rec.local_path] = entry
        return out

    @staticmethod
    def _parse_jsluice_urls(stdout: str) -> list[str]:
        """jsluice urls mode: JSON lines {"url": ..., "method": ..., ...}."""
        items: list[str] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict):
                url = obj.get("url") or obj.get("value")
                if url:
                    items.append(str(url))
        return items

    @staticmethod
    def _parse_jsluice_secrets(stdout: str, *, js_url: str = "",
                               local_path: str = "") -> list[SecretLead]:
        """jsluice secrets mode: JSON lines {"kind": ..., "data": {"key": ...}, ...}."""
        from zeroxdate.engines.js_extract import _redact
        from zeroxdate.models import sha256_text

        kind_map = {
            "awsaccesskey": "aws",
            "awssecret": "aws",
            "genericapi": "api_key",
            "privatekey": "private_key",
            "jwt": "jwt",
        }
        leads: list[SecretLead] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            kind_raw = str(obj.get("kind") or "secret")
            data = obj.get("data") or {}
            value = ""
            if isinstance(data, dict):
                value = str(data.get("key") or data.get("value") or data.get("secret") or "")
            if not value:
                continue
            leads.append(SecretLead(
                kind=kind_map.get(kind_raw.lower().replace("_", ""), kind_raw.lower()),
                file_url=js_url or str(obj.get("filename") or ""),
                local_path=local_path,
                line=0,
                value_hash=sha256_text(value),
                value_redacted=_redact(value),
                confidence=Confidence.LOW,  # pattern-based: validate before reporting
                tool=SourceTool.JSLUICE,
                context=f"jsluice kind={kind_raw} severity={obj.get('severity', '?')}",
            ))
        return leads

    # -- dynamic analysis -----------------------------------------------------------------

    async def analyze_dynamic(self) -> dict[str, int]:
        api_calls: list[dict[str, str]] = self.ctx.results.get("browser_api_calls", [])
        static_endpoints: set[str] = set()
        for a in self.ctx.state.get_js_analyses(self.ctx.scan_id):
            static_endpoints.update(normalize_url(e) for e in a.endpoints if e.startswith("http"))

        browser_only = []
        for call in api_calls:
            nu = normalize_url(call["url"])
            if nu not in static_endpoints:
                browser_only.append({"url": call["url"], "method": call.get("method", "GET")})
        self.ctx.results["js_dynamic_endpoints"] = browser_only
        self.note(f"dynamic/static comparison: {len(browser_only)} browser-only API endpoints, "
                  f"{len(api_calls)} total API calls observed")
        return {"browser_only_endpoints": len(browser_only), "api_calls_observed": len(api_calls)}