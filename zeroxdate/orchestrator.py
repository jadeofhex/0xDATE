"""0xDATE orchestrator: the main scan pipeline.

Flow per target:
  1. validate target + build scope
  2. create/restore scan state (resume support)
  3. build shared services (executor, scoped HTTP client, tool manager,
     adaptive config, evidence manager)
  4. run engines in dependency order (web -> js -> endpoint -> api)
  5. correlate results after each engine
  6. enforce stop conditions (duration, request budget, cancellation)
  7. persist final state + generate reports

SIGINT/SIGTERM set the stop event: engines finish the current task, state is
marked INTERRUPTED, and the scan can be resumed with --resume SCAN_ID.
"""

from __future__ import annotations

import asyncio
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from zeroxdate.config import RESULTS_DIR, ScanConfig
from zeroxdate.core.adaptive_config import AdaptiveConfig, Limits
from zeroxdate.core.correlation import CorrelationEngine
from zeroxdate.core.evidence_manager import EvidenceManager
from zeroxdate.core.executor import ToolExecutor
from zeroxdate.core.fingerprint import Fingerprinter
from zeroxdate.core.http_client import AsyncRateLimiter, ScopedHTTPClient
from zeroxdate.core.risk_engine import assess
from zeroxdate.core.scope_manager import ScopeManager
from zeroxdate.core.scheduler import ScanPolicy, ScanScheduler
from zeroxdate.core.state_manager import ScanStats, StateManager, new_scan_id
from zeroxdate.core.target_validator import validate_target
from zeroxdate.core.tool_manager import ToolManager
from zeroxdate.core.tool_registry import ToolRegistry
from zeroxdate.engines.api_engine import APIEngine
from zeroxdate.engines.base import EngineContext, EngineResult
from zeroxdate.engines.endpoint_engine import EndpointEngine
from zeroxdate.engines.js_engine import JSEngine
from zeroxdate.engines.web_engine import WebEngine
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    EngineName,
    ScanStatus,
    TechFingerprint,
    TestingProfile,
)

log = get_logger("orchestrator")

ENGINE_CLASSES = {
    EngineName.WEB: WebEngine,
    EngineName.JS: JSEngine,
    EngineName.ENDPOINT: EndpointEngine,
    EngineName.API: APIEngine,
}


@dataclass
class ScanOutcome:
    scan_id: str
    target: str
    status: ScanStatus
    stats: ScanStats
    engine_results: dict[str, EngineResult] = field(default_factory=dict)
    report_dir: str = ""
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class Orchestrator:
    def __init__(
        self,
        config: ScanConfig,
        *,
        state: Optional[StateManager] = None,
        dashboard: Optional[Any] = None,
        generate_reports: bool = True,
        ui: Optional[Any] = None,  # ConsoleUI for live terminal output
    ):
        self.config = config
        self.state = state or StateManager()
        self.dashboard = dashboard
        self.generate_reports = generate_reports
        self.ui = ui
        self._stop_event = asyncio.Event()
        self._last_request_sync = 0
        self._current_scan_id = ""
        # Live finding observer: print leads/confirmed the moment they appear.
        if ui is not None:
            self.state.on_finding = ui.finding

    # -- public API ------------------------------------------------------------------

    async def run_target(self, target: str, *, resume_scan_id: Optional[str] = None) -> ScanOutcome:
        scan_id = resume_scan_id or new_scan_id()
        self._current_scan_id = scan_id

        if resume_scan_id:
            existing = self.state.get_scan(resume_scan_id)
            if existing is None:
                return ScanOutcome(
                    scan_id=resume_scan_id, target=target, status=ScanStatus.FAILED,
                    stats=ScanStats(), errors=[f"unknown scan id: {resume_scan_id}"],
                )
            target = existing.get("target") or target
            # Resume is an explicit operator action: allow the validator to pass
            # private targets (the original scan already passed), but scope rules
            # from the current config still apply and are enforced downstream.
            validation = validate_target(target, allow_private=True)
            if not validation.ok:
                return ScanOutcome(
                    scan_id=resume_scan_id, target=target, status=ScanStatus.FAILED,
                    stats=ScanStats(), errors=validation.errors,
                )
            self.state.set_scan_status(scan_id, ScanStatus.RUNNING)
        else:
            validation = validate_target(target, allow_private=self._target_allows_private(target))
            if not validation.ok:
                return ScanOutcome(
                    scan_id=scan_id, target=target, status=ScanStatus.FAILED,
                    stats=ScanStats(), errors=validation.errors,
                )
            self.state.create_scan(target, self.config.profile, self.config.to_dict(), scan_id)

        self.state.add_event(scan_id, f"scan started: target={target} profile={self.config.profile.value}")
        log.info("scan %s: target=%s profile=%s", scan_id, target, self.config.profile.value)

        scope = ScopeManager.from_target(
            validation.url,
            extra_in=self.config.scope_in,
            extra_out=self.config.scope_out,
            allow_private=validation.is_private,
        )
        self.state.add_event(scan_id, f"scope: {scope.describe()}")
        if self.dashboard:
            self.dashboard.scan_started(scan_id, target, self.config.profile.value, scope.describe())

        scan_dir = Path(self.config.output_dir) / scan_id
        scan_dir.mkdir(parents=True, exist_ok=True)

        rate_limiter = AsyncRateLimiter(self.config.rate_limit)
        http = ScopedHTTPClient(
            scope,
            rate_limiter=rate_limiter,
            timeout_s=self.config.request_timeout,
            max_requests=self.config.max_requests,
            concurrency=self.config.concurrency,
        )

        # Live tool visibility callbacks (terminal UI).
        def _tool_start(payload: Any) -> None:
            if self.ui is not None and isinstance(payload, tuple) and len(payload) == 2:
                tool, args = payload
                self.ui.tool_start(tool, [str(a) for a in args])

        def _tool_done(result: Any) -> None:
            if self.ui is not None:
                detail = ""
                if not getattr(result, "ok", False):
                    detail = getattr(result, "error", "") or ""
                else:
                    out_lines = (getattr(result, "stdout", "") or "").count("\n")
                    detail = f"{out_lines} lines output" if out_lines else ""
                self.ui.tool_done(
                    getattr(result, "tool", "?"),
                    bool(getattr(result, "ok", False)),
                    float(getattr(result, "duration_s", 0.0) or 0.0),
                    detail,
                    getattr(result, "returncode", None),
                )

        executor = ToolExecutor(
            concurrency=max(2, self.config.concurrency // 2),
            default_timeout_s=self.config.tool_timeout,
            scan_dir=scan_dir,
            on_start=_tool_start,
            on_execution=_tool_done,
        )
        registry = ToolRegistry()
        tools = ToolManager(registry)
        adaptive = AdaptiveConfig(
            registry=registry,
            manager=tools,
            profile=self.config.profile,
            limits=Limits(
                max_concurrency=max(2, self.config.concurrency),
                rate_limit=self.config.rate_limit,
                tool_timeout_s=self.config.tool_timeout,
                request_timeout_s=self.config.request_timeout,
            ),
        )
        evidence = EvidenceManager(scan_dir, self.state, scan_id)

        policy = ScanPolicy(
            max_duration_s=self.config.max_duration_s,
            max_requests=self.config.max_requests,
        )
        scheduler = ScanScheduler(policy, self.state, scan_id, stop_event=self._stop_event)
        self._install_signal_handlers()

        engine_results: dict[str, EngineResult] = {}
        errors: list[str] = list(validation.warnings)
        ctx = EngineContext(
            scan_id=scan_id,
            config=self.config,
            scope=scope,
            state=self.state,
            executor=executor,
            http=http,
            tools=tools,
            adaptive=adaptive,
            evidence=evidence,
            profile=self.config.profile,
            target_url=validation.url,
            target_host=validation.host,
            stop_event=self._stop_event,
            resume=bool(resume_scan_id),
            ui=self.ui,
        )
        # Raw-mode notice at scan start (the monarch banner itself is printed
        # once by the CLI entry point, not per scan).
        if self.ui is not None:
            self.ui.info(f"scan {scan_id} · target {validation.url} · profile RAW "
                         f"(all non-destructive checks) · scope: {scope.describe()}")
            for w in validation.warnings:
                self.ui.warn(w)
            self.ui.blank()

        status = ScanStatus.COMPLETED
        try:
            order = scheduler.engine_order(self.config.engines, self.config.profile)
            for engine_name in order:
                cont, reason = scheduler.should_continue(http.request_count)
                if not cont:
                    scheduler.record_stop(reason)
                    status = ScanStatus.INTERRUPTED
                    break
                engine_cls = ENGINE_CLASSES[engine_name]
                engine = engine_cls(ctx)
                if self.dashboard:
                    self.dashboard.engine_started(engine_name.value)
                if self.ui is not None:
                    self.ui.engine(engine_name.value, "start")
                try:
                    result = await engine.run()
                except Exception as exc:  # noqa: BLE001 - one engine crash must not kill the scan
                    log.exception("engine %s crashed", engine_name.value)
                    result = EngineResult(engine=engine_name.value,
                                          errors=[f"engine crashed: {type(exc).__name__}: {exc}"])
                    errors.append(f"{engine_name.value}: {exc}")
                engine_results[engine_name.value] = result
                if self.dashboard:
                    self.dashboard.engine_finished(engine_name.value, result)
                if self.ui is not None:
                    ok_n, fail_n = len(result.tasks_ok), len(result.tasks_failed)
                    self.ui.engine(engine_name.value,
                                   "done" if not fail_n else "failed",
                                   f"{ok_n} tasks ok, {fail_n} failed")
                # Correlate after every engine.
                try:
                    CorrelationEngine(self.state).run(
                        scan_id,
                        hosts=[validation.host],
                    )
                except Exception as exc:  # noqa: BLE001
                    log.warning("correlation failed after %s: %s", engine_name.value, exc)
                self._sync_request_stats(scan_id, http)

            # -- Post-engine intelligence stages (spec stages 16-19) ----------
            if not self._stop_event.is_set():
                try:
                    await self._post_engine_stages(scan_id, validation, scope, http)
                except Exception as exc:  # noqa: BLE001 - intel stages must not kill the scan
                    log.warning("post-engine stages failed: %s", exc, exc_info=True)
                    errors.append(f"post-engines: {exc}")

            if self._stop_event.is_set() and status == ScanStatus.COMPLETED:
                status = ScanStatus.INTERRUPTED
        finally:
            self._sync_request_stats(scan_id, http, force=True)
            await http.close()
            self.state.set_scan_status(scan_id, status)
            self.state.add_event(scan_id, f"scan finished: status={status.value}")

        # Final correlation pass + risk assessment sweep.
        try:
            CorrelationEngine(self.state).run(scan_id, hosts=[validation.host])
        except Exception as exc:  # noqa: BLE001
            log.warning("final correlation failed: %s", exc)

        findings = self.state.get_findings(scan_id)
        for f in findings:
            if f.status.value == "confirmed":
                assess(f)
                self.state.upsert_finding(scan_id, f)

        stats = self.state.stats(scan_id)
        report_dir = ""
        if self.generate_reports:
            try:
                from zeroxdate.reporting.generator import ReportGenerator

                gen = ReportGenerator(self.state, scan_id, scan_dir)
                report_dir = str(gen.generate_all())
            except Exception as exc:  # noqa: BLE001 - reporting must not mask scan results
                log.exception("report generation failed")
                errors.append(f"reporting: {exc}")

        if self.dashboard:
            self.dashboard.scan_finished(scan_id, status, stats)

        return ScanOutcome(
            scan_id=scan_id,
            target=target,
            status=status,
            stats=stats,
            engine_results=engine_results,
            report_dir=report_dir,
            errors=errors,
        )

    async def run(self, *, resume_scan_id: Optional[str] = None) -> list[ScanOutcome]:
        """Run all configured targets (sequentially; each gets its own scan id)."""
        outcomes: list[ScanOutcome] = []
        if resume_scan_id:
            outcomes.append(await self.run_target("", resume_scan_id=resume_scan_id))
            return outcomes
        for target in self.config.targets:
            outcomes.append(await self.run_target(target))
        return outcomes

    # -- post-engine intelligence stages ---------------------------------------------

    async def _post_engine_stages(self, scan_id: str, validation, scope, http) -> None:
        """Stages 16-19: access-control analysis, CVE/exploit intelligence,
        operator-configured port knocking, attack-surface mapping."""
        from zeroxdate.core.access_control import AccessControlAnalyzer
        from zeroxdate.core.attack_surface import AttackSurfaceAnalyzer
        from zeroxdate.core.exploit_intel import ExploitIntel
        from zeroxdate.core.port_knocking import KnockSequence, PortKnockingAssessor

        # 1) Access-control / HTTP behavior analysis (403 investigation leads).
        try:
            # v0.3 RAW mode: documented non-destructive variations always run.
            ac = AccessControlAnalyzer(self.state, http, active=True)
            observations, ac_findings = await ac.analyze(
                scan_id, validation.url, scope_check=scope.check_url,
            )
            for f in ac_findings:
                assess(f)
                self.state.upsert_finding(scan_id, f)
            summary = {
                "protected_endpoints_analyzed": len(observations),
                "js_referenced_403": sum(1 for o in observations if o.js_referenced),
                "edge_block_suspected": sum(1 for o in observations if o.edge_block_suspected),
                "variations_tested": sum(len(o.variation_results) for o in observations),
                "findings": len(ac_findings),
            }
            self.state.set_checkpoint(scan_id, "analysis", "access_control", summary)
            self.state.add_event(scan_id, f"access-control analysis: {summary}", "info")
        except Exception as exc:  # noqa: BLE001
            log.warning("access-control analysis failed: %s", exc)

        # 2) CVE / exploit intelligence (public advisory APIs; never executes code).
        try:
            intel = ExploitIntel(offline=bool(getattr(self.config, "offline", False)))
            # Gather JS dependencies from analyses.
            deps = []
            seen_dep: set[str] = set()
            for a in self.state.get_js_analyses(scan_id):
                for d in a.dependencies:
                    key = f"{d.name}@{d.version}"
                    if key not in seen_dep:
                        seen_dep.add(key)
                        deps.append(d)
            fp_checkpoint = self.state.get_checkpoint(scan_id, "web", "fingerprint")
            fingerprint = TechFingerprint(**fp_checkpoint) if isinstance(fp_checkpoint, dict) else None
            matches = await intel.match_target(fingerprint, deps)
            self.state.set_checkpoint(
                scan_id, "intel", "advisories", [m.to_dict() for m in matches])
            for note in intel.notes:
                self.state.add_event(scan_id, f"intel: {note}", "info")
            # Version-matched advisories become LEAD findings (human confirms).
            lead_count = 0
            for m in matches:
                if m.applicability == "version-match" and lead_count < 20:
                    f = Finding(
                        title=f"{m.id}: {m.summary[:100] or m.package}",
                        category="cve_intelligence",
                        severity=_severity_from_intel(m.severity),
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.LEAD,
                        asset=validation.host,
                        description=(
                            f"Public advisory ({m.source}) matches dependency {m.package}"
                            f"@{m.matched_version}. Version match per advisory data; "
                            "applicability on THIS target requires human confirmation. "
                            "0xDATE never executes PoC/exploit code."
                        ),
                        technical_details=(
                            f"affected: {m.affected_versions}; fixed in: {m.fixed_in}; "
                            f"aliases: {', '.join(m.aliases[:5])}; "
                            f"public exploit refs: {len(m.poc_references)}"
                        ),
                        repro_steps=[
                            "Verify the deployed version against the advisory's affected range.",
                            "Review references (read-only); do NOT run PoC code against the target.",
                            "Use listed nuclei detection templates (reviewed, read-only) if available.",
                        ],
                        references=m.references[:15],
                        impact="Depends on the specific vulnerability and its usage in the target.",
                        remediation=f"Upgrade {m.package}" + (f" to {m.fixed_in}." if m.fixed_in else "."),
                        source_tool=SourceTool.BUILT_IN,
                        validator_notes=(
                            "Safe verification guidance: " + m.safe_verification_guidance
                        ),
                    )
                    assess(f)
                    self.state.upsert_finding(scan_id, f)
                    lead_count += 1
            self.state.add_event(
                scan_id,
                f"exploit intelligence: {len(matches)} advisory matches, {lead_count} lead findings",
                "info",
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("exploit intelligence failed: %s", exc)

        # 3) Port knocking (operator-configured sequences ONLY; never guessed).
        knocking = getattr(self.config, "port_knocking", None) or []
        if knocking:
            try:
                pk = PortKnockingAssessor(scope)
                for seq_cfg in knocking:
                    if not isinstance(seq_cfg, dict):
                        continue
                    seq = KnockSequence.from_config(seq_cfg)
                    if not seq.sequence or not seq.host:
                        continue
                    try:
                        scope.check_url(f"http://{seq.host}/")
                    except Exception:  # noqa: BLE001
                        self.state.add_event(
                            scan_id, f"port-knocking: '{seq.name}' host out of scope - skipped",
                            "warning")
                        continue
                    result = await pk.run_sequence(seq)
                    finding = pk.build_finding(result, scan_id)
                    self.state.upsert_finding(scan_id, finding)
                    self.state.set_checkpoint(
                        scan_id, "analysis", f"port_knock_{seq.name}",
                        {"pre": result.pre_state, "post": result.post_state,
                         "steps": result.steps_executed, "error": result.error,
                         "duration_s": result.duration_s})
                    self.state.add_event(
                        scan_id,
                        f"port-knocking '{seq.name}': opened={result.service_opened}",
                        "info",
                    )
            except Exception as exc:  # noqa: BLE001
                self.state.add_event(scan_id, f"port-knocking failed: {exc}", "warning")

        # 4) Attack-surface map.
        try:
            surface = AttackSurfaceAnalyzer(self.state, scan_id).build()
            self.state.set_checkpoint(scan_id, "analysis", "attack_surface", surface.to_dict())
        except Exception as exc:  # noqa: BLE001
            log.warning("attack-surface build failed: %s", exc)

    # -- internals ---------------------------------------------------------------------

    def _target_allows_private(self, target: str) -> bool:
        """Private targets allowed only via explicit scope rule or config flag."""
        return any("127." in s or "localhost" in s.lower() or s.startswith(("10.", "192.168.", "172."))
                   for s in self.config.scope_in) or getattr(self.config, "allow_private_targets", False)

    def _sync_request_stats(self, scan_id: str, http: ScopedHTTPClient, force: bool = False) -> None:
        delta = http.request_count - self._last_request_sync
        if delta > 0 and (force or delta >= 25):
            self.state.add_requests(scan_id, delta)
            self._last_request_sync = http.request_count

    def _install_signal_handlers(self) -> None:
        """SIGINT/SIGTERM -> stop event (graceful, resumable interruption)."""
        loop = asyncio.get_running_loop()

        def _handler() -> None:
            if not self._stop_event.is_set():
                log.warning("interrupt received - finishing current task, then stopping (resumable)")
                if self._current_scan_id:
                    self.state.add_event(self._current_scan_id, "user interrupt received", "warning")
                self._stop_event.set()
                if self.dashboard:
                    self.dashboard.stopping()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, _handler)
            except (NotImplementedError, RuntimeError, ValueError):
                pass  # non-unix or nested loop: skip graceful handling

    def stop(self) -> None:
        self._stop_event.set()


def _severity_from_intel(sev: str):
    """Map an advisory severity string to the 0xDATE Severity enum."""
    from zeroxdate.models import Severity

    s = (sev or "").lower()
    if "critical" in s:
        return Severity.CRITICAL
    if "high" in s:
        return Severity.HIGH
    if "medium" in s or s.startswith("moderate"):
        return Severity.MEDIUM
    if "low" in s:
        return Severity.LOW
    return Severity.INFO