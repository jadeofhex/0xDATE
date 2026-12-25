"""0xDATE command-line interface.

Primary interface (simple by design):

    0xDATE https://example.com            # run the full assessment
    0xDATE https://example.com -o ./results
    0xDATE https://example.com -p authorized-active
    0xDATE https://example.com -v

Visible flags: the URL (mandatory), -o/--output, -p/--profile, -v/--verbose,
--help. Advanced options exist but are hidden from the primary help (they are
for pipelines and power users; everything has a sane automatic default).

Administrative commands are routed as subcommands:

    0xDATE setup | doctor | tools | report | scans

Routing rule: if the first non-option token is a known admin command, dispatch
to the admin app; otherwise treat the whole invocation as an assessment run.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from zeroxdate import __version__
from zeroxdate.config import (
    CONFIGS_DIR,
    DATA_DIR,
    LOGS_DIR,
    RESULTS_DIR,
    ScanConfig,
    build_scan_config,
    scan_config_from_dict,
)
from zeroxdate.logger import get_logger, setup_logging
from zeroxdate.version import AUTHOR

console = Console()
log = get_logger("cli")

ADMIN_COMMANDS = {"setup", "doctor", "tools", "report", "scans", "help"}

# ---------------------------------------------------------------------------
# Apps
# ---------------------------------------------------------------------------

admin_app = typer.Typer(
    name="0xDATE",
    help="0xDATE administrative commands (assessment: 0xDATE <url>).",
    no_args_is_help=True,
    add_completion=False,
)

import argparse

_SIMPLE_HELP = """\
0xDATE - raw web application security assessment  (monarch edition, by @jadeofhex)

usage: 0xDATE                     interactive mode: banner + target prompt
       0xDATE <url> [options]     direct assessment

arguments:
  url                    Target: https://URL, bare domain, or bare IP.

primary options:
  -o, --output DIR       Results directory (default: ./results)
  -v, --verbose          Detailed execution output (finding endpoints etc.)
  -h, --help             Show this help

0xDATE runs RAW by default: every non-destructive check is enabled and every
tool invocation + finding (LEAD / CONFIRMED) prints to the terminal live.
Destructive operations are never automated (permanent rule).

examples:
  0xDATE                                # interactive: banner -> target prompt
  0xDATE 127.0.0.1:8080                 # bare IP/port
  0xDATE https://example.com -o ./results
  0xDATE example.com -v

admin commands: 0xDATE setup | doctor | tools | report | scans
advanced options (pipelines): 0xDATE <url> --help-advanced
"""


def _build_assessment_parser() -> argparse.ArgumentParser:
    """argparse parser for the primary interface (stdlib only; typer 0.29 has no click)."""
    parser = argparse.ArgumentParser(prog="0xDATE", add_help=False)
    parser.add_argument("url", nargs="?", default=None)
    parser.add_argument("-o", "--output", default=None)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-h", "--help", action="store_true", dest="show_help")
    # Deprecated (v0.3 raw-only): accepted for backward compatibility, ignored.
    parser.add_argument("-p", "--profile", default=None, help=argparse.SUPPRESS)
    # -- hidden advanced options ----------------------------------------------
    parser.add_argument("--help-advanced", action="store_true", dest="show_advanced_help")
    parser.add_argument("--targets-file", default=None)
    parser.add_argument("--config", dest="config_file", default=None)
    parser.add_argument("--concurrency", type=int, default=None)
    parser.add_argument("--rate-limit", type=float, default=None)
    parser.add_argument("--scope-in", action="append", default=None)
    parser.add_argument("--scope-out", action="append", default=None)
    parser.add_argument("--max-duration", type=float, default=None)
    parser.add_argument("--max-requests", type=int, default=None)
    parser.add_argument("--engines", default=None)
    parser.add_argument("--resume", default=None)
    parser.add_argument("--no-report", action="store_true", default=False)
    parser.add_argument("--postman-collection", default=None)
    parser.add_argument("--postman-environment", default=None)
    parser.add_argument("--burp-report", default=None)
    parser.add_argument("--zap", action="store_true", default=False)
    parser.add_argument("--zap-report", default=None)
    parser.add_argument("--sbom-dir", default=None)
    parser.add_argument("--port-scan", action="store_true", default=False)
    parser.add_argument("--allow-write-probes", action="store_true", default=False)
    parser.add_argument("--allow-private-target", action="store_true", default=False)
    parser.add_argument("-q", "--quiet", action="store_true", default=False)
    parser.add_argument("--debug", action="store_true", default=False)
    return parser


def _print_advanced_help() -> None:
    print(_SIMPLE_HELP)
    print("advanced options (also settable via --config YAML):")
    print("  --targets-file F     one target per line")
    print("  --config F           YAML configuration file")
    print("  --concurrency N      max concurrent requests/tools")
    print("  --rate-limit R       global requests/second cap")
    print("  --scope-in R ...     extra in-scope rules (repeatable)")
    print("  --scope-out R ...    out-of-scope rules (always win)")
    print("  --max-duration S     wall-clock cap seconds (0=unlimited)")
    print("  --max-requests N     global HTTP budget (0=unlimited)")
    print("  --engines LIST       comma list: js,endpoint,api,web")
    print("  --resume SCAN_ID     resume an interrupted scan")
    print("  --no-report          skip report generation")
    print("  --postman-collection F / --postman-environment F")
    print("  --burp-report F      Burp XML issue report import")
    print("  --zap / --zap-report F   ZAP headless quick scan / JSON report import")
    print("  --sbom-dir D         local dir for deep dependency scanning")
    print("  --port-scan          enable nmap/naabu TCP connect scan (opt-in)")
    print("  --allow-write-probes allow probes that could modify data (DANGEROUS;"
          " requires authorized-active)")
    print("  --allow-private-target  acknowledge private/loopback targets")
    print("  -q/--quiet, --debug  logging control")


def interactive_session(output_dir: Optional[str] = None) -> int:
    """Monarch-edition terminal CLI: banner -> target prompt -> assessment loop.

    Target input accepts https://URL, bare domain, or bare IP (with optional
    port). Runs RAW (all non-destructive checks) with live tool + finding
    output. Loops until the operator quits.
    """
    from zeroxdate.console_ui import ConsoleUI

    ui = ConsoleUI(quiet=False)
    ui.banner()
    print()
    while True:
        try:
            raw_target = input("  target> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            ui.info("bye.")
            return 0
        if not raw_target:
            ui.warn("empty input — enter https://url, domain, or IP (or 'q' to quit)")
            continue
        if raw_target.lower() in ("q", "quit", "exit"):
            ui.info("bye.")
            return 0

        # Normalize bare input: IPs (labs) default to http, domains to https.
        target = raw_target
        if "://" not in target:
            import ipaddress

            host_part = target.split("/")[0].split(":")[0]
            try:
                ipaddress.ip_address(host_part)
                target = "http://" + target
                ui.info(f"interpreting as {target} (bare IP defaults to http)")
            except ValueError:
                target = "https://" + target
                ui.info(f"interpreting as {target} (bare domain defaults to https)")

        cfg, targets = _resolve_options(
            [target], None, _parse_profile(None), None, output_dir, None,
            None, None, None, None, None, False,
        )
        if not targets:
            ui.error("could not parse target")
            continue

        try:
            exit_code = _run_scan(cfg, targets, quiet=False, verbose=False)
        except KeyboardInterrupt:
            ui.warn("interrupted — scan state saved; resume with: 0xDATE <url> --resume <SCAN_ID>")
            exit_code = 130
        ui.blank()
        ui.info(f"assessment finished (exit {exit_code}). Reports: results/<scan_id>/report/assessment.md")
        try:
            again = input("  run another assessment? [Y/n] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if again in ("n", "no", "q", "quit"):
            ui.info("bye.")
            return 0


def run_assessment(argv: list[str]) -> int:
    """Run the primary assessment interface. Returns an exit code."""
    parser = _build_assessment_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse errors exit 2
        return int(exc.code or 2)

    if args.show_advanced_help:
        _print_advanced_help()
        return 0
    if args.show_help:
        print(_SIMPLE_HELP)
        return 0

    # No target given: interactive terminal CLI when on a TTY, else usage.
    if not args.url and not args.resume:
        if sys.stdin.isatty():
            _setup_logging(args.verbose, args.quiet, args.debug)
            return interactive_session(output_dir=args.output)
        print(_SIMPLE_HELP)
        return 2

    if args.profile:
        console.print("[yellow]note:[/] the --profile flag is deprecated (v0.3 raw-only); "
                      "ignored.")

    _setup_logging(args.verbose, args.quiet, args.debug)
    prof = _parse_profile(args.profile)

    # Monarch banner once per direct invocation (interactive mode prints it
    # itself at session start).
    if not args.quiet:
        from zeroxdate.console_ui import ConsoleUI

        ConsoleUI(quiet=False).banner()
    cfg, targets = _resolve_options(
        [args.url] if args.url else None, args.targets_file, prof, args.config_file,
        args.output, args.concurrency, args.rate_limit, args.scope_in, args.scope_out,
        args.max_duration, args.max_requests, args.allow_private_target,
    )
    if args.engines:
        enabled = {e.strip() for e in args.engines.split(",") if e.strip()}
        cfg.engines.js = "js" in enabled
        cfg.engines.endpoint = "endpoint" in enabled
        cfg.engines.api = "api" in enabled
        cfg.engines.web = "web" in enabled
    if args.postman_collection:
        cfg.postman_collection = args.postman_collection
    if args.postman_environment:
        cfg.postman_environment = args.postman_environment
    if args.burp_report:
        cfg.burp_report = args.burp_report
    if args.zap or args.zap_report:
        cfg.zap_scan = True
    if args.zap_report:
        cfg.zap_report = args.zap_report
    if args.sbom_dir:
        cfg.sbom_dir = args.sbom_dir
    cfg.port_scan = args.port_scan or cfg.port_scan
    cfg.allow_write_probes = args.allow_write_probes or cfg.allow_write_probes
    if args.allow_write_probes and prof.value != "active":
        console.print("[yellow]WARN[/] --allow-write-probes requires the authorized-active "
                      "profile; write probes remain gated by the profile.[/]")

    if not targets and not args.resume:
        console.print("[red]no target specified[/]")
        return 2

    return _run_scan(cfg, targets, quiet=args.quiet, verbose=args.verbose,
                     resume_scan_id=args.resume, generate_reports=not args.no_report)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"0xDATE v{__version__} - by @{AUTHOR}")
        raise typer.Exit()


@admin_app.callback()
def admin_callback(
    version: bool = typer.Option(False, "--version", callback=_version_callback,
                                 is_eager=True, help="Show version and exit."),
) -> None:
    """0xDATE - advanced CLI web app security reconnaissance & assessment.

    Run an assessment with:  0xDATE <url> [-o DIR] [-p PROFILE] [-v]
    """


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _parse_profile(value: str):
    """v0.3: 0xDATE runs RAW only. Profile flags are accepted for backward
    compatibility but always resolve to the raw (full) mode."""
    from zeroxdate.models import TestingProfile

    v = (value or "").strip().lower()
    if v in ("safe", "passive"):
        console.print("[yellow]note:[/] 'safe' profile removed — 0xDATE runs RAW "
                      "(all non-destructive checks). Continuing in raw mode.")
    return TestingProfile.ACTIVE


def _resolve_options(
    targets: Optional[list[str]],
    targets_file: Optional[str],
    profile,
    config_file: Optional[str],
    output_dir: Optional[str],
    concurrency: Optional[int],
    rate_limit: Optional[float],
    scope_in: Optional[list[str]],
    scope_out: Optional[list[str]],
    max_duration: Optional[float],
    max_requests: Optional[int],
    allow_private: bool,
    extra_scan_overrides: Optional[dict] = None,
) -> tuple[ScanConfig, list[str]]:
    scan_overrides: dict = {
        "profile": profile,
        "output_dir": output_dir,
        "concurrency": concurrency,
        "rate_limit": rate_limit,
        "max_duration_s": max_duration,
        "max_requests": max_requests,
        "allow_private_targets": allow_private or None,
    }
    if scope_in:
        scan_overrides["scope_in"] = list(scope_in)
    if scope_out:
        scan_overrides["scope_out"] = list(scope_out)
    if extra_scan_overrides:
        scan_overrides.update({k: v for k, v in extra_scan_overrides.items() if v is not None})
    scan_overrides = {k: v for k, v in scan_overrides.items() if v is not None}

    cfg_dict = build_scan_config(config_file, {"scan": scan_overrides} if scan_overrides else {})
    cfg = scan_config_from_dict(cfg_dict)

    resolved_targets: list[str] = list(targets or [])
    if targets_file:
        p = Path(targets_file).expanduser()
        if not p.exists():
            console.print(f"[red]targets file not found: {p}[/]")
            raise typer.Exit(2)
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                resolved_targets.append(line)
    if not resolved_targets:
        resolved_targets = list(cfg.targets)
    cfg.targets = resolved_targets
    return cfg, resolved_targets


def _setup_logging(verbose: bool = False, quiet: bool = False, debug: bool = False) -> None:
    setup_logging(verbose=verbose, quiet=quiet, debug=debug)


async def _run_scan_async(
    cfg: ScanConfig,
    targets: list[str],
    *,
    resume_scan_id: Optional[str] = None,
    generate_reports: bool = True,
    quiet: bool = False,
    verbose: bool = False,
) -> int:
    from zeroxdate.console_ui import ConsoleUI
    from zeroxdate.core.state_manager import StateManager
    from zeroxdate.dashboard import ScanDashboard, dashboard_enabled
    from zeroxdate.orchestrator import Orchestrator

    state = StateManager()
    ui = ConsoleUI(quiet=quiet, verbose=verbose)
    dash = ScanDashboard(state, enabled=dashboard_enabled(quiet=quiet) and not ui.quiet)
    orchestrator = Orchestrator(
        cfg, state=state,
        dashboard=dash if dash.enabled else None,
        generate_reports=generate_reports,
        ui=ui,
    )
    outcomes = await orchestrator.run(resume_scan_id=resume_scan_id)

    exit_code = 0
    for outcome in outcomes:
        if outcome.status.value == "failed":
            exit_code = 1
        if quiet:
            continue
        console.print(f"\n[bold]scan {outcome.scan_id}[/] -> {outcome.status.value}")
        console.print(
            f"  endpoints: {outcome.stats.endpoints} | leads: {outcome.stats.leads} | "
            f"confirmed: {outcome.stats.confirmed} | requests: {outcome.stats.requests}"
        )
        if outcome.report_dir:
            md = Path(outcome.report_dir) / "assessment.md"
            html = Path(outcome.report_dir) / "report.html"
            console.print(f"  assessment: {md if md.exists() else html}")
            txts = sorted(p.name for p in Path(outcome.report_dir).glob("*.txt"))
            if txts:
                console.print(f"  sorted txt: {', '.join(txts)}")
        if outcome.errors:
            console.print("  [yellow]warnings/errors:[/]")
            for e in outcome.errors[:10]:
                console.print(f"    - {e}")
    state.close()
    return exit_code


def _run_scan(cfg: ScanConfig, targets: list[str], *, quiet: bool = False,
              verbose: bool = False,
              resume_scan_id: Optional[str] = None,
              generate_reports: bool = True) -> int:
    return asyncio.run(_run_scan_async(
        cfg, targets, quiet=quiet, verbose=verbose,
        resume_scan_id=resume_scan_id, generate_reports=generate_reports,
    ))


# ---------------------------------------------------------------------------
# Admin: setup
# ---------------------------------------------------------------------------


@admin_app.command()
def setup(
    tools: bool = typer.Option(False, "--tools", help="Also run scripts/install_tools.sh."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    debug: bool = typer.Option(False, "--debug"),
) -> None:
    """First-run environment setup: directories, dependency and database checks."""
    _setup_logging(verbose, quiet, debug)
    console.print("[bold cyan]0xDATE setup[/]")

    for d in (RESULTS_DIR, LOGS_DIR, DATA_DIR, CONFIGS_DIR):
        d.mkdir(parents=True, exist_ok=True)
    console.print("[green]OK[/] directories ready (results/, logs/, data/, configs/)")

    if sys.version_info < (3, 11):
        console.print(f"[red]FAIL[/] Python >= 3.11 required (found {sys.version.split()[0]})")
        raise typer.Exit(1)
    console.print(f"[green]OK[/] Python {sys.version.split()[0]}")

    missing = []
    for mod in ("pydantic", "typer", "rich", "httpx", "sqlalchemy", "yaml", "jinja2", "bs4", "lxml"):
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)
    if missing:
        console.print(f"[red]FAIL[/] missing python packages: {', '.join(missing)}")
        console.print("  fix: pip install -r requirements.txt")
        raise typer.Exit(1)
    console.print("[green]OK[/] core python dependencies importable")

    from zeroxdate.core.state_manager import StateManager

    state = StateManager()
    db_ok = state.integrity_check()
    console.print(f"[{'green' if db_ok else 'red'}]{'OK' if db_ok else 'FAIL'}[/] sqlite state database "
                  f"at {state.db_path}")
    state.close()
    if not db_ok:
        raise typer.Exit(1)

    from zeroxdate.core.tool_manager import ToolManager

    tm = ToolManager()
    available = sum(1 for t in tm.registry.tools.values() if tm.is_available(t.tool_id))
    console.print(f"[green]OK[/] {available}/{len(tm.registry.tools)} registered tools available "
                  "('0xDATE tools --check' for detail)")

    if tools:
        script = Path(__file__).resolve().parent.parent / "scripts" / "install_tools.sh"
        if script.exists():
            console.print("[cyan]running scripts/install_tools.sh...[/]")
            rc = subprocess.call(["bash", str(script)])
            if rc != 0:
                console.print(f"[yellow]tool installer exited with {rc}[/]")
        else:
            console.print("[yellow]scripts/install_tools.sh not found; skipping[/]")

    console.print("[bold green]setup complete[/]")


# ---------------------------------------------------------------------------
# Admin: doctor
# ---------------------------------------------------------------------------


@admin_app.command()
def doctor(
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    debug: bool = typer.Option(False, "--debug"),
) -> None:
    """Diagnose environment, tools, configuration and database problems."""
    _setup_logging(verbose, quiet, debug)
    console.print("[bold cyan]0xDATE doctor[/]\n")
    problems = 0

    py_ok = sys.version_info >= (3, 11)
    console.print(f"[{'green' if py_ok else 'red'}]{'OK' if py_ok else 'FAIL'}[/] Python "
                  f"{sys.version.split()[0]} ({'ok' if py_ok else 'need >= 3.11'})")
    problems += 0 if py_ok else 1

    deps_missing = []
    for mod in ("pydantic", "typer", "rich", "httpx", "sqlalchemy", "yaml", "jinja2",
                "bs4", "lxml", "psutil"):
        try:
            __import__(mod)
        except ImportError:
            deps_missing.append(mod)
    if deps_missing:
        console.print(f"[red]FAIL[/] missing dependencies: {', '.join(deps_missing)}")
        problems += 1
    else:
        console.print("[green]OK[/] python dependencies")

    try:
        import playwright  # noqa: F401

        console.print("[green]OK[/] playwright installed (dynamic JS analysis available)")
    except ImportError:
        console.print("[dim]--[/] playwright not installed (optional; browser capture disabled)")

    from zeroxdate.core.state_manager import StateManager

    state = StateManager()
    db_ok = state.integrity_check()
    console.print(f"[{'green' if db_ok else 'red'}]{'OK' if db_ok else 'FAIL'}[/] state database "
                  f"integrity: {'ok' if db_ok else 'FAILED'} ({state.db_path})")
    problems += 0 if db_ok else 1
    console.print(f"[dim]--[/] {len(state.list_scans(limit=5))} recent scans in history")
    state.close()

    try:
        free_gb = shutil.disk_usage(str(RESULTS_DIR)).free / 1e9
        disk_ok = free_gb > 1.0
        console.print(f"[{'green' if disk_ok else 'yellow'}]{'OK' if disk_ok else 'WARN'}[/] "
                      f"disk free: {free_gb:.1f} GB")
        problems += 0 if disk_ok else 1
        try:
            import psutil

            console.print(f"[dim]--[/] memory available: "
                          f"{psutil.virtual_memory().available / 1e9:.1f} GB")
        except Exception:  # noqa: BLE001
            pass
    except OSError:
        pass

    from zeroxdate.core.tool_manager import ToolManager

    tm = ToolManager()
    report_rows = tm.health_report()
    table = Table(title="Tool registry")
    table.add_column("Tool")
    table.add_column("Status")
    table.add_column("Version / install hint", overflow="fold")
    for row in report_rows:
        status = "[green]installed[/]" if row["status"] == "installed" else "[red]missing[/]"
        table.add_row(row["tool"], status, (row["version"] or row["install_hint"])[:80])
    console.print(table)
    missing_count = sum(1 for r in report_rows if r["status"] == "missing")
    if missing_count:
        console.print(f"[yellow]WARN[/] {missing_count} tool(s) missing - affected integrations are "
                      "skipped and reported (never silently ignored)")

    default_cfg = CONFIGS_DIR / "default.yaml"
    has_cfg = default_cfg.exists()
    console.print(f"[{'green' if has_cfg else 'yellow'}]{'OK' if has_cfg else 'WARN'}[/] "
                  f"configs/default.yaml {'present' if has_cfg else 'missing (built-in defaults apply)'}")

    if problems:
        console.print(f"\n[red]{problems} problem(s) found.[/]")
        raise typer.Exit(1)
    console.print("\n[bold green]doctor: environment healthy[/]")


# ---------------------------------------------------------------------------
# Admin: tools
# ---------------------------------------------------------------------------


@admin_app.command()
def tools(
    check: bool = typer.Option(False, "--check", help="Check availability + versions."),
    update: bool = typer.Option(False, "--update", help="Run scripts/update_tools.sh."),
    list_all: bool = typer.Option(False, "--list", help="List the full tool registry."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    debug: bool = typer.Option(False, "--debug"),
) -> None:
    """Inspect and maintain the external tool registry."""
    _setup_logging(verbose, quiet, debug)
    from zeroxdate.core.tool_manager import ToolManager
    from zeroxdate.core.tool_registry import ToolRegistry

    registry = ToolRegistry()
    manager = ToolManager(registry)

    if list_all:
        table = Table(title="0xDATE tool registry")
        table.add_column("ID", style="bold")
        table.add_column("Binary")
        table.add_column("Category")
        table.add_column("Capabilities")
        table.add_column("Install hint", overflow="fold")
        for spec in registry.all():
            table.add_row(spec.tool_id, spec.binary, spec.category,
                          ", ".join(spec.capabilities) or "-", spec.install_hint[:60])
        console.print(table)
        return

    if update:
        script = Path(__file__).resolve().parent.parent / "scripts" / "update_tools.sh"
        if not script.exists():
            console.print("[yellow]scripts/update_tools.sh not found[/]")
            raise typer.Exit(1)
        raise typer.Exit(subprocess.call(["bash", str(script)]))

    infos = asyncio.run(manager.check_all(versions=True))
    table = Table(title="Tool check")
    table.add_column("Tool", style="bold")
    table.add_column("Status")
    table.add_column("Version / error", overflow="fold")
    missing = 0
    for tool_id, info in sorted(infos.items()):
        if info.available:
            status, version = "[green]OK[/]", info.version or info.version_error
        else:
            status, version = "[red]MISSING[/]", info.version_error
            missing += 1
        table.add_row(tool_id, status, (version or "")[:90])
    console.print(table)
    console.print(f"{len(infos) - missing} available, [red]{missing} missing[/]. Missing tools degrade "
                  "gracefully: affected checks are skipped and reported.")


# ---------------------------------------------------------------------------
# Admin: report / scans
# ---------------------------------------------------------------------------


@admin_app.command()
def report(
    scan_id: str = typer.Option(..., "--scan-id", help="Scan id to report on."),
    output: Optional[str] = typer.Option(None, "--output", help="Report output directory."),
    formats: str = typer.Option("html,md,json,csv", "--formats", help="Comma list: html,md,json,csv."),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
    debug: bool = typer.Option(False, "--debug"),
) -> None:
    """(Re)generate reports for an existing scan."""
    _setup_logging(quiet=quiet, debug=debug)
    from zeroxdate.core.state_manager import StateManager
    from zeroxdate.reporting.generator import ReportGenerator

    state = StateManager()
    scan = state.get_scan(scan_id)
    if scan is None:
        console.print(f"[red]unknown scan id: {scan_id}[/]")
        raise typer.Exit(1)
    cfg = ScanConfig.from_dict(json.loads(scan.get("config_json") or "{}"))
    scan_dir = Path(output or cfg.output_dir) / scan_id
    if not scan_dir.exists():
        scan_dir = RESULTS_DIR / scan_id
    gen = ReportGenerator(state, scan_id, scan_dir)
    path = gen.generate_all()
    console.print(f"[green]OK[/] reports written to {path}/")
    for name in ("assessment.md", "report.html", "report.md", "report.json",
                 "findings.txt", "endpoints.txt", "parameters.txt", "secrets.txt",
                 "findings.csv"):
        p = path / name
        if p.exists():
            console.print(f"  - {p}")
    state.close()


@admin_app.command()
def scans(
    limit: int = typer.Option(20, "--limit", "-n"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
) -> None:
    """List scan history."""
    from zeroxdate.core.state_manager import StateManager

    state = StateManager()
    rows = state.list_scans(limit=limit)
    if not rows:
        console.print("no scans recorded yet")
        return
    table = Table(title="Scan history")
    table.add_column("Scan ID", style="bold")
    table.add_column("Target")
    table.add_column("Profile")
    table.add_column("Status")
    table.add_column("Started")
    import time as _time

    for r in rows:
        started = (_time.strftime("%Y-%m-%d %H:%M", _time.localtime(r["created_at"]))
                   if r.get("created_at") else "-")
        table.add_row(r["scan_id"], (r["target"] or "")[:40], r["profile"], r["status"], started)
    console.print(table)
    state.close()


# ---------------------------------------------------------------------------
# Routing entry point
# ---------------------------------------------------------------------------


def _first_meaningful_token(argv: list[str]) -> Optional[str]:
    """First non-option token (approximate; enough for routing)."""
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--":
            i += 1
            continue
        if a.startswith("-"):
            # Skip this option's value if it's a value-taking option we know.
            if a in ("--config", "--targets-file", "--output", "-o", "--profile", "-p",
                     "--engines", "--resume", "--postman-collection", "--postman-environment",
                     "--burp-report", "--zap-report", "--sbom-dir", "--scope-in", "--scope-out",
                     "--concurrency", "--rate-limit", "--max-duration", "--max-requests"):
                i += 2
            else:
                i += 1
            continue
        return a
    return None


def main(argv: Optional[list[str]] = None) -> None:
    """Entry point: route between the simple assessment interface and admin commands."""
    argv = list(sys.argv[1:] if argv is None else argv)

    if argv and argv[0] in ("--version", "-V"):
        console.print(f"0xDATE v{__version__} - by @{AUTHOR}")
        raise SystemExit(0)

    first = _first_meaningful_token(argv) if argv else None
    if first in ADMIN_COMMANDS:
        admin_app(argv, standalone_mode=True)
        return
    # Default (including bare `0xDATE`, `0xDATE --help`, `0xDATE <url> ...`):
    # the simple assessment interface.
    raise SystemExit(run_assessment(argv))


if __name__ == "__main__":
    main()