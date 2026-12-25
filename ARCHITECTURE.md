# 0xDATE Architecture

v0.2 reshaping: practical, tool-driven assessment framework — NOT an autonomous
exploitation agent. The human researcher owns authorization, exploitation decisions,
and final confirmation. The CLI is intentionally minimal (`0xDATE <url> -o -p -v`);
complexity lives in the pipeline, not the interface.

## Layout

The specification proposed a top-level `0xdate/` package. Python module names cannot
start with a digit, so the importable package is **`zeroxdate`** (the CLI/distribution
name remains `0xDATE`). `core/`, `engines/`, and `integrations/` live inside the package
so the project installs cleanly (`pip install -e .`) and tests import without path hacks.

```
0xDATE/
├── zeroxdate/                 # importable Python package (CLI name: 0xDATE)
│   ├── cli.py                 # Typer CLI: setup/doctor/tools/scan/js/endpoints/api/web/report/scans
│   ├── orchestrator.py        # scan pipeline: validate -> scope -> engines -> correlate -> report
│   ├── config.py              # layered config (defaults < yaml < env < CLI)
│   ├── logger.py              # structured logging with secret scrubbing
│   ├── models.py              # normalized data models (Pydantic): assets, endpoints,
│   │                          #   JS analyses, findings, evidence, correlations, TLS/DNS
│   ├── dashboard.py           # Rich live dashboard (real state only; non-TTY fallback)
│   ├── version.py
│   ├── core/                  # shared intelligence core
│   │   ├── target_validator.py    # URL/host/IP validation, injection rejection
│   │   ├── scope_manager.py       # centralized in/out scope rules, redirect validation
│   │   ├── http_client.py         # ScopedHTTPClient: scope+rate+budget checked HTTP
│   │   ├── executor.py            # ToolExecutor: subprocess arrays, timeouts, evidence capture
│   │   ├── tool_registry.py       # configs/tools.yaml loader (55 tools)
│   │   ├── tool_manager.py        # availability/version/health, missing-tool reporting
│   │   ├── adaptive_config.py     # --help-verified flag building, clamping, profile gating
│   │   ├── wordlist_manager.py    # v0.2: curated wordlists, provenance, opt-in externals
│   │   ├── exploit_intel.py       # v0.2: OSV/NVD/GitHub advisory correlation (never executes)
│   │   ├── access_control.py      # v0.2: 403/authorization investigation module
│   │   ├── port_knocking.py       # v0.2: operator-configured sequences only
│   │   ├── attack_surface.py      # v0.2: attack-surface map + markdown rendering
│   │   ├── result_normalizer.py   # defensive parsers for every integrated tool's output
│   │   ├── deduplicator.py        # URL/endpoint/JS/finding dedup with provenance merge
│   │   ├── correlation.py         # investigation threads (JS -> endpoint -> finding)
│   │   ├── evidence_manager.py    # raw/curated evidence storage + SQLite index
│   │   ├── risk_engine.py         # severity/CVSS policy, validation -> confirmed/lead
│   │   ├── fingerprint.py         # technology fingerprinting (headers/cookies/body signals)
│   │   ├── scheduler.py           # engine ordering + stop-condition policy
│   │   └── state_manager.py       # SQLite state: scans/tasks/inventories/checkpoints/resume
│   ├── engines/
│   │   ├── base.py                # BaseEngine: task tracking, resume, safety helpers
│   │   ├── js_engine.py           # ENGINE 1: JavaScript intelligence
│   │   ├── js_extract.py          # pure-Python JS static analysis (always-available baseline)
│   │   ├── endpoint_engine.py     # ENGINE 2: endpoint discovery
│   │   ├── api_engine.py          # ENGINE 3: API security testing
│   │   └── web_engine.py          # ENGINE 4: web app & infrastructure
│   ├── integrations/
│   │   ├── postman/               # collection v2.x parsing, environment handling
│   │   ├── burp/                  # XML report + saved-message import, Montoya API adapter stub
│   │   ├── zap/                   # zap.sh -cmd quick scan runner, JSON report import
│   │   └── browser/               # Playwright capture (dynamic JS + API calls)
│   └── reporting/
│       ├── generator.py           # HTML/Markdown/JSON/CSV report generation
│       └── templates/             # Jinja2 templates
├── configs/                   # default.yaml, tools.yaml, profiles.yaml, scope.yaml
├── scripts/                   # setup.sh, install_tools.sh, update_tools.sh, doctor.sh
├── data/wordlists/            # bundled conservative common-paths wordlist
├── tests/                     # pytest suite + local mock application lab
├── results/  logs/  data/     # runtime artifacts (gitignored)
└── docs/                      # configuration, tools, testing, limitations
```

## Data flow

```
                 ┌─────────────────────────────────────────────────────────┐
                 │                      Orchestrator                        │
                 │  validate → scope → create/resume state → engines →     │
                 │  post-engine intelligence stages → correlate → report   │
                 └───────┬─────────────────────────────────────────────────┘
                         │ EngineContext (scope, state, executor, http,
                         │  tools, adaptive config, evidence, stop event)
        ┌────────────┬───┴──────┬─────────────┐
        ▼            ▼          ▼             ▼
   WebEngine    JSEngine  EndpointEngine  APIEngine
   (fingerprint, (discovery, (subdomain chain, (inventory,
    DNS, TLS,    download,   crawl chain,      safe checks,
    headers,     static+     JS endpoints,     active probes,
    WAF, exposed files,      wordlist-driven   newman/ZAP/
    nuclei, deps)            discovery,        Burp import)
    whatweb/nikto            response intel,
    port chain               param classify)
        │            │          │             │
        └────────────┴────┬─────┴─────────────┘
                          ▼
              SQLite state (inventories, findings, tasks,
              checkpoints, endpoint_intel, evidence index)
                          │
                          ▼
        Post-engine stages (orchestrator):
          access-control analysis → CVE/exploit intelligence →
          port knocking (config-only) → attack-surface map
                          │
                          ▼
        CorrelationEngine ──► reporting:
          assessment.md (headline) + HTML + JSON + CSV
          + javascript/ artifacts (endpoints.json, secrets_candidates.json, ...)
```

### Spec stage → implementation mapping (v0.2, 20 stages)

| # | Stage | Implementation |
|---|---|---|
| 1 | Target validation & scope init | `target_validator`, `scope_manager` |
| 2 | Subdomain enumeration | `endpoint_engine.subdomain_discovery` (tool chain) |
| 3 | DNS & infrastructure recon | `web_engine.dns_analysis` (dig; dangling CNAME) |
| 4 | Live host discovery | `endpoint_engine.resolve_and_probe` (dnsx/httpx) |
| 5 | Technology fingerprinting | `fingerprint.py` + `web_engine.whatweb_scan` (optional) |
| 6 | Port & service scanning | `web_engine.port_scan` (opt-in; naabu→rustscan→nmap) |
| 7 | Web crawling | `endpoint_engine.crawl` (katana→hakrawler→gospider) + `html_links` |
| 8 | JS discovery & analysis | `js_engine` + `js_extract` + jsluice/gitleaks/retire |
| 9 | Endpoint & API discovery | `endpoint_engine` (historical/JS/sitemap/ffuf) |
| 10 | Endpoint verification | `endpoint_engine.classify_inventory` + response intel |
| 11 | Hidden dir/file discovery | `endpoint_engine.common_routes` + `wordlist_manager` |
| 12 | Parameter/injection discovery | `endpoint_engine.param_discovery` (arjun/x8) + `classify_params` |
| 13 | Vulnerability scanning | `web_engine.nuclei_scan` (+ nikto/whatweb optional), ZAP |
| 14 | CVE/exploit intelligence | `exploit_intel` (OSV/NVD/GitHub; never executes) |
| 15 | Misconfiguration detection | `web_engine` headers/TLS/CORS/exposed-files + `api_engine.safe_checks` |
| 16 | HTTP behavior/access control | `access_control.py` (403 leads, controlled variations) |
| 17 | Controlled validation | `risk_engine.decide_status` (reproducible evidence only) |
| 18 | Tool-output correlation | `correlation.py` |
| 19 | Attack-surface analysis | `attack_surface.py` |
| 20 | Markdown reporting | `reporting` (`assessment.md` headline + HTML/JSON/CSV) |

### Engine ordering rationale

`web → js → endpoint → api`:

1. **web** runs first because fingerprinting informs adaptive tool selection and
   infrastructure context (DNS/TLS/headers) is independent.
2. **js** feeds the endpoint inventory: analyses are persisted, then consumed by
   `endpoint.js_endpoints`.
3. **endpoint** builds the full inventory (crawls, historical, JS-derived, bruteforce)
   and classifies/prioritizes it.
4. **api** consumes the endpoint inventory last, once the full attack surface is known.

### Safety-critical paths

- `ScopedHTTPClient.request()` — every request: `scope.check_url()` → rate limiter →
  budget check → request → redirect hops re-validated via `scope.check_redirect()`.
- Private/loopback targets are allowed when explicitly targeted (warning + optional
  `--allow-private-target` acknowledgement); scope rules remain fully enforced.
- `BaseEngine.guarded_get()` — scope check before every engine-issued fetch.
- `ToolExecutor.run()` — argument arrays only (never `shell=True`), timeouts with kill,
  full stdout/stderr persisted to `results/<scan>/raw/`.
- `AdaptiveConfig.build()` — flags verified against cached `--help` output; forbidden
  flags (registry policy, e.g. sqlmap `--os-shell`) refused; concurrency/rate/timeout
  clamped; integral values formatted without decimals (Go CLIs reject `10.0`).
- `risk_engine.decide_status()` — `confirmed` requires an explicit passing
  `ValidationResult`; correlation never promotes leads.

## Key design decisions

| Decision | Rationale |
|---|---|
| Package named `zeroxdate`, CLI `0xDATE` | Python identifiers can't start with digits |
| SQLite via stdlib `sqlite3` (not SQLAlchemy ORM) | Spec allows "SQLAlchemy or SQLite"; stdlib keeps the dependency surface small and the state layer trivially testable |
| Registry + runtime `--help` verification | "Never invent command-line flags" — tool CLIs drift between versions; verification degrades gracefully instead of failing |
| Built-in extractors as baseline, tools as enhancement | JS analysis, crawling, and probing work even with zero external tools installed |
| Defensive parsers everywhere | Tool output formats drift; parsers use `.get()` chains and never raise on unexpected shapes |
| Leads/confirmed separation with validation objects | Scanner alerts are not vulnerabilities; confirmation requires reproducible evidence |
| `skip_tools` config | Operators (and tests) can disable slow/network-dependent tools per scan |
| Evidence = files + SQLite index | Raw output preserved for audit; index enables report linking |

## State model (SQLite)

`scans`, `tasks`, `assets`, `endpoints`, `js_files`, `js_analysis`, `findings`,
`correlations`, `evidence`, `checkpoints`, `events`, `request_stats`.

Resume semantics: `--resume SCAN_ID` reloads the scan, marks it RUNNING, and each
engine skips tasks already marked `completed` (inventories persist, so resumed scans
merge rather than restart). Interrupted scans (SIGINT/SIGTERM, budget exhaustion,
max duration) are marked `interrupted` and are resumable.

## Reporting

`ReportGenerator` renders four formats from the normalized state. Confirmed findings
and leads are separate sections; every finding carries reproduction steps, expected vs
observed behavior, evidence links, and (only where justified) a CVSS vector. The HTML
report is fully self-contained (no external assets).