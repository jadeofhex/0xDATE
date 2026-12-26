# Changelog

## v0.4.0 — 2026-12-26

### Rich finding details
- `Finding` gains three fields, populated for every finding (explicitly by
  generators, defaulted by `risk_engine.assess`):
  - `location` — where it was found (endpoint → parameter, JS file, dir, header)
  - `access_method` — how to reach it (ready-to-run curl / request description)
  - `exploitation_notes` — short analysis of how it could be abused (report
    content for the human researcher; 0xDATE never weaponizes anything)
- Rendered in every output: `assessment.md` (confirmed + leads sections),
  `report.md`, `report.html`, `findings.csv`, `findings.txt` and one file per
  finding in the discovery store. Category-specific exploitation notes cover
  40+ categories incl. the new `injection_probe_*` family.

### Better wordlists (directory / parameter / API enumeration)
- Curated SecLists-grade lists with full provenance (URL, SHA-256, line
  count, CC BY-SA 3.0 license) — `raft-small-directories` (20k),
  `raft-small-files` (11k), `burp-parameter-names` (6.4k),
  `Common-DB-Backups`, `api-endpoints`; deep mode adds `DirBuster-2007`
  small/medium (87k/220k) + `api-endpoints-res` + `api-seen-in-wild`.
- Resolution order: **local SecLists checkout** (auto-detects `~/SecLists`,
  `wordlists_seclists_dir` override) → **download cache**
  (`data/wordlists/external/`, hash-verified against the manifest,
  `provenance.json`, gitignored, auto-refetchable) → **bundled lists**
  (offline fallback). Hash mismatch ⇒ list refused.
- `common_routes` merges path-role lists (dedup + `wordlists_max_entries`
  budget, default 40k) into ONE ffuf run instead of 2–4 separate ones.
- `wordlists_deep: true` opts into the DirBuster/large-API tier.

### Hidden-parameter fuzzing
- New `param_fuzz` endpoint-engine task: ffuf + the curated parameter-name
  list (capped, `param_fuzz_list_cap`) against top-priority GET endpoints;
  names that change the response size vs. baseline merge into the endpoint
  inventory (`ep.params`) so downstream engines and reports see them.
  One harmless probe value per name; rate/budget/scope enforced.

### Payload-folder injection discovery (auto injection-point probing)
- New `core/payload_manager.py`: extracts detection-only payloads from
  PATT-style folders (auto-detects `~/Desktop/PayloadsAllTheThings`;
  `payload_dir` override). Safety by construction: only mapped probe
  categories load (sqli/nosql/xss/cmd/lfi/ssti/open_redirect/crlf);
  WAF/filter/CSP-bypass & evasion files excluded; destructive/weaponized
  token blocklist (data modification, time-based DoS, file writes, OS
  shells, reverse connections, template-escalation chains, …); placeholders
  resolved (`{FILE}` → `etc/passwd`), HTML unescaped, single-line/printable/
  length-capped, per-category cap (`patt_max_per_category`).
- New `core/injection_probe.py`: per-parameter category mapping → built-in
  safe canaries first (unique per-scan tokens; SQL error strings, raw
  reflection, `7*7`/`49` evaluation, `root:x:`/win.ini markers, bare-token
  command-output detection that rejects reflected input, Location/Header
  canaries, Mongo error markers), then filtered folder payloads for
  marker-based detectors. Baseline-vs-probe diffing; token-based categories
  (xss/cmd/crlf) use built-ins only. Every hit: a rich LEAD finding
  (location/access/exploitation notes + request/response evidence + exact
  curl repro). Global `injection_probe_budget` (300), per-endpoint caps,
  scope+rate+budget enforced per request; always LEAD — never auto-promoted.
- New api-engine task `injection_probe` wired after `active_checks`.

### Tools
- Installed: `shuffledns`, `puredns`, `chaos` (API key required),
  `findomain` 11. `gospider`/`rustscan` upstream repos unavailable
  (katana/nmap/naabu cover those roles). `ffuf` registry gains
  `filter_size` (-fs, help-verified).

### Tests
- New `tests/test_v04_discovery.py` (27 tests): curated resolution tiers +
  hash rejection, merge budget/dedup, PATT extraction & safety filters,
  every detector, budget cutoff, LEAD-only rich findings, param-fuzz parsing.
- E2E fixture runs the injection prober against the mock app (small budget).

## v0.3.1 — 2026-12-25

### Tool-integration fixes (found via live scans)
- **httpx venv shadowing**: Python's `httpx` CLI in `.venv/bin` shadowed
  projectdiscovery's `httpx` whenever the venv was activated ("required
  dependencies were not installed"). Tool resolution now deprioritizes the
  current venv's bin dir (with unfiltered fallback), and the tool cache
  rejects stale entries (recorded version failures / venv-bin paths).
- **gitleaks exit-1 semantics**: exit 1 means "leaks found" — a working scan.
  `ExecResult.ok` now honors per-call `ok_returncodes`; gitleaks shows ✓ and
  its leads attach correctly.
- **gitleaks secret attachment**: absolute report paths now match
  scan-relative JS records (suffix/basename/URL matching) — the 11-candidate
  loss bug is fixed; leads merge into per-file analyses and the aggregate
  secret finding.
- **nuclei silent zero-template scans**: templates dir is now passed
  explicitly (`-t`); discovery includes `~/.local/nuclei-templates` (where
  `nuclei -update-templates` places them on this system).
- **arjun silent mode**: removed `-q` (empty stdout now reliably means broken
  install → adaptive fallback to x8 after 2 empty runs); parameter parsing
  handles "Found parameters: a, b" correctly.
- **x8 registry honesty**: pip's `x8` is an UNRELATED manifest tool; the real
  parameter fuzzer (Sh311/x8) must be installed from source. Registry note
  added; the fallback chain simply skips it when absent/incompatible.

### Reporting restructure: discovery store
- New categorized tree under `results/<scan_id>/discovery/`:
  - `findings/confirmed/<SEV>/` + `findings/leads/<SEV>/` — one file per
    finding, severity-classified directories, sorted indexes
  - `endpoints/api/`, `endpoints/hidden/` (per-endpoint detail files with
    response intelligence + related findings), `endpoints/discovered/`,
    `all_endpoints.txt`
  - `parameters/` — per-endpoint files + JS-observed params
  - `javascript/secrets|endpoints|dependencies|source_sinks/` — txt + json
    exports (secret values REDACTED only)
  - `recon/` — subdomains, hosts, ports, DNS; `intel/` — advisories +
    access-control summary; `index.md` overview
- Generated automatically with every report; failures degrade gracefully.

### GitHub-ready: secret scrub
- Test fixtures that embedded credential-SHAPED literals (fake AWS key, fake
  JWTs, PEM header) now assemble them at runtime
  (`tests/fixtures_secrets.py`) — no secret-shaped literal exists in source.
- Git history rewritten (single clean commit): previous commits contained the
  fixture literals; repo was local-only, so squashing loses nothing (this
  CHANGELOG preserves the version story).
- Verified: `gitleaks detect` clean on tree and history.

### Tests
- 272 unit + 21 E2E passing (added: discovery-store tree/severity
  classification/redaction tests, cache-invalidation tests, ok_returncodes
  tests, gitleaks-matching tests, nuclei-templates tests, param-parsing
  tests).

## v0.3.0 — 2026-12-25

Operator-directed release: RAW mode + live terminal CLI.

### Raw mode (safe/active split removed)
- Every non-destructive check now runs by default: full nuclei tag set
  (vuln/cve/takeover included; destructive/dos/intrusive classes stay excluded),
  sqlmap, dalfox, arjun/x8 parameter discovery, NoSQL/IDOR/rate-limit probes,
  access-control route variations, larger wordlists.
- `TestingProfile.SAFE` kept only for state-file compatibility; `_parse_profile`
  resolves every input to RAW. The `-p` flag is deprecated (hidden, ignored).
- `configs/profiles.yaml` documents RAW as the only mode.

### Terminal CLI (monarch edition)
- **Interactive mode**: bare `0xDATE` on a TTY prints the monarch banner
  (crown, block-art 0XDATE, developer/instagram: jadeofhex) and prompts
  `target>` — accepts `https://URL`, bare domain (→ https), or bare IP
  (→ http, lab-friendly). Loops until quit. Non-TTY falls back to usage text.
- **Live tool visibility**: every tool invocation prints as it starts
  (`⚙ [katana] running: -u ...`) and finishes (`✓ [katana] 12.3s · exit 0 ·
  192 lines output`); unavailable/skipped tools print `⚠ [nuclei] skipped: ...`.
- **Live findings**: leads and confirmed findings print the moment they are
  discovered (`⚑ LEAD MEDIUM category — title` / `⚑ CONFIRMED HIGH ...`),
  deduped by finding id+status via a StateManager observer hook.
- Engine transitions (`▶ engine web starting` / `✓ engine web 11 tasks ok`) and
  raw-mode scan notices print live. Console logging defaults to WARNING so the
  UI owns the visible output (file log keeps full DEBUG).
- Banner printed once per invocation (not per scan).

### Fixed (found during raw-mode verification)
- False dangling-CNAME finding: dig `;;` comment/status lines and non-hostname
  values are no longer parsed as CNAME records; dig now runs with `+time=2`.
- False exposed-file findings: `.DS_Store` now requires the `Bud1` magic,
  `.bash_history` requires shell-command patterns, `composer.json`/`package.json`
  require structural JSON keys (catch-all 200 pages no longer match).
- nikto: real flags corrected (`-host`/`-timeout` per its `-Help` output; `-h`
  is man-page-only), 300s hard cap, and only `[NNNNNN]`-identified scan items
  become leads (banner/metadata lines filtered, duplicates collapsed).
- jsluice skip notification emitted once per scan instead of once per file.

### Clean sorted TXT report artifacts
- Every category now exports a readable, deterministically sorted TXT file
  under `report/`: `findings.txt` (CONFIRMED first, then severity > category >
  title; grep-friendly pipe index + detail blocks), `endpoints.txt` (host >
  path > method, fixed-width columns), `parameters.txt` (per-endpoint,
  alphabetical, with heuristic categories; JS-observed params section; orphan
  intel preserved), `secrets.txt` (kind > file > line; redacted values only).
- `0xDATE report --scan-id` lists the new artifacts; scan completion prints
  their names.

### Tests
- 236 unit + 21 E2E tests passing (added console_ui banner/printer tests,
  raw-profile tests, plausibility-filter tests, sorted-TXT-artifact tests;
  E2E skip-list expanded to keep runs deterministic).

## v0.2.0 — 2026-12-24

Project reshaping per the 0xDATE v0.2 specification: from autonomous-framework
architecture to a practical, tool-driven assessment framework with a simple CLI
and Markdown-first reporting. Identity: by @jadeofhex.

### Interface (simplified by design)
- **New primary interface:** `0xDATE <url>` with exactly four visible surfaces:
  the URL argument, `-o/--output`, `-p/--profile`, `-v/--verbose` (+ `--help`).
  Advanced options remain available but hidden (`--help-advanced`).
- Admin commands routed as subcommands: `setup`, `doctor`, `tools`, `report`, `scans`.
- Profile names: `safe` and `authorized-active` (alias `active`).
- Assessment CLI is argparse-based (typer 0.29 dropped click; zero new deps).

### New modules
- **Wordlist manager** (`core/wordlist_manager.py`): curated bundled lists
  (common-paths, api-routes, parameters, backups, sensitive-files), profile +
  fingerprint-driven selection, provenance recording (source/version/sha256/entry
  count), opt-in external wordlists with hash verification and path-traversal
  rejection. Never downloads everything.
- **Exploit & CVE intelligence** (`core/exploit_intel.py`): OSV + NVD + GitHub
  Security Advisories correlation against fingerprinted technologies and JS
  dependencies; local nuclei-template detection hits; per-record distinction of
  technology match / version match / applicability / public exploit availability /
  validation result / demonstrated impact; **never executes downloaded exploit
  code**; offline mode; conservative rate limits.
- **Access-control analysis** (`core/access_control.py`): 403/401 investigation —
  related-route inconsistency, JS-referenced protected endpoints, method/behavior
  mismatches, edge-vs-app block attribution; documented non-destructive route
  variations in authorized-active only; 403 stays a lead, never auto-confirmed.
- **Port knocking** (`core/port_knocking.py`): operator-configured sequences ONLY
  (config file, never CLI/target data); pre/post availability recorded as evidence;
  never guesses/enumerates sequences; never used for evasion; scope-checked.
- **Attack-surface analysis** (`core/attack_surface.py`): host → service →
  endpoint → JS → param → finding map with Markdown rendering.
- **Endpoint response intelligence**: per-endpoint timing, body hash, cookie
  attributes, baseline-difference on repeat, error-message extraction, and
  heuristic parameter-category classification (SQLite `endpoint_intel` table).

### Reshaped components
- **JavaScript engine output** now matches the spec layout: `javascript/raw/`,
  `javascript/source_maps/`, `javascript/analysis/`, aggregate
  `endpoints.json` / `parameters.json` / `secrets_candidates.json` /
  `dependencies.json` / `source_sinks.json`, and `javascript_report.md`.
- **Subdomain enumeration** is now a tool chain: subfinder → assetfinder →
  amass(passive) → findomain → theHarvester (each optional; merged, scope-filtered,
  source-attributed). DNS-record hosts are NOT auto-scanned.
- **Crawling** falls back katana → hakrawler → gospider (+ built-in html_links
  baseline that works with zero tools).
- **Port scanning** (opt-in) chains naabu → rustscan → nmap with results feeding
  the attack-surface map.
- **Directory discovery** uses the wordlist manager (profile/fingerprint-driven
  selection; provenance in reports).
- **Nuclei safety**: intrusive/dos/fuzz/brute-force template tags excluded by
  default; template availability noted.
- **Orchestrator**: post-engine intelligence stages (access control → CVE intel →
  port knocking → attack surface) wired between engines and reporting.
- **Reporting**: `assessment.md` is now the headline comprehensive Markdown
  assessment (executive summary, attack-surface map, fingerprint, recon,
  endpoint inventory, JS analysis, confirmed vs leads, CVE intelligence,
  access-control analysis, wordlist provenance, methodology/limitations, evidence
  index). HTML/JSON/CSV retained; report footers version-dynamic.
- **Tool registry** expanded to 55 tools (amass, assetfinder, findomain, chaos,
  puredns, shuffledns, theHarvester, naabu, rustscan, masscan, sslscan,
  testssl.sh, whatweb, nikto, feroxbuster, dirsearch, gobuster, dirb, x8,
  gospider, hakrawler, wfuzz, corsy, linkfinder, secretfinder, webanalyze, ...).
  All flags remain runtime-`--help`-verified.

### Fixed
- nuclei registry `tags` flag no longer aliases `-t` (which means templates).
- gitleaks/wafw00f/retire/jsluice/katana/httpx CLI integrations corrected against
  real installed versions (see v0.1.1 notes); adaptive-config integral formatting
  prevents Go-CLI int-flag parse errors.

### Tests
- 242 tests passing (added: wordlist manager, exploit intel parsing/offline,
  access-control analysis, port knocking rules, attack surface, assessment.md
  rendering, CLI routing/simple-interface, endpoint intel in E2E).

## v0.1.1 — 2026-12-24

- **Private/loopback/link-local targets are no longer hard-blocked.** Explicitly
  targeted private hosts (e.g. `127.0.0.1` labs) proceed with a prominent warning;
  `--allow-private-target` acknowledges it. Scope enforcement, redirect validation,
  rate limiting, profile gating, and injection-rejection checks are unchanged.
- Updated `--allow-private-target` help text, docs, and tests to match.

## v0.1.0 — 2026-12-24

Initial complete release: working, tested framework.

### Core
- `zeroxdate` package (CLI/distribution name `0xDATE`; package named `zeroxdate`
  because Python identifiers cannot start with a digit)
- Pydantic normalized data models: assets, HTTP observations/exchanges, JS files &
  analyses, secret leads, dependencies, source/sink observations, endpoints with
  classification + priority, tech fingerprints, DNS/TLS records, findings with
  validation status, evidence, correlation records
- Layered configuration (defaults < YAML < env < CLI), structured logging with
  secret scrubbing
- **Centralized scope enforcement**: domain/wildcard/CIDR/URL-prefix in+out rules,
  out-of-scope precedence, per-redirect-hop validation, private-target opt-in
- **ScopedHTTPClient**: scope + token-bucket rate limiting + request budget + bounded
  retries + evidence capture on every request
- **ToolExecutor**: subprocess argument arrays only (never shell strings), timeouts
  with kill, full stdout/stderr preserved to `results/<scan>/raw/`, missing-tool
  reporting
- **Tool registry + manager** (`configs/tools.yaml`): 29 tools, binary candidate
  resolution, version detection with caching, health reports
- **Adaptive configuration**: flags verified against real `--help` output (7-day
  cache), forbidden-flag policy, concurrency/rate/timeout clamping with Go-CLI-safe
  integer formatting, profile gating for risk capabilities
- **SQLite state**: scans, tasks, inventories, findings, correlations, evidence
  index, checkpoints, events, request stats; scan history; **resume** support
- Risk engine: category profiles, evidence-based severity adjustment, CVSS only for
  justified categories, `confirmed` requires passing validation
- Correlation engine: JS→endpoint→finding investigation threads, secret and param
  chains; never promotes leads
- Evidence manager: raw + curated storage, redaction, finding links
- Orchestrator: validate → scope → engines (web→js→endpoint→api) → correlate →
  report; SIGINT/SIGTERM graceful stop; budget/duration stop conditions
- Rich live dashboard reflecting real state; non-interactive fallback

### Engines
- **JS Intelligence**: HTML script discovery, katana crawl, historical sources
  (gau/waybackurls/waymore), Playwright browser capture, download + sha256 dedupe,
  source-map discovery, static analysis (built-in extractors + jsluice + gitleaks +
  retire.js merged), dynamic/static comparison, secret-leads aggregation
- **Endpoint Discovery**: subfinder, dnsx/httpx liveness probing, historical URLs,
  katana crawl, built-in HTML link/form crawl (works without katana), sitemap/robots,
  JS-derived endpoints, ffuf common-routes (bundled wordlist), OPTIONS method
  discovery, classification + prioritized inventory, arjun param discovery (active)
- **API Security**: API inventory + GraphQL detection, Postman collection import,
  safe checks (CORS reflection with two-origin validation → confirmed, OPTIONS Allow
  misconfiguration, docs/introspection exposure, error disclosure with reproducibility
  check, excessive-data-exposure heuristic, auth indicators, header posture), active
  checks (dalfox, capped sqlmap, NoSQL `$ne` read probes, IDOR comparison, bounded
  rate-limit probing), Newman execution, ZAP quick scan, Burp XML import,
  validation pass
- **Web & Infrastructure**: fingerprinting (headers/cookies/body signals), DNS +
  dangling-CNAME detection, TLS cert/expiry/legacy-protocol checks, security headers
  + CSP evaluation + cookie flags, HTTPS enforcement, wafw00f (informational),
  26-path exposed-file signature probing, nuclei template scanning (profile-gated
  tags), opt-in nmap port scan, retire/osv-scanner/trivy/syft dependency analysis

### Integrations
- Postman collection v2.x parser (folders, URL objects, headers, body summaries,
  auth *type* only — credential values never extracted) + environment handling
- Burp XML issue report + saved HTTP message import; Montoya API adapter reserved
- ZAP `zap.sh -cmd` quick-scan runner + JSON report parser
- Playwright browser capture module (shared by JS engine)

### Reporting
- HTML (self-contained, dark theme), Markdown, JSON, CSV
- Confirmed vs leads separated; reproduction steps; expected/observed; evidence
  links; methodology & limitations section in every report

### Tooling & docs
- `scripts/setup.sh`, `install_tools.sh` (idempotent, user-level, no sudo),
  `update_tools.sh`, `doctor.sh`; `0xDATE setup/doctor/tools` commands
- Test suite: 216 tests (197 unit + 19 E2E against a local intentionally-weak mock
  app), including scope-violation, redirect-trap, resume, and leads-never-auto-
  confirmed invariant tests
- README, ARCHITECTURE, docs/{configuration,tools,testing,limitations}, TODO

### Verified integrations (this environment)
subfinder, dnsx, httpx, katana, gau, waybackurls, nuclei (+templates), ffuf, dalfox,
sqlmap, wafw00f, jsluice, gitleaks, retire, osv-scanner, trivy, syft, nmap, arjun,
corsy, newman, ZAP 2.17, dig, openssl, curl, Playwright/Chromium, Burp Suite (GUI,
import workflows). Missing/optional: waymore (upstream module move), semgrep,
kiterunner (license), tlsx.