# 0xDATE

**Advanced CLI-based Web Application Security Reconnaissance, Vulnerability Scanning
& Attack Surface Analysis Framework**

by [@jadeofhex](https://github.com/jadeofhex)

Enter one URL. Run the assessment. Receive a complete technical report and an
actionable attack-surface map.

0xDATE is a practical security tool: it orchestrates existing powerful security
tools, analyzes their outputs, identifies vulnerabilities and misconfigurations,
performs controlled validation of appropriate findings, and produces a comprehensive
Markdown assessment. **It is not an autonomous AI hacker** — the human researcher
remains responsible for authorization, exploitation decisions, and final
vulnerability confirmation.

> **Authorization is mandatory.** Only scan systems you are explicitly authorized to
> test. 0xDATE enforces scope rules on every request, but the authorization decision
> is yours.

---

## Highlights

- **Four engines**, orchestrated in dependency order:
  - **JS Intelligence** — discover, download, and statically/dynamically analyze JavaScript
    (endpoints, params, secret leads, dependencies, source-map discovery, Playwright network capture)
  - **Endpoint Discovery** — subdomains, live hosts, historical URLs, crawling, sitemap/robots,
    JS-derived endpoints, conservative directory discovery, classification & prioritization
  - **API Security** — CORS, method misconfiguration, docs/introspection exposure, error
    disclosure, excessive data exposure, auth indicators (safe profile); dalfox/sqlmap/NoSQL/
    IDOR/rate-limit probes (active profile); Postman/Newman, ZAP, and Burp import workflows
  - **Web & Infrastructure** — fingerprinting, DNS (dangling CNAMEs), TLS, security headers,
    HTTPS enforcement, WAF detection (informational only), exposed-file signatures, opt-in
    port scanning, dependency/SBOM analysis
- **Adaptive tool configuration** — flags passed to external tools are verified against each
  installed tool's actual `--help` output. Unverifiable flags are dropped and logged; flags
  are never guessed.
- **Safety architecture** — centralized scope manager (in/out rules, CIDR, URL prefixes),
  per-redirect-hop validation, token-bucket rate limiting, request budgets, subprocess
  argument arrays (never shell strings), write probes disabled by default, no WAF bypass.
- **Leads vs confirmed** — scanner alerts and correlated indicators stay `lead`; a finding is
  `confirmed` only when a reproducible check with captured evidence demonstrated the behavior.
- **State & resume** — SQLite-backed scan state, task checkpoints, `--resume SCAN_ID`.
- **Live dashboard** — Rich terminal UI reflecting real execution state (non-interactive
  fallback for pipes/CI).
- **Reports** — `assessment.md` (headline) + HTML/Markdown/JSON/CSV under
  `results/<scan_id>/report/`, plus clean sorted TXT artifacts per category
  (`findings.txt`, `endpoints.txt`, `parameters.txt`, `secrets.txt`).
- **Discovery store** — a categorized tree under `results/<scan_id>/discovery/`:
  findings classified into `confirmed/<SEVERITY>/` and `leads/<SEVERITY>/`
  (one file per finding), endpoints split into `api/` (per-endpoint detail
  files), `hidden/` (brute-forced, per-endpoint files), `discovered/`,
  `parameters/` (per-endpoint + JS-observed), `javascript/secrets|endpoints|
  dependencies|source_sinks/`, `recon/` (subdomains/hosts/ports/DNS) and
  `intel/` (CVE advisories, access-control summary). Raw tool output stays
  under `results/<scan_id>/raw/`.

## Requirements

- Linux (Parrot OS / Debian-based preferred), x86_64
- Python ≥ 3.11
- Optional but recommended: Go (for go-installed tools), Node.js/npm (newman, retire),
  Playwright + Chromium (dynamic JS analysis), ZAP (`zaproxy`)

## Installation

```bash
# 1. Clone / enter the project
cd 0xDATE

# 2. First-run setup (venv + python dependencies + directories)
bash scripts/setup.sh            # add --tools to also install external tools

#    ...or manually:
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .

# 3. Optional: install supported external tools (idempotent, user-level)
bash scripts/install_tools.sh

# 4. Verify
0xDATE doctor
0xDATE tools --check
```

## Quick start

```bash
# Interactive terminal CLI: monarch banner -> target prompt -> assessment loop.
# Accepts https://URL, bare domain, or bare IP (with optional port).
0xDATE

# Direct run:
0xDATE https://example.com
0xDATE 127.0.0.1:8080            # bare IP defaults to http (labs)
0xDATE example.com -o ./results  # bare domain defaults to https
0xDATE https://example.com -v    # detailed output

# Help
0xDATE --help                    # simple usage
0xDATE <url> --help-advanced     # pipeline/power-user options
```

**RAW mode (v0.3+):** 0xDATE has no safe/active split — every non-destructive
check runs by default. The terminal shows every tool invocation live
(`⚙ [katana] running: ...` → `✓ [katana] 12.3s · exit 0`), skipped tools
(`⚠ [nuclei] skipped: ...`), and every finding the moment it is discovered
(`⚑ LEAD MEDIUM cors_misconfiguration — ...` / `⚑ CONFIRMED HIGH ...`).

When it finishes, read `results/<scan_id>/report/assessment.md` — the complete
technical assessment including the attack-surface map. For quick grepping, the
same scan also exports clean sorted TXT files: `findings.txt` (confirmed first,
then severity-sorted), `endpoints.txt` (host > path > method), `parameters.txt`
(per-endpoint, alphabetical, with investigation categories), and
`secrets.txt` (JS secret candidates, redacted, kind > file > line).

Permanent rules (never change, even in raw mode): no destructive operations
(data modification, account creation, messages, disruption) without explicit
per-scan `allow_write_probes` authorization; no WAF bypass/evasion; no
exploitation automation — findings are leads until a human confirms them.

### Assessment stages (all automatic)

1. Target validation & scope initialization
2. Subdomain enumeration (subfinder → assetfinder → amass → findomain chain)
3. DNS & infrastructure reconnaissance (dangling-CNAME/takeover indicators)
4. Live host discovery (httpx/dnsx)
5. Technology & framework fingerprinting (built-in + whatweb when installed)
6. Port & service scanning (opt-in: naabu → rustscan → nmap chain)
7. Web application crawling (katana → hakrawler → gospider + built-in fallback)
8. JavaScript discovery & analysis (jsluice + built-in + gitleaks + retire.js)
9. Endpoint & API discovery (historical, JS-derived, sitemap/robots, ffuf wordlists)
10. Endpoint verification & response classification (timing, cookies, baselines)
11. Hidden directory & file discovery (wordlist manager: provenance recorded)
12. Parameter & injection-point discovery (arjun/x8 + category heuristics)
13. Vulnerability scanning (nuclei w/ intrusive-template exclusions, ZAP, nikto)
14. CVE & public exploit intelligence (OSV/NVD/GitHub advisories — never executes code)
15. Security misconfiguration detection (headers, TLS, CORS, exposures, methods)
16. HTTP behavior & access-control analysis (403 leads, controlled variations)
17. Controlled validation of potential vulnerabilities (reproducible evidence only)
18. Tool-output correlation (JS → endpoint → finding investigation threads)
19. Attack-surface analysis (host/service/endpoint/finding map)
20. Comprehensive Markdown reporting (`assessment.md` + HTML/JSON/CSV)

### Power-user options (hidden from primary help; see `0xDATE <url> --help-advanced`)

```bash
0xDATE https://example.com --scope-out "payments.example.com" --rate-limit 5
0xDATE https://example.com --max-duration 3600 --max-requests 5000
0xDATE https://example.com --resume scan-20261224-151514-c73ef4
0xDATE https://example.com --postman-collection collection.json --zap
0xDATE https://example.com --sbom-dir ./app --port-scan
0xDATE https://example.com --engines js,endpoint,api,web   # engine selection
0xDATE https://example.com --config my-pipeline.yaml       # YAML config (skip_tools, port_knocking, ...)
```

Administrative commands:

```bash
0xDATE report --scan-id SCAN_ID    # regenerate reports
0xDATE scans                       # scan history
0xDATE doctor / setup / tools      # environment & tool registry
```

Results live under `results/<scan_id>/`:

```
results/<scan_id>/
├── raw/          # every external tool invocation's stdout/stderr
├── evidence/     # curated evidence (HTTP captures, reports, notes)
├── js/           # downloaded JavaScript + source maps
├── sqlmap/       # sqlmap output dirs (active profile)
└── report/       # assessment.md, report.html/md/json, findings.txt,
                  # endpoints.txt, parameters.txt, secrets.txt, findings.csv
```

## Raw mode (v0.3)

There is exactly one mode: **RAW**. The old safe/active profile split was removed.

Always enabled:
- full nuclei tag set (exposures, misconfig, default-logins, panels, tech-detect,
  vuln, cve, takeover) — destructive/dos/intrusive template classes stay excluded
- sqlmap (capped: level 2, risk 1, technique BEQS, forbidden-flag policy)
- dalfox XSS scanning (capped targets, throttled)
- arjun/x8 parameter discovery (capped endpoints)
- NoSQL operator-injection read probes, IDOR comparison, bounded rate-limit probing
- documented non-destructive access-control route variations
- larger wordlist selection

Always throttled/capped: every probe respects `--rate-limit`, `--max-requests`,
`--max-duration`, per-tool timeouts, and per-category target caps. The human
researcher remains responsible for authorization and final confirmation.

## Safety model

- **Scope enforcement is centralized** (`core/scope_manager.py`): every URL — including each
  redirect hop and every URL handed to an external tool — passes in/out rule checks.
  Out-of-scope rules always win. Private/loopback targets are allowed when explicitly
  targeted (you get a prominent warning; `--allow-private-target` acknowledges it).
- **No shell strings**: all tool execution uses subprocess argument arrays.
- **No invented flags**: adaptive configuration verifies flags against real `--help` output.
- **No WAF bypass**: WAF detection is informational; no evasion/stealth automation exists.
- **Secrets are redacted**: evidence stores hashes/redacted forms, never raw credentials;
  the logger scrubs obvious secret patterns.
- **Leads stay leads**: correlation never auto-promotes indicators to confirmed findings.

See [docs/limitations.md](docs/limitations.md) for known limitations and
[ARCHITECTURE.md](ARCHITECTURE.md) for the design.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — structure, data flow, design decisions
- [docs/configuration.md](docs/configuration.md) — config layers, profiles, scope rules
- [docs/tools.md](docs/tools.md) — supported tools, registry, installation
- [docs/testing.md](docs/testing.md) — running the test suite, local mock lab
- [docs/limitations.md](docs/limitations.md) — known limitations & roadmap ([TODO.md](TODO.md))
- [CHANGELOG.md](CHANGELOG.md)

## GitHub-ready

- **No secrets in source or history**: test fixtures assemble fake,
  secret-shaped strings at runtime (`tests/fixtures_secrets.py`); verified
  clean with `gitleaks detect`.
- `.gitignore` excludes `results/`, `logs/`, database/cache files, and venvs.

```bash
git remote add origin git@github.com:<you>/0xDATE.git
git push -u origin main
```

## License

MIT — see [LICENSE](LICENSE).