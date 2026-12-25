# 0xDATE Supported Tools

0xDATE degrades gracefully: missing tools are **reported, never silently ignored**, and
built-in fallbacks cover the core pipeline (discovery, crawling of HTML links, probing,
JS analysis) with zero external tools. The registry holds **55 tools**; engines use
*chains* (first available wins, results merged where useful).

## Tool chains (v0.2)

| Pipeline stage | Chain (in preference order) | Zero-tool fallback |
|---|---|---|
| Subdomain enumeration | subfinder → assetfinder → amass(passive) → findomain → theHarvester | none (skip, noted) |
| Live hosts | httpx, dnsx | built-in probing via ScopedHTTPClient |
| Crawling | katana → hakrawler → gospider | built-in html_links/form crawl |
| Historical URLs | gau → waybackurls → waymore | none (skip, noted) |
| Directory discovery | ffuf → (feroxbuster/dirsearch/gobuster via registry) | exposed-file signature probes |
| Parameter discovery (active) | arjun → x8 | JS-derived params only |
| Port scanning (opt-in) | naabu → rustscan → nmap | none (skip, noted) |
| TLS | openssl → (tlsx/testssl.sh/sslscan via registry) | Python ssl probes |
| Fingerprinting | built-in → whatweb | built-in HTTP fingerprinting |
| Vuln scanning | nuclei → (nikto via registry) + ZAP quick scan | built-in deterministic checks |
| JS analysis | jsluice + gitleaks + retire.js | built-in extractors (always) |

## Tool matrix

| Tool | Role | Used by | Install |
|---|---|---|---|
| subfinder / assetfinder / amass / findomain / theHarvester / chaos | subdomain & OSINT enumeration | endpoint | `go install` / releases / pip |
| dnsx / puredns / shuffledns | DNS resolution | endpoint | `go install` |
| httpx (projectdiscovery) | live-host probing | endpoint | `go install .../httpx@latest` |
| katana / hakrawler / gospider | crawling + JS endpoint parsing | js, endpoint | `go install` |
| gau / waybackurls / waymore | historical URLs | js, endpoint | `go install` / optional |
| ffuf / feroxbuster / dirsearch / gobuster / dirb / wfuzz | directory/param bruteforce | endpoint | `apt` / `pip` / releases |
| x8 / arjun | parameter discovery (active profile) | endpoint | `pip install x8 arjun` |
| dalfox | XSS scanning (active profile) | api | `go install .../dalfox/v2@latest` |
| sqlmap | SQL injection (active profile, capped) | api | `apt install sqlmap` |
| nuclei | template-based scanning (intrusive tags excluded) | web | `go install` + `nuclei -update-templates` |
| nikto / whatweb | web server scanning / fingerprinting | web | `apt` |
| wafw00f | WAF fingerprinting (informational) | web | `pip install wafw00f` |
| naabu / rustscan / nmap / masscan | port scanning (opt-in; masscan explicit-config-only) | web | `go install` / releases / `apt` |
| sslscan / testssl.sh / tlsx | TLS inspection | web | `apt` / git / go |
| jsluice | JS URL/secret extraction | js | `go install .../jsluice/cmd/jsluice@latest` |
| gitleaks | secret detection | js, web | GitHub releases |
| retire.js | JS dependency vulnerabilities | js, web | `npm install -g retire` |
| semgrep | SAST/DOM leads (optional) | js | `pip install semgrep` |
| osv-scanner / trivy / syft | dependency & SBOM scanning (`--sbom-dir`) | web | releases / `apt` |
| corsy | CORS misconfiguration scanning | api | `pip install corsy` |
| newman | Postman collection runner | api | `npm install -g newman` |
| ZAP (`zap.sh`) | headless quick scan + report import | api | `apt install zaproxy` |
| dig / openssl / curl | DNS, TLS, fetch utilities | web | `apt` |
| kiterunner | API route discovery | — | **closed-source; needs PortSwigger license** (adapter only) |
| Burp Suite | GUI tool | api | import workflows only (see below) |

## Wordlists

The central wordlist manager (`core/wordlist_manager.py`) ships curated bundled lists
(common-paths, api-routes, parameters, backups, sensitive-files) and selects by profile +
fingerprint. External wordlists (SecLists, Assetnote, FuzzDB, ...) are **opt-in via
config** with SHA-256 verification; every wordlist in use is recorded with source,
version, hash, and entry count in the report. 0xDATE never downloads every wordlist
for every scan.

## Port knocking

Operator-configured sequences only (config file). 0xDATE never guesses, brute-forces,
or enumerates knocking sequences and never uses knocking for evasion. See
`docs/configuration.md`.

## Flag verification policy

`configs/tools.yaml` lists *candidate* flags per capability. At scan time,
`AdaptiveConfig` fetches each installed tool's real `--help` output (cached 7 days in
`data/help_cache.json`) and includes a flag **only if it appears in the help text**.
Unverifiable flags are dropped with a logged note. Forbidden flags (registry policy,
e.g. `sqlmap --os-shell/--dump`, `nmap --script vuln/exploit`) are refused outright.

Integral flag values are emitted without decimal parts because many Go CLIs reject
`10.0` for int flags.

## Installation

```bash
bash scripts/install_tools.sh     # idempotent; user-level installs; no sudo
bash scripts/update_tools.sh      # refresh go/npm tools + nuclei templates
0xDATE tools --check              # availability + versions
0xDATE tools --list               # full registry
```

System packages (ffuf, sqlmap, nmap, zaproxy, wafw00f, gitleaks, syft) are *not*
auto-installed with sudo; `install_tools.sh` prints the exact `apt` command instead.

## Burp Suite integration (documented workflows)

Burp is a GUI tool; 0xDATE does not control the GUI. Supported:

1. **XML issue report import** — Burp → Scan report → export XML → `--burp-report FILE`
2. **Saved HTTP messages** — Burp → "Save item"/copy raw requests → imported into the
   endpoint inventory
3. **Montoya API (Burp Pro)** — reserved adapter interface
   (`integrations/burp/importer.py::BurpApiAdapter`); requires the Montoya API extender
   and an operator-provided API key. Not automated in v0.1.0.

## ZAP integration

- `--zap` runs `zap.sh -cmd -quickurl <target> -quickout <report>` (passive baseline,
  headless). JSON reports are parsed into leads; HTML-only output is preserved as
  evidence with a note.
- Existing ZAP JSON full reports can be imported via the same parser
  (`result_normalizer.parse_zap_report`).
- GUI-only features (manual spider, active scan configuration) are documented
  limitations, not automated.

## Postman / Newman integration

- `--postman-collection FILE` imports collection v2.x requests into the endpoint
  inventory (methods, URLs, headers, body summaries, auth *type* — credential values
  are never extracted into reports).
- `--postman-environment FILE` supplies Newman environment values (kept in memory,
  never logged).
- `newman run` executes the collection with throttling (`--delay-request 1`); results
  are normalized and associated with discovered endpoints. Assertion failures are
  reported as execution results, not auto-converted into vulnerabilities.