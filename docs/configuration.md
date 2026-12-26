# 0xDATE Configuration

## Config layers (later wins)

1. Built-in defaults (`zeroxdate/config.py`)
2. `configs/default.yaml`
3. `--config FILE` (your YAML)
4. Environment variables: `0XDATE_OUTPUT_DIR`, `0XDATE_CONCURRENCY`, `0XDATE_RATE_LIMIT`,
   `0XDATE_OFFLINE=1` (skip all external advisory/intelligence lookups),
   `NVD_API_KEY` (optional, raises NVD rate limits)
5. CLI flags

Example user config:

```yaml
scan:
  profile: safe            # safe | authorized-active (alias: active)
  concurrency: 10
  rate_limit: 10.0         # global requests/second cap
  request_timeout: 15.0
  tool_timeout: 300.0
  max_duration_s: 0        # 0 = unlimited
  max_requests: 0          # 0 = unlimited
  output_dir: results
  browser: true            # Playwright capture when available
  subdomain_scan: true
  port_scan: false         # port scanning only when explicitly enabled
  allow_write_probes: false
  allow_private_targets: false
  offline: false           # true = no external advisory API lookups
  engines: {js: true, endpoint: true, api: true, web: true}
  skip_tools: []           # e.g. ["gau", "nuclei"] to disable per scan
  scope_in: []             # extra in-scope rules
  scope_out: []            # out-of-scope rules (always win)

  # Optional external wordlists (explicit opt-in; never auto-downloaded):
  wordlists_external:
    - name: seclists-directories
      url: https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt
      # expected_sha256: "..."   # recommended: verify integrity

  # Operator-supplied port-knocking sequences (NEVER guessed/enumerated by 0xDATE):
  port_knocking:
    - name: lab-daemon
      host: "127.0.0.1"          # must pass scope rules
      sequence:
        - {port: 7000, protocol: tcp, delay_ms: 100}
        - {port: 8000, protocol: tcp, delay_ms: 100}
      expect_open: 4444          # port expected to open after a correct knock
      timeout_s: 30
```

## Scope rules

| Syntax | Meaning |
|---|---|
| `example.com` | example.com **and all subdomains** |
| `*.example.com` | same semantics (explicit wildcard) |
| `10.0.0.0/8` | IPv4/IPv6 CIDR range (literal IPs) |
| `https://example.com/admin` | path-prefixed URLs only |

- The `-u` target automatically adds its host + subdomains as in-scope.
- **Out-of-scope always wins** over in-scope.
- Every redirect hop is re-validated; out-of-scope redirects are blocked and recorded.
- Private/loopback/link-local targets (e.g. `127.0.0.1`, `localhost`, `10.x`, `192.168.x`)
  are **allowed** when explicitly targeted — the scan proceeds with a prominent warning.
  `--allow-private-target` acknowledges the warning. Use `--scope-out` to block ranges
  you never want touched.

## Testing profiles

- **safe** (default): passive analysis + normal HTTP requests + deterministic
  read-only checks (CORS reflection, OPTIONS Allow, docs exposure, error verbosity,
  exposed-file signatures, header posture). Conservative limits.
- **authorized-active** (alias `active`): adds controlled non-destructive probes —
  dalfox XSS, sqlmap (level 2 / risk 1 / technique BEQS, forbidden-flag policy
  enforced), NoSQL operator-injection *read* probes on login-like endpoints, IDOR
  comparison on GET object references, bounded rate-limit probing, arjun/x8
  parameter discovery, documented access-control route variations, larger wordlist
  selection.
- **Write probes** (anything that could modify data, create accounts, send messages,
  or disrupt service) require `--allow-write-probes` **and** the authorized-active
  profile. They are refused otherwise.

## Stop conditions

- `--max-duration SECONDS` — wall-clock cap
- `--max-requests N` — global HTTP budget (raises `BudgetExceeded`, scan stops, resumable)
- `--rate-limit RPS` — token-bucket cap shared by all engines
- SIGINT/SIGTERM — graceful stop after the current task; state marked `interrupted`,
  resume with `--resume SCAN_ID`

## Port knocking

Sequences are **operator-supplied via config only**. 0xDATE never guesses,
brute-forces, or enumerates knocking sequences, and never uses knocking for
evasion. Each execution records pre/post service availability as evidence and an
informational finding. Hosts must pass scope rules.

## Offline / air-gapped operation

Set `offline: true` (config) or `0XDATE_OFFLINE=1` (env) to skip all external
advisory API lookups (OSV/NVD/GitHub). Local analysis (templates grep, built-in
extractors, all tool orchestration against the target) continues to work.

## Tool configuration

`configs/tools.yaml` is the central registry: binary (+ candidate paths), version/help
args, capabilities, candidate flags per capability, forbidden flags, profile maps, and
install hints. See [tools.md](tools.md).

## Wordlists (v0.4)

Curated, provenance-tracked wordlists power directory/file, parameter and API
enumeration. Resolution order per list:

1. **Local SecLists checkout** — auto-detected at `~/SecLists` (override:
   `wordlists_seclists_dir`). Richest source; no network needed.
2. **Download cache** — `data/wordlists/external/` (gitignored). Lists are
   fetched from the official SecLists repository and verified against
   SHA-256 hashes baked into the manifest; a hash mismatch refuses the list.
   `provenance.json` records URL, hash, line count and license (CC BY-SA 3.0)
   per list.
3. **Bundled lists** — `data/wordlists/*.txt` ship with 0xDATE; always the
   offline fallback.

Keys (under `scan:`):

| key | default | meaning |
|---|---|---|
| `wordlists_deep` | `false` | add DirBuster-2007 small/medium + large API lists (much longer runs) |
| `wordlists_max_entries` | `40000` | merged route-discovery budget (dedup across lists) |
| `wordlists_seclists_dir` | `""` | local SecLists path (auto-detect when empty) |
| `wordlists_external` | `[]` | explicit opt-in extra lists: `[{name, url, expected_sha256}]` |

## Payload folder & injection probing (v0.4)

`payload_dir` points at a PATT-style payload catalog (default: auto-detect
`~/Desktop/PayloadsAllTheThings`). 0xDATE extracts **detection-only** payloads
from it: known probe categories only, evasion/bypass material excluded, a
destructive/weaponized token blocklist filters the rest, and per-category caps
bound probe volume.

| key | default | meaning |
|---|---|---|
| `payload_dir` | `""` | payload folder (auto-detect when empty) |
| `injection_probe` | `true` | run the built-in injection prober |
| `injection_probe_budget` | `300` | max probe requests per scan |
| `injection_probe_max_endpoints` | `25` | endpoints probed per scan |
| `probes_per_param` | `6` | detection probes per parameter |
| `patt_max_per_category` | `12` | folder payloads kept per category |
| `param_fuzz` | `true` | hidden-parameter fuzzing (ffuf + Burp names) |
| `param_fuzz_max_endpoints` | `4` | endpoints fuzzed |
| `param_fuzz_list_cap` | `1200` | parameter-name list cap per endpoint |

Probes are single-request, non-destructive detection probes (error markers,
unique canaries, harmless echoes). Findings are always LEADs with location,
access method and exploitation-potential notes; a human confirms everything.