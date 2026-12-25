# 0xDATE Testing

## Running the suite

```bash
cd 0xDATE
source .venv/bin/activate

# Full suite (unit + E2E against the local mock app)
pytest tests/ -q

# Unit tests only (fast, no server)
pytest tests/ -q --ignore=tests/test_e2e_orchestrator.py

# Integration-marked only
pytest tests/ -q -m integration
```

Current status: **245 tests passing** (223 unit/module + 22 end-to-end).

## Test layout

| File | Covers |
|---|---|
| `test_target_validator.py` | URL/host/IP validation, injection rejection, private-target policy |
| `test_scope_manager.py` | domain/wildcard/CIDR/prefix rules, out-of-scope precedence, redirect validation |
| `test_http_client.py` | scope enforcement on requests + redirect hops, budget, rate limiting, evidence capture |
| `test_executor.py` | subprocess execution, timeouts/kill, missing tools, arg-array safety (no shell interpretation) |
| `test_normalizer.py` | every tool-output parser (httpx, katana, ffuf, nuclei, wafw00f, dalfox, sqlmap, retire, gitleaks, osv, trivy, ZAP, Burp, newman, nmap, sitemap/robots, HTML extraction) |
| `test_deduplicator.py` | URL/endpoint/JS/finding dedup + provenance merge |
| `test_js_extract.py` | endpoint/param/secret/graphql/ws/sourcemap/source-sink/dependency extraction, entropy + placeholder filtering, secret redaction |
| `test_state_manager.py` | scan lifecycle, task resume, inventories, findings, checkpoints, stats, persistence across reopen |
| `test_adaptive_config.py` | `--help` flag verification, forbidden flags, clamping (int formatting), profile gating |
| `test_integrations.py` | Postman collection parsing, Burp XML/message import, endpoint classification |
| `test_risk_correlation_reporting.py` | severity/CVSS policy, confirmed/lead decisions, correlation chains, all four report formats |
| `test_v02_modules.py` | v0.2 modules: wordlist manager (selection/provenance/external hash verification), exploit intel (OSV/NVD parsing, offline mode, template grep), param classification, access-control analysis (403 leads, documented variations), port knocking (config parsing, scope refusal, no-guessing rule), attack surface, assessment.md rendering |
| `test_cli.py` | simple interface (4 visible surfaces, hidden advanced options), profile aliases, admin routing, error paths |
| `test_e2e_orchestrator.py` | **full pipeline against the mock app**: discovery, JS analysis, CORS/docs/error/exposed-file findings, leads-never-auto-confirmed invariant, scope-blocked redirects, private-target warning, post-engine stages (access control, intel, attack surface, endpoint intel), assessment.md generation, resume |

## The local mock lab

`tests/mockapp/server.py` is a stdlib-only HTTP server with intentionally weak
behaviors for framework validation (CORS reflection with credentials, unsafe methods,
verbose errors, exposed `.env`/`.git/HEAD`, GraphQL introspection, Swagger docs,
IDOR-able references, NoSQL-injectable login, out-of-scope redirect trap):

```bash
# Run standalone
.venv/bin/python -m tests.mockapp.server 8099

# Point 0xDATE at it (lab-only flags)
.venv/bin/0xDATE scan -u http://127.0.0.1:8099 --allow-private-target \
    --scope-in 127.0.0.1 --max-requests 500
```

The E2E tests start this server automatically on an ephemeral port.

## Rules

- **Never** run the test suite or the framework against real third-party targets
  without written authorization.
- E2E tests use `skip_tools` to keep runs fast and deterministic; the tool-enabled
  path is verified separately against the local mock (katana/httpx/ffuf/jsluice/
  gitleaks/retire/wafw00f).
- Tests must not require network access (all parsers use fixtures; the mock app is
  local). Historical-URL tools (gau/waybackurls) are skipped in CI-style runs.