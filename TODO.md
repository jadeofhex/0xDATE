# 0xDATE TODO / Roadmap

Completed items live in CHANGELOG.md. This file tracks what remains.

## Near-term (v0.2.x candidates)

- [ ] **Parallel multi-target orchestration** — run several authorized targets
      concurrently with per-target scan ids and an aggregate summary report
- [ ] **Scan diffing** — compare two scans of the same target (new/removed endpoints,
      new/resolved findings) for re-test workflows
- [ ] **Recurring schedules** — cron-style repeat scans with state rotation
      (single-run + resume works today)
- [ ] **Multi-session IDOR/BOLA validation** — accept a second low-privilege
      credential set (operator-supplied, stored securely) to confirm object-level
      authorization failures instead of labeling them leads
- [ ] **ZAP API integration** — full scans via the ZAP API (API-key config) instead
      of quick-scan-only; active-scan profiles with explicit operator config
- [ ] **Burp Montoya API client** — Pro REST API import (adapter interface reserved)
- [ ] **Deep SPA interaction** — Playwright task layer: form filling, authenticated
      route crawling, client-side route discovery beyond network capture
- [ ] **Web dashboard** — read-only HTTP UI over the SQLite state (alongside the
      terminal dashboard)

## Quality / hardening

- [ ] Fuzz the result normalizers against real-world tool output samples (version
      drift corpus) and add regression fixtures
- [ ] Property-based tests for scope matching (hypothesis) — boundary hosts,
      IPv6 forms, IDN/punycode, port edge cases
- [ ] Performance pass: batch state writes (current per-row commits are fine at
      scan scale but not at thousands of endpoints/minute)
- [ ] Package the CLI as a standalone binary (pyinstaller/shivae) for tool-less hosts
- [ ] Signed releases + SBOM for 0xDATE itself (syft is already a dependency option)

## Security-review backlog

- [ ] Independent review of the scope-enforcement bypass surface (redirect chains,
      CNAME-resolution-based hosts, URL-parser differentials between 0xDATE and
      external tools)
- [ ] Review secret-redaction coverage in logs/evidence/reports (custom encodings,
      base64-wrapped secrets)
- [ ] Threat-model the `skip_tools`/config surface (misconfiguration -> silent gaps)

## Explicit non-goals (permanent)

- WAF bypass / evasion / stealth automation
- Destructive testing (data modification, account creation, service disruption)
  without explicit per-scan operator authorization — and even then, out of default
  profiles
- Scanning without authorization