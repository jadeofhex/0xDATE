# 0xDATE Known Limitations & Roadmap

## v0.1.0 limitations (documented, by design)

### Tooling
1. **kiterunner** — closed-source, requires a PortSwigger license. Adapter is
   implemented; the tool itself must be provided by the operator.
2. **Postman GUI / Burp GUI** — neither is CLI-controllable for the workflows 0xDATE
   needs. Supported paths: Postman collection JSON + Newman; Burp XML report / saved
   message import. Burp Pro Montoya API adapter is a reserved interface (no client yet).
3. **ZAP** — only headless `-cmd` quick scans (passive baseline) and report import are
   automated. Active ZAP scans, spider configuration, and context setup require the
   GUI and are deliberately not automated. ZAP quick-scan output format varies by
   version (JSON vs HTML); HTML output is preserved as evidence with a note.
4. **retire.js** fetches its vulnerability repository from GitHub on first run;
   offline environments need `--cachedir` pre-seeding or will see degraded results.
5. **gitleaks** on non-git directories performs a *partial* scan (no history). This is
   gitleaks' behavior, surfaced as-is.
6. **waymore** — module path has changed upstream; treated as optional (gau +
   waybackurls cover historical URLs). The engine degrades gracefully.
7. **semgrep** — optional; not wired into default pipelines (rules would need curation
   to avoid noise). Reserved in the registry.

### Security testing
8. **IDOR/BOLA detection is single-session.** 0xDATE compares object references within
   one authorized session; true BOLA confirmation needs two low-privilege accounts.
   Findings are labeled leads with multi-account verification steps.
9. **sqlmap runs are capped** (level 2, risk 1, technique BEQS, no DB enumeration or
   dumping by default). Extraction beyond proof-of-injection requires explicit
   operator action outside the default profile.
10. **Rate-limit findings are heuristic** — bounded request bursts can produce false
    negatives behind upstream throttling that 0xDATE's own rate limiter masks.
11. **No WAF bypass / evasion / stealth** — by design, permanently. WAF detection is
    informational only.
12. **TLS checks** cover certificate validity/expiry, legacy protocol support, and
    basic cipher posture via `openssl`/Python `ssl`. Deep cipher-suite auditing is out
    of scope for v0.1.0.

### Framework
13. **Single-target sequential execution** — multiple targets run one after another
    (each with its own scan id); no parallel multi-target scheduling yet.
14. **Dashboard is terminal-only** — no web UI.
15. **Scheduling** — no cron-like recurring scans yet (single-run + resume only).
16. **Playwright capture** captures network-level activity; it does not interact with
    the page (no form filling/clicking). Deep SPA interaction testing would need a
    task layer on top.

## Roadmap (see TODO.md for the full list)

- Parallel multi-target orchestration with per-target dashboards
- Recurring scan scheduling + diff reporting between scans
- Multi-session IDOR/BOLA validation (operator-supplied secondary credentials)
- Semgrep ruleset curation + DOM-XSS taint pipeline
- Burp Montoya API client (Pro)
- ZAP full-scan automation via ZAP API (API key config)
- Report PDF export
- Plugin system for custom checks