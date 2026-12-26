 <div align="center">

# `0xDATE`

### WEB APPLICATION SECURITY RECONNAISSANCE & ASSESSMENT FRAMEWORK

**DISCOVER. ANALYZE. CORRELATE. VALIDATE. REPORT.**

A multi-engine security assessment framework built to transform fragmented reconnaissance and security testing workflows into a structured, evidence-driven investigation.

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux-555555?style=flat-square&logo=linux&logoColor=white)](https://www.debian.org/)
[![Version](https://img.shields.io/badge/Version-0.4.0-BB2929?style=flat-square)](CHANGELOG.md)
[![License](https://img.shields.io/badge/License-MIT-white?style=flat-square)](LICENSE)

**Created & Engineered by [Ameed Bin Waheed](https://github.com/jadeofhex)**

[Overview](#overview) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Installation](#installation) · [Usage](#usage) · [Safety](#security--responsible-use)

</div>

---

## 01 / THE PROJECT

### Beyond traditional reconnaissance.

Security assessments often involve dozens of independent tools, fragmented outputs, disconnected discoveries, and hours of manual correlation.

`0xDATE` brings these workflows together.

It is a CLI-driven web application security reconnaissance and assessment framework that coordinates multiple engines to discover attack surfaces, inspect application behavior, identify security weaknesses, correlate intelligence, and preserve technical evidence.

Rather than treating every scanner alert as a vulnerability, 0xDATE maintains a distinction between investigation leads and reproducibly confirmed findings.

**One target. Multiple assessment engines. One structured investigation.**

---

## 02 / CAPABILITIES

### Four engines. One coordinated assessment pipeline.

| ENGINE | PRIMARY RESPONSIBILITY |
|---|---|
| `01` JavaScript Intelligence | Client-side application intelligence |
| `02` Endpoint Discovery | Attack-surface enumeration |
| `03` API Security | API behavior and security assessment |
| `04` Web & Infrastructure | Web and infrastructure analysis |

### 01 — JavaScript Intelligence

Analyze the client-side application to uncover information that conventional crawling may overlook.

- JavaScript discovery and collection.
- Static JavaScript analysis.
- Endpoint and parameter extraction.
- Potential secret identification.
- Dependency identification.
- Source-map discovery.
- Source and sink intelligence.
- Playwright-based dynamic network capture.

### 02 — Endpoint Discovery

Build a structured inventory of the application's accessible attack surface.

- Subdomain enumeration.
- Live host discovery.
- Historical URL collection.
- Web crawling.
- Sitemap and robots.txt analysis.
- JavaScript-derived endpoint discovery.
- Directory and file discovery.
- Hidden parameter discovery.
- Endpoint classification and prioritization.
- Response-based endpoint verification.

### 03 — API Security

Investigate application programming interfaces for common security weaknesses and exposed functionality.

- CORS misconfiguration analysis.
- HTTP method security checks.
- API documentation exposure.
- Introspection exposure.
- Error and information disclosure.
- Authentication indicators.
- Excessive data exposure investigation.
- Controlled IDOR/BOLA comparison probes.
- Rate-limit behavior analysis.
- SQL and NoSQL injection testing through supported integrations.
- Burp Suite, OWASP ZAP and Postman/Newman workflows.

### 04 — Web & Infrastructure Intelligence

Understand the underlying technology and infrastructure supporting the application.

- Technology and framework fingerprinting.
- DNS configuration analysis.
- Dangling CNAME indicators.
- TLS configuration assessment.
- Security header analysis.
- HTTPS enforcement checks.
- WAF identification.
- Exposed file and configuration signatures.
- Optional port and service scanning.
- Dependency and SBOM analysis.

---

## 03 / VERSION 0.4.0

### A deeper discovery and evidence engine.

Version 0.4.0 introduces improvements to finding intelligence, discovery depth, parameter analysis, and investigation storage.

**01 — Rich Finding Intelligence**

Every finding can preserve:

- What was discovered.
- Where the behavior was observed.
- How to reach the affected functionality.
- How the behavior could potentially be exploited.
- Supporting request and response evidence.

**02 — SecLists-Grade Discovery**

Expanded discovery resources include:

- RAFT directory and file wordlists.
- DirBuster resources in deep mode.
- Burp parameter-name resources.
- API endpoint wordlists.
- Local SecLists resolution.
- Hash-verified download cache.
- Bundled fallback resources.

**03 — Hidden Parameter Discovery**

Discover additional candidate parameters through integrated fuzzing workflows and merge the results into the endpoint inventory.

**04 — Payload-Driven Injection Discovery**

Detection-oriented probes against discovered parameters using safe canaries and filtered payload resources.

Supported detection concepts include:

- SQL error indicators.
- Reflected unencoded input.
- Harmless expression evaluation canaries.
- File-content signature canaries.
- Harmless command-output canaries.
- Redirect and response-header indicators.

Custom payload resources can be loaded from a configurable payload directory.

Default directory:

`~/Desktop/PayloadsAllTheThings`

Only filtered, non-destructive detection material should be used.

**05 — Lead vs Confirmed Classification**

Scanner output is not automatically treated as a confirmed vulnerability.

| Classification | Interpretation |
|---|---|
| LEAD | Potential vulnerability or suspicious behavior |
| CONFIRMED | Reproducible behavior supported by evidence |

**06 — Persistent Scan Intelligence**

- SQLite-backed scan state.
- Task checkpoints.
- Scan resumption.
- Structured discovery storage.
- Raw tool output preservation.

---

## 04 / ARCHITECTURE

### Engine orchestration and evidence correlation.

The framework follows a modular architecture in which individual engines contribute intelligence to a central assessment pipeline.

```text
                    ┌───────────────────┐
                    │      0xDATE       │
                    │      CLI          │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │ Target Validation │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │  Scope Manager    │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │ Orchestration Core│
                    └─────────┬─────────┘
                              │
             ┌────────────────┼────────────────┐
             │                │                │
       ┌─────▼─────┐   ┌──────▼─────┐   ┌──────▼─────┐
       │    JS     │   │  Endpoint  │   │    API     │
       │   Engine  │   │   Engine   │   │   Engine   │
       └─────┬─────┘   └──────┬─────┘   └──────┬─────┘
             │                │                │
             └────────────────┼────────────────┘
                              │
                    ┌─────────▼─────────┐
                    │    Web Engine     │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │ Result Normalizer │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │ Finding Correlator│
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │ Evidence Manager  │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │ Reporting Engine  │
                    └───────────────────┘
```

### Core components

| COMPONENT | RESPONSIBILITY |
|---|---|
| CLI | User interaction |
| Orchestrator | Assessment coordination |
| Scope Manager | Target and scope enforcement |
| HTTP Client | Controlled HTTP communication |
| Tool Registry | External tool integrations |
| Tool Executor | Subprocess execution and evidence capture |
| Result Normalizer | Standardized result processing |
| Correlation Engine | Connecting investigation leads |
| Evidence Manager | Evidence and scan-state management |
| Risk Engine | Finding classification |
| Reporting Engine | Assessment report generation |

More details: [ARCHITECTURE.md](ARCHITECTURE.md)

---

## 05 / ASSESSMENT WORKFLOW

A structured investigation can include the following stages:

```text
TARGET
  │
  ▼
SCOPE INITIALIZATION
  │
  ▼
SUBDOMAIN ENUMERATION
  │
  ▼
DNS & INFRASTRUCTURE RECON
  │
  ▼
LIVE HOST DISCOVERY
  │
  ▼
TECHNOLOGY FINGERPRINTING
  │
  ▼
WEB CRAWLING
  │
  ▼
JAVASCRIPT INTELLIGENCE
  │
  ▼
ENDPOINT DISCOVERY
  │
  ▼
PARAMETER DISCOVERY
  │
  ▼
API & WEB SECURITY TESTING
  │
  ▼
VULNERABILITY INVESTIGATION
  │
  ▼
EVIDENCE CORRELATION
  │
  ▼
VALIDATION
  │
  ▼
TECHNICAL REPORT
```

Individual stages depend on configured integrations, available tools, scope permissions, and execution conditions.

---

## 06 / INSTALLATION

### Requirements

- Linux (Parrot OS, Debian or compatible distribution).
- Python 3.11 or newer.
- pip.
- Virtual environment support.

Optional integrations may require Go, Node.js, Playwright, Chromium, OWASP ZAP and supported security utilities.

### Clone the repository

```bash
git clone https://github.com/jadeofhex/0xDATE.git

cd 0xDATE
```

### Recommended setup

```bash
bash scripts/setup.sh
```

To install supported external tools:

```bash
bash scripts/setup.sh --tools
```

### Manual installation

```bash
python3 -m venv .venv

source .venv/bin/activate

pip install --upgrade pip

pip install -r requirements.txt

pip install -e .
```

### Verify installation

```bash
0xDATE doctor

0xDATE tools --check

0xDATE --help
```

---

## 07 / COMMAND LINE

### Start the interactive interface

```bash
0xDATE
```

### Start an assessment

```bash
0xDATE https://example.com
```

### Assess a domain

```bash
0xDATE example.com
```

### Verbose execution

```bash
0xDATE https://example.com -v
```

### Configure assessment scope

```bash
0xDATE https://example.com \
  --scope-out "payments.example.com" \
  --rate-limit 5
```

### Configure request budgets

```bash
0xDATE https://example.com \
  --max-duration 3600 \
  --max-requests 5000
```

### Select assessment engines

```bash
0xDATE https://example.com \
  --engines js,endpoint,api,web
```

### Optional port scanning

```bash
0xDATE https://example.com --port-scan
```

### Resume an assessment

```bash
0xDATE https://example.com \
  --resume SCAN_ID
```

### Additional commands

```bash
0xDATE scans

0xDATE report --scan-id SCAN_ID

0xDATE doctor

0xDATE setup

0xDATE tools
```

For advanced options:

```bash
0xDATE https://example.com --help-advanced
```

---

## 08 / RESULTS & INTELLIGENCE STORAGE

### Every assessment produces an organized investigation workspace.

```text
results/
└── SCAN_ID/
    │
    ├── raw/
    │
    ├── evidence/
    │
    ├── js/
    │
    ├── sqlmap/
    │
    ├── discovery/
    │   │
    │   ├── confirmed/
    │   │   └── SEVERITY/
    │   │
    │   ├── leads/
    │   │   └── SEVERITY/
    │   │
    │   ├── endpoints/
    │   │   ├── api/
    │   │   ├── hidden/
    │   │   └── discovered/
    │   │
    │   ├── parameters/
    │   │
    │   ├── javascript/
    │   │   ├── secrets/
    │   │   ├── endpoints/
    │   │   ├── dependencies/
    │   │   └── source_sinks/
    │   │
    │   ├── recon/
    │   │
    │   └── intel/
    │
    └── report/
        ├── assessment.md
        ├── report.html
        ├── report.json
        ├── report.csv
        ├── findings.txt
        ├── endpoints.txt
        ├── parameters.txt
        └── secrets.txt
```

### Reporting formats

| FORMAT | PURPOSE |
|---|---|
| Markdown | Primary technical assessment |
| HTML | Browser-readable report |
| JSON | Structured machine-readable output |
| CSV | Data analysis and export |
| TXT | Categorized discovery artifacts |

Primary report:

```text
results/SCAN_ID/report/assessment.md
```

---

## 09 / VULNERABILITY INTELLIGENCE

### Correlating technologies with security intelligence.

The framework's vulnerability intelligence workflow is designed to help researchers investigate relationships between discovered technologies, dependencies, and publicly documented vulnerabilities.

Relevant intelligence sources described in the project include:

- National Vulnerability Database (NVD).
- OSV vulnerability database.
- GitHub Security Advisories.
- Technology and dependency fingerprints.
- Public exploit intelligence.

Public exploit references are research inputs, not authorization to execute exploit code.

---

## 10 / SECURITY & RESPONSIBLE USE

### Built for authorized security research.

0xDATE is intended for legitimate penetration testing, vulnerability research, and controlled security assessments.

**Authorization is mandatory.**

The framework includes safety mechanisms such as:

- Centralized scope management.
- In-scope and out-of-scope rules.
- CIDR and URL-prefix restrictions.
- Redirect-hop scope validation.
- Token-bucket rate limiting.
- Request budgets.
- Subprocess execution through argument arrays.
- Tool execution timeouts.
- Write probes disabled by default.
- No automated WAF bypass or evasion.
- Human review for final vulnerability confirmation.

Active testing can still affect production systems. Non-destructive checks are not guaranteed to be risk-free.

The operator is responsible for authorization, configuration, and testing impact.

---

## 11 / DEVELOPMENT & TESTING

Install development dependencies:

```bash
pip install -e ".[dev]"
```

Run tests:

```bash
pytest -q
```

Consult [docs/testing.md](docs/testing.md) for local testing and integration requirements.

Contributions should include relevant regression tests and documentation updates.

---

## 12 / ROADMAP

Areas for continued development:

- Improved vulnerability validation.
- Advanced evidence correlation.
- Multi-session access-control testing.
- Authenticated application crawling.
- Scan comparison and change detection.
- Expanded API security analysis.
- Extensible assessment engines.
- Improved reporting.
- Integration and regression testing.

See [TODO.md](TODO.md) for the project roadmap.

---

## 13 / DOCUMENTATION

| DOCUMENT | DESCRIPTION |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Technical architecture |
| [Configuration](docs/configuration.md) | Configuration and scope management |
| [Tools](docs/tools.md) | External tool integrations |
| [Testing](docs/testing.md) | Testing and local mock lab |
| [Limitations](docs/limitations.md) | Known limitations |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [TODO.md](TODO.md) | Development roadmap |

---

## 14 / CONTRIBUTING

Contributions, security research feedback, bug reports, and feature suggestions are welcome.

Areas where contributions are useful:

1. Improving discovery engines.
2. Developing new assessment integrations.
3. Improving vulnerability validation.
4. Expanding detection coverage.
5. Improving evidence correlation.
6. Adding automated tests.
7. Improving documentation.

Please do not publish real credentials, private customer data, or sensitive vulnerability evidence in public issues.

---

## 15 / LICENSE

Distributed under the [MIT License](LICENSE).

Copyright © 2026 Ameed Bin Waheed.

---

<div align="center">

# `0xDATE`

### ENGINEERED FOR SECURITY RESEARCHERS.

**BUILT FOR PRACTICAL ASSESSMENT.**

[GitHub Repository](https://github.com/jadeofhex/0xDATE)

[Report an Issue](https://github.com/jadeofhex/0xDATE/issues)

**Discover. Analyze. Correlate. Validate. Report.**

</div>
