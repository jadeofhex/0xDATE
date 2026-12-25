
<div align="center">

# 0xDATE

### Web Application Security Reconnaissance & Assessment Framework

**Discover. Analyze. Correlate. Validate. Report.**

A practical, multi-engine security assessment framework designed to help security researchers map attack surfaces, discover endpoints, analyze application behavior, identify security weaknesses, and produce evidence-driven assessment reports.

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue?logo=python)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux-informational?logo=linux)](https://www.debian.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Version](https://img.shields.io/badge/Version-0.3.1-orange)](CHANGELOG.md)

**Developed by [Ameed Bin Waheed](https://github.com/jadeofhex)**

[Features](#features) · [Installation](#installation) · [Usage](#usage) · [Architecture](#architecture) · [Documentation](#documentation)

</div>

---

## Overview

0xDATE is a CLI-based web application security reconnaissance and vulnerability assessment framework.

It combines multiple security utilities, custom analysis engines, endpoint discovery, infrastructure fingerprinting, API security checks, and controlled vulnerability validation into a unified assessment workflow.

Instead of manually executing individual tools and correlating their output, 0xDATE organizes the process into a structured pipeline.

**Provide a target. Run an assessment. Investigate the resulting attack surface and evidence.**

0xDATE is designed as a researcher-assisted framework, not an autonomous exploitation agent. It does not replace manual security analysis, authorization, or final vulnerability verification.

## Features

### 1. JavaScript Intelligence

- JavaScript file discovery and collection.
- Static JavaScript analysis.
- Endpoint and parameter extraction.
- Potential secret and sensitive-string identification.
- Source-map discovery.
- Dependency identification.
- Dynamic browser-based network capture through Playwright.

### 2. Endpoint & Attack Surface Discovery

- Subdomain enumeration.
- Live host identification.
- Historical URL collection.
- Web crawling and sitemap analysis.
- Robots.txt inspection.
- JavaScript-derived endpoint discovery.
- Directory and file discovery.
- Endpoint classification and prioritization.
- Parameter discovery and response analysis.

### 3. API Security Assessment

- CORS misconfiguration analysis.
- HTTP method security checks.
- API documentation and introspection exposure.
- Error and information disclosure.
- Authentication indicators.
- Excessive data exposure investigation.
- Controlled IDOR/BOLA comparison probes.
- Rate-limit behavior analysis.
- SQL injection and NoSQL injection testing through integrated tools.
- Postman/Newman, Burp Suite and OWASP ZAP workflows.

### 4. Web & Infrastructure Intelligence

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

### 5. Vulnerability Intelligence

- NVD vulnerability information.
- OSV advisory correlation.
- GitHub Security Advisory intelligence.
- Technology-to-CVE investigation leads.
- Finding correlation and prioritization.

Public exploit intelligence is used for research and correlation. The framework does not automatically execute downloaded exploit code.

### 6. Evidence-Driven Validation

0xDATE distinguishes between potential vulnerabilities and reproducibly verified findings.

| Classification | Meaning |
|---|---|
| Lead | Potential vulnerability or suspicious behavior |
| Confirmed | Reproducible behavior supported by captured evidence |

Findings are not automatically promoted to confirmed status merely because an external scanner reports an issue.

### 7. Reporting & Scan Management

- Markdown assessment reports.
- HTML reports.
- JSON and CSV exports.
- Categorized endpoint inventories.
- Findings and severity summaries.
- JavaScript intelligence exports.
- Raw external-tool output preservation.
- SQLite-backed scan history.
- Task checkpoints and scan resumption.

---

## Architecture

0xDATE uses four primary assessment engines coordinated by a central orchestration layer.

```text
                    0xDATE CLI
                        |
                        v
               Target Validation
                        |
                        v
                Scope Management
                        |
                        v
                Orchestration Core
                        |
          +-------------+-------------+
          |             |             |
          v             v             v
     JS Engine    Endpoint Engine   API Engine
          |             |             |
          +-------------+-------------+
                        |
                        v
                  Web Engine
                        |
                        v
               Result Normalization
                        |
                        v
                Finding Correlation
                        |
                        v
                Evidence Validation
                        |
                        v
                Reporting Engine
                        |
                        v
                 Assessment Output
```

### Core components

| Component | Responsibility |
|---|---|
| CLI | User interaction and command execution |
| Orchestrator | Pipeline coordination |
| Scope Manager | Target and scope enforcement |
| HTTP Client | Controlled HTTP communication |
| Tool Registry | External tool management |
| Tool Executor | Subprocess execution and evidence capture |
| Result Normalizer | Standardized tool output |
| Correlation Engine | Connect related investigation leads |
| Evidence Manager | Evidence and scan-state storage |
| Risk Engine | Finding classification |
| Reporting Engine | Assessment report generation |

For a deeper technical breakdown, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Assessment Workflow

A typical assessment covers the following stages:

1. Target validation and scope initialization.
2. Subdomain enumeration.
3. DNS and infrastructure reconnaissance.
4. Live host discovery.
5. Technology fingerprinting.
6. Optional port and service scanning.
7. Web application crawling.
8. JavaScript discovery and analysis.
9. Endpoint and API discovery.
10. Endpoint verification and response classification.
11. Directory and file discovery.
12. Parameter and injection-point discovery.
13. Vulnerability scanning.
14. CVE and public exploit intelligence correlation.
15. Security misconfiguration detection.
16. HTTP behavior and access-control analysis.
17. Controlled vulnerability validation.
18. Tool-output correlation.
19. Attack-surface analysis.
20. Technical report generation.

The execution pipeline uses available tools and configured limits. Individual stages may be skipped when dependencies are unavailable or execution conditions are not met.

---

## Installation

### Requirements

- Linux (Parrot OS, Debian or compatible distribution).
- Python 3.11 or newer.
- pip and virtual environment support.

Optional integrations:

- Go.
- Node.js and npm.
- Playwright and Chromium.
- OWASP ZAP.
- Supported reconnaissance and vulnerability assessment utilities.

### Clone the repository

```bash
git clone https://github.com/jadeofhex/0xDATE.git

cd 0xDATE
```

### Recommended setup

```bash
bash scripts/setup.sh
```

To include supported external security tools:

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

## Usage

### Interactive mode

```bash
0xDATE
```

Launch the interactive CLI and follow the target prompts.

### Run an assessment

```bash
0xDATE https://example.com
```

### Scan a domain

```bash
0xDATE example.com
```

### Verbose execution

```bash
0xDATE https://example.com -v
```

### Advanced scope configuration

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

### Resume an existing scan

```bash
0xDATE https://example.com \
  --resume SCAN_ID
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

### Other commands

```bash
0xDATE scans

0xDATE report --scan-id SCAN_ID

0xDATE doctor

0xDATE setup

0xDATE tools
```

For additional options:

```bash
0xDATE https://example.com --help-advanced
```

---

## Assessment Results

Each assessment creates an isolated result directory.

```text
results/
└── SCAN_ID/
    ├── raw/
    ├── evidence/
    ├── js/
    ├── sqlmap/
    ├── discovery/
    │   ├── confirmed/
    │   ├── leads/
    │   ├── endpoints/
    │   ├── parameters/
    │   ├── javascript/
    │   ├── recon/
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

The primary assessment report is:

```text
results/SCAN_ID/report/assessment.md
```

It contains the assessment overview, findings, supporting evidence, and attack-surface information.

---

## Safety & Responsible Use

0xDATE is intended for authorized security research, penetration testing, and controlled security assessments.

**Authorization is mandatory.**

Before running an assessment:

- Obtain explicit authorization from the system owner.
- Define permitted targets and exclusions.
- Respect the configured request limits.
- Use test accounts and controlled environments wherever possible.
- Review potentially sensitive findings before sharing reports.

### Safety architecture

The framework includes:

- Centralized in-scope and out-of-scope validation.
- Redirect-hop scope validation.
- Controlled HTTP request execution.
- Request budgets and rate limiting.
- Subprocess execution using argument arrays.
- Tool timeout and execution controls.
- Secret redaction in evidence and logs.
- Explicit authorization for write probes.
- No automated WAF bypass or evasion.
- Human review for final vulnerability confirmation.

Active assessment can still affect production systems. Non-destructive checks are not guaranteed to be risk-free.

The operator remains responsible for authorization, configuration, and the impact of testing.

See [docs/limitations.md](docs/limitations.md) for known limitations.

---

## Documentation

| Document | Description |
|---|---|
| [Architecture](ARCHITECTURE.md) | Internal architecture and data flow |
| [Configuration](docs/configuration.md) | Configuration and scope management |
| [Tools](docs/tools.md) | External tool integrations |
| [Testing](docs/testing.md) | Test suite and local mock lab |
| [Limitations](docs/limitations.md) | Known limitations |
| [Changelog](CHANGELOG.md) | Development history |
| [TODO](TODO.md) | Planned improvements |

---

## Development & Testing

Clone the repository and install development dependencies:

```bash
pip install -e ".[dev]"
```

Run the test suite:

```bash
pytest -q
```

For tests that require external utilities or a networked environment, consult [docs/testing.md](docs/testing.md).

Contributions should include relevant tests and documentation updates.

---

## Roadmap

0xDATE is actively evolving.

Planned areas of development include:

- Improved vulnerability validation and evidence correlation.
- Advanced multi-session access-control testing.
- Scan comparison and change detection.
- Improved authenticated application crawling.
- Expanded API security analysis.
- Extensible assessment engines.
- Enhanced reporting and visualization.
- Improved integration and regression testing.

See [TODO.md](TODO.md) for the current development roadmap.

---

## Contributing

Contributions, bug reports, feature suggestions, and research feedback are welcome.

You can contribute by:

1. Reporting reproducible bugs.
2. Improving existing assessment engines.
3. Adding new integrations.
4. Improving detection and validation logic.
5. Expanding automated test coverage.
6. Improving documentation.

Please avoid submitting real credentials, private customer data, or sensitive vulnerability evidence in public issues.

---

## License

0xDATE is distributed under the [MIT License](LICENSE).

Copyright © 2026 Ameed Bin Waheed.

---

## Disclaimer

0xDATE is provided for educational purposes, authorized penetration testing, defensive security research, and legitimate security assessment activities.

The developers do not authorize unauthorized access, disruption, data theft, or unlawful security testing.

Users are solely responsible for ensuring that their activities comply with applicable laws, contractual obligations, and authorization requirements.

---

<div align="center">

**0xDATE**

*Engineered for security researchers. Built for practical assessment.*

[GitHub Repository](https://github.com/jadeofhex/0xDATE)

</div>
