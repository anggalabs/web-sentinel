<div align="center">

# Web-Sentinel 🛡️

**A modular web reconnaissance and vulnerability audit toolkit — pure Python, zero dependencies.**

[![Python](https://img.shields.io/badge/python-%E2%89%A5%203.8-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-none-success.svg)](#why-web-sentinel)
[![Version](https://img.shields.io/badge/version-5.0.0-informational.svg)](CHANGELOG.md)

</div>

Web-Sentinel performs passive reconnaissance, active scanning, and dynamic application
security testing (DAST) from a single tool. It runs on the **Python standard library
alone** — no `pip install` of third-party packages is required — so it works out of the box
on Linux, macOS, Windows, and Termux (Android).

---

## Table of Contents

- [Why Web-Sentinel](#why-web-sentinel)
- [Features](#features)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage](#usage)
  - [Interactive menu](#interactive-menu)
  - [Web dashboard](#web-dashboard)
  - [Command-line automation](#command-line-automation)
  - [CI/CD integration](#cicd-integration)
  - [Notifications](#notifications)
- [Module Reference](#module-reference)
- [Detection Templates](#detection-templates)
- [Reports](#reports)
- [CLI Options](#cli-options)
- [Project Structure](#project-structure)
- [Testing](#testing)
- [Responsible Use](#responsible-use)
- [Contributing](#contributing)
- [License](#license)

---

## Why Web-Sentinel

- **Zero external dependencies.** Built entirely on the Python standard library. Nothing to
  install, nothing to audit for supply-chain risk, and it runs anywhere Python ≥ 3.8 runs.
- **Correlated pipeline.** Modules feed one another: detected technologies sharpen the
  fuzzer, discovered package versions drive CVE lookups, and crawled forms/parameters (plus
  historical URLs) become DAST test vectors.
- **Report-grade output.** Every finding is enriched with OWASP Top 10 and CWE references
  plus remediation guidance, and exports to Markdown, JSON, self-contained HTML, and SARIF.
- **Safe by default.** The web dashboard binds to localhost, validates the `Host` header,
  blocks cross-origin writes, and renders all scan data as text. Active injection tests are
  non-destructive and re-confirmed to limit false positives.

---

## Features

### Reconnaissance & Infrastructure
- **Subdomain enumeration** from multiple passive sources (no API key): Certificate
  Transparency (`crt.sh`), Wayback Machine, AlienVault OTX, HackerTarget, and RapidDNS.
- **Wildcard-DNS detection** with multi-threaded active resolution.
- **Port & service scanning** with a banner-first probe for common web and infrastructure ports.
- **TLS/SSL & certificate audit** (Module 10): checks expiration, trust chain, SAN hostname
  matching, deprecated protocols/ciphers, and extracts SAN subdomains.
- **DNS & email hygiene audit** (Module 11): checks SPF, DMARC, CAA, NS redundancy, and
  passive dangling CNAME records via DoH.

### Web & API analysis
- **Security headers (presence + policy quality), WAF, cookie flags & tech fingerprinting**,
  flagging permissive CSP/HSTS/XFO values and cross-referencing JS libraries & server banners
  against OSV.dev.
- **Concurrent spider & crawler** seeded from `robots.txt`/`sitemap.xml`, parsing links, forms
  (with passive anti-CSRF checks), external JS, exposed source maps (`.js.map`), hardcoded
  secrets (with Shannon entropy filtering), hidden query parameters (Arjun-style mining), and
  **OpenAPI/Swagger schemas** for JSON-body DAST.
- **Sensitive-file & directory fuzzing** with Soft-404 calibration and connection pooling.
- **Misconfiguration audit**: CORS reflection, clickjacking protection, and risky HTTP
  methods (`OPTIONS`/`TRACE`).

### Vulnerability detection
- **Template engine v2** with `status`, `word`, `header`, `regex`, `size`, `duration`, and
  `negative` matchers, **extractors**, **multi-step chained requests**, dynamic variables,
  `--tags`/`--severity` filters, custom `--templates-dir`, and schema validation — 35 bundled rules.
- **Threat intelligence**: Shodan InternetDB (keyless) and OSV.dev, with CVE severity
  derived from real CVSS scores.
- **Active DAST** against discovered parameters, forms (`GET`/`POST`), and **OpenAPI JSON API bodies**:
  - SQL injection — error-based, **boolean-blind**, and **time-blind**
  - Reflected XSS, Path Traversal / LFI, Open Redirect
  - **Server-Side Template Injection (SSTI)**
  - **OS command injection** (time-based)
  - Fast checks run concurrently; blind/time-based tests remain sequential and re-confirmed.

### Reporting, Persistence & Monitoring
- Executive reports in **Markdown, JSON, HTML, and SARIF 2.1.0** with **Risk Score (0–100)**
  and HTTP telemetry.
- **SQLite persistence** (`websentinel.db`) for scan history, risk trend charts, finding
  triage (`open` / `false_positive` / `accepted_risk` / `fixed`), and scheduled monitoring.
- **Config profiles** (`--config`) and **suppression baselines** (`--ignore`) respected by
  reports and `--fail-on`.
- **Interactive web dashboard v2** (`--web`) with concurrent scans, real-time **SSE** live
  console, instant cooperative cancel, finding triage, Template Playground, optional
  `--auth-token`, and SVG risk trend monitoring (`#/monitor`).
- **Continuous monitoring** (`--watch <minutes>`) & notifications to Telegram, Discord, Slack,
  and Generic JSON Webhooks.

---

### Installation

```bash
# Core zero-dependency install (works everywhere, including Termux & air-gapped CI)
pip install web-sentinel

# With optional industry extras (PyYAML, HTTP/2 via httpx, Headless SPA via Playwright)
pip install "web-sentinel[yaml,http2]"
pip install "web-sentinel[all]"

# Docker (lightweight non-root image)
docker run --rm -v "$PWD/reports:/data/reports" ghcr.io/anggalabs/web-sentinel -t example.com --all -o /data/reports

# From source
git clone https://github.com/anggalabs/web-sentinel.git
cd web-sentinel
pip install .
```

No installation is required to run it directly (zero dependencies, Python ≥ 3.8):

```bash
python sentinel.py --help
```

---

## Quick Start

```bash
# Full automated audit (modules 1–9) with Markdown, JSON, HTML & SARIF reports
web-sentinel -t example.com --all

# Launch the interactive web dashboard
web-sentinel --web
```

---

## Usage

### Interactive menu

Run without a target to open the menu-driven interface:

```bash
web-sentinel
```

### Web dashboard

```bash
web-sentinel --web                                 # http://127.0.0.1:8765
web-sentinel --web --port 9000 --no-browser -o out # custom port, no auto-open
```

The dashboard lets you choose modules via presets, configure scope and options, watch a
**live console**, cancel running scans, and browse aggregated findings (with OWASP/CWE and
remediation), per-module results, saved reports, and the template catalog. You can also
**compare a report against a previous scan** to see new, fixed, and regressed findings.

Keyboard shortcuts: `N` new scan · `S` scans · `R` reports · `T` templates · `/` search ·
`1`–`4` switch result tabs · `?` help. The active tab and module are stored in the URL, so
back, refresh, and bookmarks return to the same view.

> **Note:** the dashboard has no authentication. Bind it beyond `127.0.0.1`
> (e.g. `--host 0.0.0.0`) only on trusted networks.

### Command-line automation

```bash
# Specific modules with auth header, cookie, rate limiting, and custom output dir
web-sentinel -t https://example.com -m 3,4,5,7,9 \
  -H "Authorization: Bearer TOKEN" --cookie "sid=abc" --delay 0.2 -o audit_out

# Custom wordlist routed through Burp Suite / OWASP ZAP
web-sentinel -t example.com -m 5 -w /path/to/common.txt -p http://127.0.0.1:8080

# Bulk scan with scope exclusions and faster (no blind tests)
web-sentinel -l targets.txt --all --exclude "/logout" --exclude "/admin/delete*" --no-blind
```

### CI/CD integration

Use the bundled reusable **GitHub Action** (`action.yml`) with automatic SARIF upload to GitHub Code Scanning:

```yaml
- name: Web-Sentinel Security Audit
  uses: anggalabs/web-sentinel@v5
  with:
    target: https://staging.example.com
    modules: "3,4,6,7,10,11,12"
    format: full
    fail-on: high
    upload-sarif: "true"
```

Or run directly in any CI pipeline with SARIF, JUnit XML, or CSV reports:

```bash
web-sentinel -t example.com --all --format full --fail-on high --ignore .websentinel-ignore.json -o reports
```

`--fail-on {critical,high,medium,low}` makes the process exit with a non-zero code when any
finding meets or exceeds the threshold.

### Notifications

Send a summary of the top findings to a chat channel after a scan:

```bash
export WEBSENTINEL_DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."
web-sentinel -t example.com --all --notify discord
```

| Channel  | Required environment variables                                   |
| :------- | :--------------------------------------------------------------- |
| Telegram | `WEBSENTINEL_TELEGRAM_TOKEN`, `WEBSENTINEL_TELEGRAM_CHAT`         |
| Discord  | `WEBSENTINEL_DISCORD_WEBHOOK`                                     |

---

## Module Reference

Modules run in order (1 → 9) so results can be correlated downstream.

| # | Module | Type | Description |
|:-:| :----- | :--- | :---------- |
| 1 | Subdomain Enumeration | Passive | Multi-source OSINT (CT logs, Wayback, OTX, HackerTarget, RapidDNS) + wildcard-safe DNS. |
| 2 | Port & Service Scanner | Active | Banner-first probe of common web and infrastructure ports. |
| 3 | Security Headers & Tech | Passive | Security header presence + policy quality (`WEAK`), WAF, cookies & tech/banner versions. |
| 4 | Web Spider, Secrets & API | Active | Concurrent crawler, `robots.txt`/`sitemap.xml`, secrets, CSRF check, OpenAPI discovery & param mining. |
| 5 | Sensitive Files & Fuzzer | Active | Directory/file fuzzing with Soft-404 calibration. |
| 6 | Misconfiguration Audit | Active | CORS, clickjacking, and risky HTTP methods. |
| 7 | Template Scanner v2 | Active | 35 JSON rules with extractors, multi-step requests, tags/severity filters & custom templates. |
| 8 | Threat Intelligence & CVE | Passive | Shodan InternetDB + OSV.dev (JS libs + server banners), CVSS-derived severity. |
| 9 | Active DAST Injection | Intrusive | SQLi (error/blind/time), XSS, LFI, open redirect, SSTI, cmd injection across GET/POST/JSON APIs. |
| 10 | TLS/SSL & Certificate Audit | Passive | Cert validity, trust chain, SAN subdomains, deprecated protocols & weak ciphers. |
| 11 | DNS & Email Security | Passive | SPF, DMARC, CAA, NS redundancy & passive dangling CNAME hygiene via DoH. |
| 12 | Auth, JWT & Access Control | Active | Passive JWT hygiene (`alg:none`, `exp`, PII) & multi-context differential access-control replay. |

Select modules with `-m` (e.g. `-m 3,4,9`) or run everything with `--all`.

---

## Detection Templates

Module 7 loads JSON rules from the `templates/` directory. Each rule declares a request and
a set of matchers (`status`, `word`, `header`, `regex`, `negative`) and may include
**extractors** that pull values (versions, keys, tokens) out of matching responses.

The 27 bundled templates cover exposures such as `.env`/`.git`/backup leaks, Docker
Registry, Elasticsearch, Firebase, GraphQL introspection, Spring Boot Actuator (including
heap dumps), Laravel debug mode, Jenkins, Grafana, phpMyAdmin/Adminer, the Kubernetes API,
AWS credentials, SSH private keys, `.DS_Store`, Prometheus metrics, and WordPress user
enumeration.

Adding a rule is as simple as dropping a new `.json` file into `templates/`.

---

## Reports

Reports are written to the output directory (`-o`, default `reports/`) with timestamped
filenames. Select formats with `--format {all,md,json,html,sarif}`.

| Format | Purpose |
| :----- | :------ |
| **HTML** | Self-contained executive report with a severity summary and remediation guidance. |
| **Markdown** | Portable report for tickets, wikis, and pull requests. |
| **JSON** | Machine-readable output with aggregated, enriched findings. |
| **SARIF** | SARIF 2.1.0 for GitHub code scanning and other CI tooling. |

Every finding carries a severity, OWASP Top 10 category, CWE identifier, location, evidence,
and remediation advice.

---

## CLI Options

| Option | Description |
| :----- | :---------- |
| `-t, --target` | Target domain or URL. |
| `-l, --list` | File of targets (one per line) for bulk scanning. |
| `--config` | Reusable JSON scan configuration profile. |
| `--ignore` | Suppression baseline JSON file (`.websentinel-ignore.json`). |
| `--all` | Run all modules (1–11). |
| `-m, --modules` | Comma-separated module selection (e.g. `3,4,7,10,11`). |
| `-w, --wordlist` | Custom wordlist for directory fuzzing. |
| `--templates-dir` | Additional directory of custom JSON detection templates. |
| `--tags`, `--severity` | Filter templates by comma-separated tags or severities. |
| `--validate-templates` | Validate all bundled and custom JSON templates and exit. |
| `-p, --proxy` | Upstream HTTP proxy (Burp Suite / OWASP ZAP). |
| `-H, --header` | Custom HTTP header (repeatable). |
| `--cookie` | Session cookie for authenticated audits. |
| `--exclude` | Glob or path prefix kept off-limits to crawler and DAST (repeatable). |
| `--no-blind` | Disable blind time-based DAST tests (faster). |
| `--max-sub-scan` | Max live subdomains to deep-scan (`0` disables; default `5`). |
| `--threads` | Worker threads (default `15`). |
| `--timeout` | HTTP timeout in seconds (default `5.0`). |
| `--delay` | Delay between requests in seconds (rate limiting). |
| `-o, --output` | Report output directory (default `reports`). |
| `--db` | SQLite history/triage database path (default `<output>/websentinel.db`). |
| `--format` | Report format: `all`, `md`, `json`, `html`, `sarif`. |
| `--fail-on` | Non-zero exit when non-suppressed findings reach this severity (CI/CD). |
| `--notify` | Send summary/diff alerts to `telegram`, `discord`, `slack`, `webhook`, or `all`. |
| `--watch` | Continuous monitoring loop: rescan every N minutes and alert on new/regressed findings. |
| `--web` | Launch the interactive web dashboard. |
| `--host`, `--port`, `--auth-token`, `--no-browser` | Dashboard bind address, port, optional Bearer auth token, and auto-open control. |

---

## Project Structure

```text
web-sentinel/
├── sentinel.py               # CLI entry point, pipeline orchestration, interactive menu
├── pyproject.toml            # Packaging (PEP 621)
├── core/
│   ├── http_client.py        # Keep-alive HTTP client, redirects, rate limiting, proxy tunneling
│   ├── config.py             # Ports, WAF signatures, wordlists, version constant
│   ├── ui.py                 # ANSI output, tables, UTF-8 output handling
│   ├── knowledge.py          # OWASP/CWE mapping and remediation guidance
│   ├── diff.py               # Scan-to-scan comparison (new/fixed/regressed)
│   ├── notify.py             # Telegram & Discord notifications
│   └── reporter.py           # Markdown, JSON, HTML & SARIF report generation
├── modules/
│   ├── subdomains.py         # Passive CT logs & wildcard-safe DNS resolution
│   ├── osint_sources.py      # Wayback, OTX, HackerTarget & RapidDNS (keyless)
│   ├── ports.py              # Banner-first TCP port scanner
│   ├── headers_tech.py       # Security headers, WAF, cookies & versions
│   ├── crawler.py            # Spider: HTML, forms, external JS & source maps
│   ├── fuzzer.py             # Soft-404-calibrated directory fuzzer
│   ├── misconfigs.py         # CORS, clickjacking & HTTP method audit
│   ├── templates_scanner.py  # Template engine with matchers & extractors
│   ├── threat_intel.py       # Shodan InternetDB & OSV.dev CVE hunter
│   └── dast_scanner.py       # Active DAST (SQLi, XSS, LFI, redirect, SSTI, cmd injection)
├── webui/
│   ├── server.py             # Dashboard: HTTP API, job queue & live console capture
│   └── static/               # Single-page app (no CDN, no external assets)
├── templates/                # 27 JSON detection rules
├── tests/                    # Offline unit & end-to-end tests
└── reports/                  # Generated scan reports
```

---

## Testing

The full suite runs offline against a local mock HTTP server — no internet access required:

```bash
python -m unittest discover -s tests -v
```

---

## Responsible Use

Web-Sentinel is intended for **authorized security testing and education only**. Scan only
systems you own or have explicit, written permission to assess. Several modules (fuzzing,
template scanning, and especially the active DAST audit) send intrusive requests that can
affect a target. You are solely responsible for complying with all applicable laws and for
the consequences of using this tool. The authors accept no liability for misuse.

---

## Contributing

Contributions are welcome. A few guidelines:

- Keep the **zero-dependency** rule — standard library only.
- Add or update tests under `tests/`; the suite must pass offline.
- New detection rules go in `templates/` as self-contained `.json` files.
- Follow the existing module structure and return shapes so results flow through the
  reporter and dashboard unchanged.

---

## License

Released under the [MIT License](LICENSE).
