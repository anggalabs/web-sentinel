<div align="center">

# Web-Sentinel 🛡️

**A modular web reconnaissance and vulnerability audit toolkit — pure Python, zero dependencies.**

[![Python](https://img.shields.io/badge/python-%E2%89%A5%203.8-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-none-success.svg)](#why-web-sentinel)
[![Version](https://img.shields.io/badge/version-6.0.0-informational.svg)](CHANGELOG.md)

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

- **Hybrid zero-dependency core.** Runs 100% on the Python standard library by default
  (nothing to install, works on Linux, macOS, Windows, Termux, and air-gapped CI), with
  optional extras (`yaml`, `http2`, `browser`) probed via `core/capabilities.py`.
- **Correlated pipeline (Modules 1–12).** Modules feed one another: detected technologies
  sharpen the fuzzer, discovered package/banner versions drive CVE lookups, crawled
  forms/OpenAPI/GraphQL/SPA vectors feed DAST, and auth contexts drive access-control checks.
- **Compliance-grade reporting.** Every finding is enriched with OWASP Top 10, OWASP API
  Top 10, OWASP ASVS v4.0, CWE, CVSS baseline, and redacted `curl` PoC reproducers, and
  exports to Markdown, JSON, self-contained HTML, SARIF 2.1.0, JUnit XML, and CSV.
- **Safe by default.** The web dashboard binds to localhost, supports optional `--auth-token`
  protection, validates the `Host` header, blocks cross-origin writes, and renders scan data
  strictly as text. Active injection tests are non-destructive and re-confirmed.

---

## Features

### Reconnaissance & Infrastructure
- **Subdomain enumeration & live HTTP probing (`httpx`-style)**: Passive CT logs (`crt.sh`),
  Wayback Machine, AlienVault OTX, HackerTarget, RapidDNS, wildcard-safe DNS, and live HTTP
  service probing (`modules/web_prober.py`) ranking `staging`/`dev`/`api`/`admin` hosts first.
- **Port & service scanning** with a banner-first probe for common web and infrastructure ports.
- **TLS/SSL & certificate audit** (Module 10): checks expiration, trust chain, SAN hostname
  matching, deprecated protocols/ciphers, and extracts SAN subdomains.
- **DNS hygiene & verified subdomain takeover** (Module 11): checks SPF, DMARC, CAA, NS
  redundancy, dangling CNAMEs, and HTTP body takeover fingerprints across 15+ cloud services.
- **Critical Hunt Mode (`--profile critical` / `--critical-hunt`)**: a high-signal pass over
  only the critical/high pathways — template exposures filtered to `critical,high` (packs
  `quick-wins/secrets-vcs/cloud-devops/api-graphql`), prioritised DAST injection (high-value
  `id/url/file/cmd/upload`/JSON-write vectors first), auth/BOLA/BOPLA audit, subdomain takeover,
  and explicit **exploit chaining** over existing findings (SSRF+cloud metadata, open
  redirect+OAuth, takeover+cookie scope, exposed secret+service, BOLA+excessive data). Defaults
  to modules `1,3,4,5,6,7,9,11,12`, 15 deep-scanned subdomains and 60 crawl pages; reports gain a
  Critical Hunt section (confirmed criticals, chains, coverage notes). Without two auth profiles
  (`--auth-profile` + `--auth-profile-secondary`) the report explicitly states cross-account
  BOLA/IDOR was **not** tested. Also available as the **Critical Hunt** preset/profile in the
  Web Dashboard.
  ```bash
  web-sentinel -t example.com --critical-hunt \
    --auth-profile primary.json --auth-profile-secondary secondary.json
  ```
- **Authenticated deep crawl (`--auth-crawl`)**: with primary/secondary auth profiles,
  crawls the post-login area (bounded, GET-only, destructive paths skipped) and harvests
  auth-only endpoints plus primary object IDs for DAST and cross-account BOLA. Auto-enabled
  in Critical Hunt when a profile is set. Discovery from JS bundles, lazy chunks, source
  maps, OpenAPI, GraphQL, and HAR/Burp imports is deduped, value-scored, and reported with
  per-source statistics.
- **Critical Checks (Module 12 phase, `--no-critical-checks` to skip)**: race condition,
  cache poisoning, password-reset poisoning, OAuth flow abuse, GraphQL mutation authz,
  WebSocket authz, JWT weak-secret (offline, masked), and second-order injection — all
  bounded, non-destructive, and differential/confirmed before claiming severity.
- **Operator OAST + Nuclei import**: `--oast-server https://oast.example.net
  --oast-token-env MY_OAST_TOKEN` polls an OAST server you own (nothing is sent anywhere
  by default); `--nuclei-templates path/to/templates/` imports the safe read-only subset
  of Nuclei community templates, rejecting unsafe/unsupported ones with reasons.
- **Bug Bounty Mode (`--profile bugbounty` / `--bounty`) & Tool Interop**: suppresses
  informational compliance noise, prioritizes deep subdomain scanning, and imports output from
  external tools (`--import-subdomains`, `--import-urls` from `subfinder`/`katana`/`gau`).

### Web & API analysis
- **Security headers (presence + policy quality), WAF, cookie flags & tech fingerprinting**,
  flagging permissive CSP/HSTS/XFO values and cross-referencing JS libraries & server banners
  against OSV.dev.
- **Concurrent spider, API & SPA crawler** seeded from `robots.txt`/`sitemap.xml`, parsing links,
  forms (with passive anti-CSRF checks), external JS & **lazy-loaded SPA chunks** (Next.js
  `_next/static/chunks`, Vite `modulepreload` / dynamic `import()`, Webpack `*.chunk.js`),
  exposed source maps (`.js.map`), hardcoded secrets (with Shannon entropy filtering), hidden
  query parameters (Arjun-style mining), **OpenAPI/Swagger schemas**, **GraphQL deep audit**
  (introspection, field suggestions, batching, alias-limit & cyclic query-depth checks),
  **active RFC 6455 WebSocket audit** (CSWSH `Origin` validation & unauthenticated handshake),
  and optional **Playwright SPA rendering** (`--spa`) + DOM sink checks.
- **Sensitive-file & directory fuzzing** with Soft-404 calibration and connection pooling.
- **Misconfiguration audit**: CORS reflection, clickjacking protection, risky HTTP methods
  (`OPTIONS`/`TRACE`), **Host Header / `X-Forwarded-Host` reflection**, and **authenticated
  `Cache-Control` hygiene**.

### Vulnerability & Auth Detection
- **Template engine v4** supporting both `.json` and Nuclei-compatible `.yaml`/`.yml` rules
  (with pure-Python `yaml_lite` fallback), `status`, `word`, `header`, `regex`, `size`,
  `duration`, `oast`, safe AST-based **`dsl`** matchers (`contains`, `icontains`, `regex`,
  `header_value`, `json_field`, `&&`/`||`/`!`), `negative` matchers, **`payloads` matrix**
  (`batteringram`, `pitchfork`, `clusterbomb`), **extractors**, **multi-step chained requests**,
  dynamic variables (`{{oast-url}}`), `--tags`/`--severity` filters, 9 curated packs (incl.
  `modern-cloud-ai`), `--update-templates`, custom `--templates-dir`, and strict schema/DSL
  validation — **75 bundled rules** (35 JSON + 40 YAML).
- **Threat intelligence**: Shodan InternetDB (keyless) and OSV.dev, with CVE severity
  derived from real CVSS scores.
- **Active DAST** against discovered parameters, forms (`GET`/`POST`), **REST path parameters**,
  and **OpenAPI/SPA JSON API bodies**:
  - SQL injection — error-based, **boolean-blind**, and **time-blind**
  - Reflected XSS, Path Traversal / LFI, Open Redirect
  - **Server-Side Template Injection (SSTI)**
  - **OS command injection** (time-based)
  - **SSRF (Cloud IMDSv1 + OAST Blind SSRF)** & **OAST Blind XXE** (`--oast-listen` / `--oast-url`)
  - **Critical-surface checks** (bounded, sequential, differential re-confirmation):
    **unrestricted file upload** (inert text marker only, dangerous filename extensions;
    never a webshell, RCE is never claimed without proof), **mass assignment** (benign marker
    field only — privilege fields in the schema are stripped from probe bodies and never set),
    and **prototype pollution** (`__proto__`/`constructor.prototype` with a unique inert key,
    confirmed only on a fresh-object differential).
  - Fast checks run concurrently; blind/time-based tests remain sequential and re-confirmed.
- **Authentication, JWT, OAuth2/OIDC & Access Control** (Module 12 + `core/auth.py`): declarative auth
  profiles (`headers`, `basic`, `bearer`, `form_login`, `json_login`, `multi_step`) with pre-login CSRF
  extraction & auto-`401` refresh, passive + **active JWT verification** (`alg:none`/tampered
  signature replay, `jwk`/`jku`/`x5u`), passive **OAuth2 / OIDC Discovery & JWKS hygiene**
  (`alg:none`, Implicit Flow, PKCE `S256`/`plain`, cleartext endpoints, private/symmetric JWK leaks),
  **API3:2023 Excessive Data Exposure (BOPLA)** sensitive property auditing, multi-context differential
  replay, **cross-account BOLA/IDOR**, optional **BFLA** write-method checks (`--authz-write-probes`),
  **GraphQL argument & nested-field access-control differential** (read-only query replay with primary
  ID harvesting), **active CSRF verification** (SameSite hygiene + opt-in `--csrf-verify`), and isolated
  **Session Fixation & Post-Logout Replay** checks (`--session-replay`).

### Reporting, Persistence & Extensibility
- Executive reports in **Markdown, JSON, HTML, SARIF 2.1.0, JUnit XML, and formula-safe CSV**
  with **Risk Score (0–100)**, **Compliance Scorecard**, **PoC `curl` commands**, and HTTP telemetry.
- **SQLite persistence & Checkpoint/Resume** (`websentinel.db`) for scan history, risk trend
  charts, finding triage (`open` / `false_positive` / `accepted_risk` / `fixed`), scheduled
  monitoring, and mid-scan `--resume <scan_id>`.
- **Official Plugin SDK** (`--plugins-dir` / `web_sentinel.plugins`) for custom `AuditPlugin` modules.
- **Config profiles** (`--config`) and **suppression baselines** (`--ignore`) respected by
  reports and `--fail-on`.
- **Enterprise Interactive Web Dashboard** (`--web`, zero external CDN assets, PWA-ready):
  Executive Security Posture Overview (`#/overview` with SVG Risk Gauge & KPIs), Global
  **Command Palette (`Ctrl+K`/`⌘K`)**, **Dark/Light Theme**, **Slide-Over Finding Inspector
  Drawer** (PoC `curl`, inline triage + notes & 1-click GitHub/GitLab/Jira issue export),
  **Plugins/HAR-Burp/Wordlists Hub (`#/hub`)**, native file pickers, adaptive desktop/tablet
  drawer + mobile bottom tab bar (`100dvh`, `safe-area-inset`, iOS anti-zoom, `@media print`),
  concurrent scans, real-time **SSE** console, JSON+YAML Template Playground, optional
  `--auth-token`, and Workspace Trends/Digests (`#/monitor`).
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
# Full automated audit (modules 1–12) with Markdown, JSON, HTML & SARIF reports
web-sentinel -t example.com --all

# Export all 6 formats including JUnit XML and CSV
web-sentinel -t example.com --all --format full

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
web-sentinel --web                                 # http://127.0.0.1:8765 (this computer only)
web-sentinel --web --lan                           # phone access: open the printed Phone URL
web-sentinel --web --port 9000 --no-browser -o out # custom port, no auto-open
```

The dashboard lets you choose modules via presets (including the high-signal **Bug Bounty**
preset), select `appsec`, `bugbounty`, or `critical` (Critical Hunt) audit profiles, configure OAST callbacks, declarative
auth profiles, external subdomain/URL imports, crawler limits, and scope exclusions, watch a
**live console**, cancel running scans, browse aggregated findings (with OWASP/CWE, PoC `curl`,
inline triage, and one-click `.websentinel-ignore.json` export), inspect per-module views
(including the **Live Web Prober** table and active JWT/BOLA metrics), saved reports, and the
template catalog. The **Attack Surface Topology** view (`#/topology`, shortcut `G`, also a
**Topologi** tab on every scan/report) draws target, subdomains, IPs, services, endpoints/APIs,
and findings as an interactive severity-coloured graph built from existing results. You can also
**compare a report against a previous scan** to see new, fixed, and regressed findings.

Keyboard shortcuts: `N` new scan · `S` scans · `R` reports · `T` templates · `M` monitor ·
`G` topology · `/` search · `1`–`5` switch result tabs · `?` help. The active tab and module are stored in
the URL, so back, refresh, and bookmarks return to the same view.

#### Open the dashboard from your phone (Android / iPhone)

The default `--web` binds `127.0.0.1`, so **only the same computer** can open it — a
phone browser can never reach `127.0.0.1` on your laptop. For phone access use LAN mode:

```bash
web-sentinel --web --lan
```

Then open the printed **Phone URL** (for example
`http://192.168.1.10:8765/?token=...`) in Chrome/Safari on the phone. Requirements:

- Phone and computer must be on the **same Wi-Fi** (disable mobile data / VPN on the
  phone if it will not connect, and avoid guest Wi-Fi with client isolation).
- Allow the **firewall** prompt (Windows Defender / macOS) for Python on private networks.
- LAN mode always requires a token: if you did not set `--auth-token <SECRET>` (or
  `WEBSENTINEL_UI_TOKEN`), one is **auto-generated** and embedded in the Phone URL.
  Opening that link once exchanges the token for an HttpOnly cookie and redirects to a
  clean URL, so the token does not stay in the address bar. Treat the Phone URL like a
  password — anyone on the Wi-Fi who has it can use the dashboard — and stop the server
  (`Ctrl+C`) when you are done.
- Host-header validation stays strict: private/LAN IPs and `*.local` names are accepted
  in LAN mode, public domain names (DNS rebinding) are rejected with `421`.

### Command-line automation

```bash
# Bug bounty high-signal scan importing subfinder/katana outputs
web-sentinel -t example.com --bounty --import-subdomains subs.txt --import-urls urls.txt --all

# Specific modules with auth header, cookie, rate limiting, and custom output dir
web-sentinel -t https://example.com -m 3,4,5,7,9 \
  -H "Authorization: Bearer TOKEN" --cookie "sid=abc" --delay 0.2 -o audit_out

# Custom wordlist routed through Burp Suite / OWASP ZAP
web-sentinel -t example.com -m 5 -w /path/to/common.txt -p http://127.0.0.1:8080

# Bulk scan with scope exclusions and faster (no blind tests)
web-sentinel -l targets.txt --all --exclude "/logout" --exclude "/admin/delete*" --no-blind
```

### CI/CD integration

Use the bundled reusable **GitHub Action** (`action.yml`) with automatic Delta SARIF upload, PR baseline diff gating, and GitHub Step Summary reporting:

```yaml
- name: Web-Sentinel Security Audit
  uses: anggalabs/web-sentinel@v5
  with:
    target: https://staging.example.com
    modules: "3,4,6,7,10,11,12"
    template-packs: "quick-wins,api-graphql,v4-dsl"
    async-http: "true"
    format: full
    diff-baseline: reports/baseline.json
    fail-on: high
    fail-on-new: "true"
    step-summary: "true"
    upload-sarif: "true"
```

Or run directly in any CI pipeline with SARIF, JUnit XML, or CSV reports:

```bash
web-sentinel -t example.com --all --format full --fail-on high --ignore .websentinel-ignore.json -o reports

# Generate or update a .websentinel-ignore.json baseline from SQLite triage or a JSON report
web-sentinel --export-ignore .websentinel-ignore.json --db reports/websentinel.db
web-sentinel --export-ignore .websentinel-ignore.json --from-report reports/report_example.com.json --severity low,info
web-sentinel --ignore .websentinel-ignore.json --ignore-add <FINGERPRINT> --ignore-reason "accepted-risk"
```

`--fail-on {critical,high,medium,low}` makes the process exit with a non-zero code when any
finding meets or exceeds the threshold.

### Notifications

Send a summary of the top findings to a chat channel after a scan:

```bash
export WEBSENTINEL_DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."
web-sentinel -t example.com --all --notify discord
```

| Channel | Required environment variables |
| :------ | :----------------------------- |
| Telegram | `WEBSENTINEL_TELEGRAM_TOKEN`, `WEBSENTINEL_TELEGRAM_CHAT` |
| Discord | `WEBSENTINEL_DISCORD_WEBHOOK` |
| Slack | `WEBSENTINEL_SLACK_WEBHOOK` |
| Generic Webhook | `WEBSENTINEL_WEBHOOK_URL` |

---

## Module Reference

Modules run in order (1 → 12) so results can be correlated downstream.

| # | Module | Type | Description |
|:-:| :----- | :--- | :---------- |
| 1 | Subdomain Enumeration | Passive | Multi-source OSINT (CT logs, Wayback, OTX, HackerTarget, RapidDNS) + wildcard-safe DNS. |
| 2 | Port & Service Scanner | Active | Banner-first probe of common web and infrastructure ports. |
| 3 | Security Headers & Tech | Passive | Security header presence + policy quality (`WEAK`), WAF, cookies & tech/banner versions. |
| 4 | Web Spider, Secrets & API | Active | Concurrent crawler, `robots.txt`/`sitemap.xml`, secrets, CSRF check, OpenAPI/GraphQL audit, param mining & optional SPA (`--spa`). |
| 5 | Sensitive Files & Fuzzer | Active | Directory/file fuzzing with Soft-404 calibration. |
| 6 | Misconfiguration Audit | Active | CORS, clickjacking, and risky HTTP methods (`OPTIONS`/`TRACE`) with PoC `curl`. |
| 7 | Template Scanner v4 | Active | 63 JSON & Nuclei-style YAML rules with payloads matrix, safe DSL matchers, extractors, multi-step requests, tags/severity filters & custom templates. |
| 8 | Threat Intelligence & CVE | Passive | Shodan InternetDB + OSV.dev (JS libs + server banners), CVSS-derived severity. |
| 9 | Active DAST Injection | Intrusive | SQLi (error/blind/time), XSS, LFI, open redirect, SSTI, cmd injection across GET/POST/JSON APIs. |
| 10 | TLS/SSL & Certificate Audit | Passive | Cert validity, trust chain, SAN subdomains, deprecated protocols & weak ciphers. |
| 11 | DNS & Email Security | Passive | SPF, DMARC, CAA, NS redundancy & passive dangling CNAME hygiene via DoH. |
| 12 | Auth, JWT & Access Control | Active | Passive JWT hygiene (`alg:none`, `exp`, PII) & multi-context differential access-control replay. |

Select modules with `-m` (e.g. `-m 3,4,7,12`) or run everything with `--all`.

---

## Detection Templates

Module 7 loads `.json`, `.yaml`, and `.yml` rules from `templates/` (and optional `--templates-dir`).
Each rule declares one or more requests, optional **`payloads` matrices** (`batteringram`, `pitchfork`,
`clusterbomb`), and matchers (`status`, `word`, `header`, `regex`, `size`, `duration`, `oast`, safe AST
`dsl`, `negative`), and may include **extractors** that pull values (versions, keys, tokens)
from matching responses.

The **63 bundled templates** (35 JSON + 28 Nuclei-compatible YAML) cover exposures such as
`.env`/`.git`/backup leaks, Terraform state, kubeconfig, Docker Compose/Registry, Elasticsearch,
Firebase, GraphQL/GraphiQL, Spring Boot Actuator (including diagnostic matrix rules), Go `pprof`,
ASP.NET/Spring config files, Laravel/Django/Werkzeug debug logs, Jenkins,
Grafana, Kibana, phpMyAdmin/Adminer, Kubernetes/Consul APIs, AWS/npm/PyPI credentials, SSH
private keys, `.DS_Store`, Prometheus metrics, Swagger/FastAPI docs, and WordPress exposures.

Drop a new `.json` or `.yaml` rule into `templates/`, validate with `--validate-templates`, or
fetch community packs with `--update-templates <URL>`.

---

## Reports

Reports are written to the output directory (`-o`, default `reports/`) with timestamped
filenames. Select formats with `--format {all,full,md,json,html,sarif,junit,csv}` (`all` writes
MD/JSON/HTML/SARIF; `full` exports all 6 including JUnit XML and CSV).

| Format | Purpose |
| :----- | :------ |
| **HTML** | Self-contained executive report with Compliance Scorecard, PoC `curl` & remediation. |
| **Markdown** | Portable report for tickets, wikis, and pull requests. |
| **JSON** | Machine-readable output with aggregated, enriched findings. |
| **SARIF** | SARIF 2.1.0 for GitHub Code Scanning and CI security ingestion. |
| **JUnit XML** | Test-suite integration for Jenkins, GitLab CI, and CI/CD dashboards. |
| **CSV** | Formula-injection-safe tabular export (`csv_safe`) for spreadsheets & GRC tools. |

Every finding carries severity, CVSS baseline, confidence tier, OWASP Top 10 / API Top 10 / ASVS
v4.0 mapping, CWE identifier, location, evidence, redacted `curl` PoC, and remediation advice.

---

## CLI Options

| Option | Description |
| :----- | :---------- |
| `-V, --version` | Print version and active capabilities (`yaml`, `http2`, `browser_spa`) and exit. |
| `-t, --target` | Target domain or URL. |
| `-l, --list` | File of targets (one per line) for bulk scanning. |
| `--config` | Reusable JSON scan configuration profile. |
| `--ignore` | Suppression baseline JSON file (`.websentinel-ignore.json`). |
| `--export-ignore`, `--from-report` | Export `.websentinel-ignore.json` from SQLite triage DB or a saved Web-Sentinel JSON report (supports `--severity`). |
| `--ignore-add`, `--ignore-reason` | Append finding fingerprint(s) (repeatable) to `--ignore` file (default `.websentinel-ignore.json`) and exit. |
| `--profile`, `--bounty`, `--critical-hunt` | Scan profile: `appsec` (full compliance), `bugbounty` (`--bounty`, high-signal noise filter), or `critical` (`--critical-hunt`, critical/high pathways + exploit chaining; default modules 1,3,4,5,6,7,9,11,12). |
| `--import-subdomains`, `--import-urls` | Ingest external subdomain/URL lists (`subfinder`, `amass`, `katana`, `gau`, `waymore`). |
| `--import-har`, `--import-burp` | Import real browser **HAR 1.2** or **Burp Suite XML** traffic to extract authenticated endpoints, forms, JSON API vectors, params & JWTs directly into DAST/AuthZ. |
| `--max-pages`, `--max-scripts` | Crawler page limit (default `30` / `60` in `bugbounty`) and JS bundle inspection cap (default `40`). |
| `--resume` | Resume an interrupted scan from SQLite checkpoint (`SCAN_ID`). |
| `--all` | Run all modules (1–12). |
| `-m, --modules`, `--list-modules` | Comma-separated module selection (e.g. `3,4,7,10,11,12`) or print the full 12-module catalog and exit. |
| `-w, --wordlist` | Custom wordlist for directory fuzzing. |
| `--wordlist-profile`, `--list-wordlists` | Use curated tech-adaptive built-in wordlist profile (`quick`, `api`, `cloud`, `backup`, `full`) or list profiles & counts. |
| `--scope-file` | Structured HackerOne/Bugcrowd-style JSON or text scope policy (`in_scope` / `!out_of_scope`) enforced across recon, crawl, DAST & AuthZ. |
| `--org-name`, `--report-title` | Client/organization branding & custom deliverable titles for HTML, Markdown, Executive Diff & Workspace reports. |
| `--export-issues`, `--issues-min-severity`, `--issues-dry-run`, `--issues-from-report` | Export fingerprint-deduped findings to **GitHub Issues**, **GitLab Issues**, or **Jira** (live or dry-run preview, online or from saved JSON report). |
| `--templates-dir` | Additional directory of custom JSON/YAML detection templates. |
| `--update-templates` | Download and validate a `.zip`/template bundle into `~/.websentinel/templates`. |
| `--plugins-dir`, `--plugin`, `--list-plugins`, `--validate-plugins`, `--new-plugin` | Discover, selectively filter (`--plugin <id>`), validate health, or scaffold runnable `AuditPlugin` (`.py`) modules. |
| `--tags`, `--severity` | Filter templates by comma-separated tags or severities. |
| `--template-pack`, `--packs-dir`, `--list-packs`, `--new-template` | Filter templates using built-in or custom JSON/YAML packs (`~/.websentinel/packs/` or manifest file), list packs & counts, or scaffold a validated Engine v4 YAML template. |
| `--validate-templates` | Validate all bundled and custom JSON/YAML templates and exit. |
| `--diff`, `--diff-reports` | Compare current scan against a baseline JSON (`--diff`) or compare two saved JSON reports offline (`--diff-reports`) and export Executive HTML, PR Markdown & Delta SARIF. |
| `--fail-on-new` | With `--diff`, exit non-zero (`2`) only when **new or regressed** findings meet `--fail-on`. |
| `--summary-md`, `--github-summary` | Write a compact GFM audit/diff summary to a file (`--summary-md`) or auto-append to `$GITHUB_STEP_SUMMARY` (`--github-summary`). |
| `--http2` | Enable HTTP/2 multiplexing (requires `web-sentinel[http2]`). |
| `--async-http` | Enable pure-stdlib `asyncio` concurrent HTTP batch worker across Live Prober, Crawler, Directory Fuzzer & Template Scanner. |
| `--profile-scan` | Print per-module wall/CPU timing, HTTP throughput & bottleneck hints after the scan. |
| `--spa` | Enable headless Playwright SPA crawler (requires `web-sentinel[browser]`). |
| `--auth-profile` | Primary auth profile JSON (`multi_step`/`form_login`/`json_login`/`bearer`/`basic`, supports `steps[]`, `pre_login_url` CSRF, `refresh_url` & `logout_url`). |
| `--auth-profile-secondary` | Secondary auth profile JSON for differential access-control & BOLA/IDOR checks (Module 12). |
| `--authz-write-probes` | Enable BFLA authorization probes (schema-synthesized benign body + unauthenticated differential) on OpenAPI `POST`/`PUT`/`PATCH`/`DELETE` endpoints. |
| `--csrf-verify` | Active CSRF token-enforcement probe: replay state-changing requests with a cross-site `Origin` and no anti-CSRF token (opt-in, cookie-auth only; Module 12). |
| `--session-replay` | Verify Session Fixation (`CWE-384`) & Post-Logout Session/Token Replay (`CWE-613`) using isolated clone sessions (opt-in; Module 12). |
| `--oast-url`, `--oast-poll-url` | External OAST callback server & optional polling URL for Blind SSRF/XXE/Template verification. |
| `--oast-listen`, `--oast-public-url` | Start built-in pure-stdlib HTTP OAST listener (e.g. `127.0.0.1:8899`) and optional public URL override. |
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
| `--db` | SQLite history/triage/checkpoint database path (default `<output>/websentinel.db`). |
| `--workspace`, `--list-workspaces`, `--workspace-report`, `--workspace-trends`, `--workspace-digest` | Assign scans to a multi-target SQLite workspace, view rollup risk scores or per-target remediation trends, export consolidated HTML/MD/JSON reports, or send/preview consolidated workspace digests via `--notify`. |
| `--format` | Report format: `all`, `full`, `md`, `json`, `html`, `sarif`, `junit`, `csv`, `sbom` (CycloneDX 1.5 `.cdx.json` + VEX, also included in `full`). |
| `--fail-on` | Non-zero exit when non-suppressed findings reach this severity (CI/CD). |
| `--notify` | Send summary/diff alerts to `telegram`, `discord`, `slack`, `webhook`, or `all`. |
| `--watch` | Continuous monitoring loop: rescan every N minutes and alert on new/regressed findings. |
| `--web` | Launch the interactive web dashboard. |
| `--host`, `--port`, `--auth-token`, `--no-browser` | Dashboard bind address, port, optional Bearer auth token, and auto-open control. |
| `-q, --quiet`, `--no-color` | Minimal output (suppress banner/headers, emit compact 1-line summary) or disable ANSI colors (also honors `NO_COLOR`). |

---

## Project Structure

```text
web-sentinel/
├── sentinel.py               # CLI entry point, pipeline orchestration (1–12), interactive menu
├── pyproject.toml            # Packaging (PEP 621, zero-dep core + optional extras)
├── Dockerfile                # Multi-stage non-root container image
├── action.yml                # Reusable GitHub Action with Delta SARIF, PR diff & Step Summary
├── AGENTS.md                 # Static architecture, invariants & cross-agent handoff protocol
├── CLAUDE.md                 # Claude Code entry point (@AGENTS.md + @HANDOFF.md)
├── GEMINI.md                 # Gemini CLI / Antigravity entry point
├── HANDOFF.md                # Active session state (<= 60 lines) for cross-agent switching
├── core/
│   ├── async_http.py         # Pure-stdlib asyncio HTTP batch worker & concurrent prober
│   ├── auth.py               # Declarative Auth Profile Engine (form/json login, bearer, basic)
│   ├── baseline.py           # Dynamic Baseline Diffing engine (masks timestamps/UUIDs/CSRF/nonces)
│   ├── capabilities.py       # Optional extras probing (yaml, http2, browser_spa)
│   ├── checkpoint.py         # Mid-scan SQLite checkpoint save/restore (--resume)
│   ├── concurrency.py        # ScanThreadPool & cooperative ScanCancelled
│   ├── config.py             # Ports, WAF signatures, wordlists, version constant
│   ├── config_profile.py     # JSON scan profiles & .websentinel-ignore.json suppression
│   ├── coverage.py           # WAF / rate-limit / error scan coverage health monitor
│   ├── diff.py               # Scan-to-scan comparison & Executive HTML/MD/Delta SARIF diff exporters
│   ├── dsl.py                # Safe pure-Python AST DSL matcher evaluator (zero eval)
│   ├── http_client.py        # Keep-alive HTTP client, HTTP/2 adapter, PoC curl builder
│   ├── issues.py             # Fingerprint-deduped GitHub/GitLab/Jira issue tracker exporter
│   ├── knowledge.py          # OWASP/API/ASVS/CWE/CVSS mapping and remediation guidance
│   ├── monitor.py            # Continuous monitoring (--watch) & dashboard schedule runner
│   ├── notify.py             # Telegram, Discord, Slack & Generic Webhook notifications
│   ├── oast.py               # Pure-stdlib OAST callback listener & external poller
│   ├── plugin_loader.py      # AuditPlugin SDK (--plugins-dir & entry points)
│   ├── profiler.py           # Per-module timing, HTTP throughput & bottleneck scan profiler
│   ├── reporter.py           # Markdown, JSON, HTML, SARIF, JUnit XML & CSV exporters
│   ├── scope.py              # Unified URL scope, --exclude matcher & --scope-file policy engine
│   ├── secrets.py            # Entropy-filtered hardcoded secret detector
│   ├── storage.py            # Thread-safe SQLite store (workspaces, scans, findings, triage, schedules)
│   ├── ui.py                 # ANSI output, tables, UTF-8 output handling
│   └── yaml_lite.py          # Pure-Python YAML subset parser with PyYAML delegation
├── modules/
│   ├── subdomains.py         # Passive CT logs & wildcard-safe DNS resolution
│   ├── osint_sources.py      # Wayback, OTX, HackerTarget & RapidDNS (keyless)
│   ├── ports.py              # Banner-first TCP port scanner
│   ├── headers_tech.py       # Security headers quality, WAF, cookies & versions
│   ├── crawler.py            # Spider: HTML, forms, external JS, secrets & source maps
│   ├── param_miner.py        # Hidden query parameter mining
│   ├── api_audit.py          # OpenAPI 3.0/3.1 ($ref/allOf/oneOf/webhooks), async discovery & GraphQL audit
│   ├── spa_crawler.py        # Optional Playwright SPA crawler & DOM sink scanner
│   ├── fuzzer.py             # Soft-404-calibrated directory fuzzer
│   ├── misconfigs.py         # CORS, clickjacking & HTTP method audit
│   ├── templates_scanner.py  # Template Engine v4 (JSON + YAML, payloads matrix, DSL, multi-step)
│   ├── threat_intel.py       # Shodan InternetDB & OSV.dev CVE hunter
│   ├── dast_scanner.py       # Active DAST (context-aware XSS, SQLi, LFI, redirect bypass, SSTI, SSRF, XXE, cmdi)
│   ├── tls_audit.py          # TLS/SSL cert & cipher audit
│   ├── dns_audit.py          # DoH SPF/DMARC/CAA, dangling CNAMEs & verified subdomain takeover
│   ├── auth_audit.py         # JWT hygiene, active alg:none proof, BOLA/IDOR, BFLA, GraphQL AuthZ & CSRF
│   └── web_prober.py         # Live subdomain HTTP/HTTPS prober & bug bounty priority ranker
├── webui/
│   ├── server.py             # Dashboard v3: HTTP API, JobManager, SSE live stream
│   └── static/               # Single-page app (no CDN, no external assets)
├── templates/                # 63 detection rules (35 JSON + 28 Nuclei-style YAML)
├── benchmarks/               # Offline Precision/Recall & False-Positive Trap benchmark harness
├── scripts/                  # Cross-platform verification & auto-handoff helpers
├── tests/                    # Offline unit & end-to-end tests
└── reports/                  # Generated scan reports
```

---

## Testing & Accuracy Benchmarks

The full unit suite and offline Precision/Recall accuracy benchmark run locally against ephemeral mock servers — no internet access required:

```bash
python scripts/verify.py
# Scientific Precision / Recall / False-Positive Trap Suppression scorecards:
python benchmarks/accuracy_benchmark.py --min-precision 95 --min-recall 90
python benchmarks/realworld_benchmark.py --suite all --min-precision 95 --min-recall 95 --min-critical-recall 100
# Local live validation (localhost replica through the live path; not upstream):
python benchmarks/realworld_benchmark.py --suite all --local-live --min-critical-recall 100
# Live external target mode (run Juice Shop/DVWA/crAPI yourself, e.g. via Docker;
# see --help for commands — the harness never starts Docker):
# python benchmarks/realworld_benchmark.py --suite juiceshop --url http://127.0.0.1:3000 --min-critical-recall 80

### crAPI critical-capture benchmark

Offline (no Docker/internet, deterministic replica):
`python benchmarks/realworld_benchmark.py --suite crapi --min-critical-recall 100`

Live OWASP crAPI (run it yourself; the harness never starts Docker):
1. Start crAPI per the upstream OWASP crAPI docs and create two test users.
2. Save `primary.json` / `secondary.json` auth profiles, e.g.
   `{"type": "json_login", "login_url": "/identity/api/auth/login", "payload": {"email": "alice@example.com", "password": "<password>"}, "token_json_path": "token", "verify_url": "/identity/api/v2/user/dashboard", "logout_url": "/identity/api/auth/logout", "logout_method": "POST"}`
   (secondary: same shape for the second user, without logout).
3. `python benchmarks/realworld_benchmark.py --suite crapi --url http://127.0.0.1:8888 --auth-profile primary.json --auth-profile-secondary secondary.json --min-critical-recall 80 --json reports/crapi-live.json`

Live mode sends DAST probes and BFLA write probes; only point it at your own
crAPI instance or another explicitly authorized target. The scorecard reports
overall, critical-only, and high+critical Precision/Recall/F1;
`--min-critical-recall` (default 80) exits non-zero below the gate.
# or run unit tests directly:
python -W error::ResourceWarning -m unittest discover -s tests -v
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

- Keep the **core 100% pure Python stdlib** — new third-party integrations belong behind optional extras and `core/capabilities.py`.
- Add or update tests under `tests/`; the suite must pass offline with `-W error::ResourceWarning`.
- New detection rules go in `templates/` as self-contained `.json` or `.yaml` files (verified with `--validate-templates`).
- Follow the existing module structure and return shapes so results flow through the reporter and dashboard unchanged.
- Update `HANDOFF.md` at the end of AI-assisted sessions to keep multi-agent handoffs lightweight.

---

## License

Released under the [MIT License](LICENSE).
