# Changelog

All notable changes to Web-Sentinel are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **CLI Baseline & Suppression Management (`core/config_profile.py`, `sentinel.py`)**: Added `--export-ignore` (exporting `.websentinel-ignore.json` from SQLite triage or `--from-report <report.json>` with optional `--severity` filter) and `--ignore-add` / `--ignore-reason` for direct fingerprint baseline maintenance without manual JSON editing.
- **Web Dashboard v5.2 Feature Parity (`webui/server.py`, `webui/static/app.js`)**:
  - Exposed `--profile bugbounty` / `appsec`, `Bug Bounty` module preset, crawler caps (`max_pages`, `max_scripts`), declarative `auth_profile` & `auth_profile_secondary` (strictly redacted from summaries and never saved to `localStorage`), `--authz-write-probes`, OAST settings (`oast_url`, `oast_poll_url`, `oast_listen`, `oast_public_url` with guaranteed cleanup in `finally:`), and external subdomain/URL imports.
  - Added `GET /api/triage/export-ignore` endpoint (with `?dl=1` attachment mode) and one-click `.websentinel-ignore.json` export buttons in both the Findings triage toolbar and Monitoring view.
  - Added `'Live Web Prober'` module renderer (priority-ranked HTTP/HTTPS service table), updated Module 12 UI to show `JWT Active Probes`, `BOLA/IDOR Probes`, and replay `Method`, and synchronized stale module descriptions (`Template Scanner v3 (60 Rules)`).

## [5.2.0] - 2026-12-08 — Bug Bounty Engine Upgrade

### Added
- **Bug Bounty Profile (`--profile bugbounty` / `--bounty`, `core/reporter.py`)**: Filters low-signal compliance/informational noise (missing headers, cookie flags, SPF/DMARC, 403 paths, unverified banner CVEs) while prioritizing exploitable vulnerabilities and deeper subdomain/crawl limits.
- **Live Subdomain HTTP Prober (`modules/web_prober.py`)**: Probes active subdomains over HTTP/HTTPS, extracts status, title, tech, and ranks `staging`/`dev`/`api`/`admin`/`auth-gated` targets first before deep scanning.
- **HTTP-Verified Subdomain Takeover (`modules/dns_audit.py`)**: Verifies cloud CNAMEs against 15+ unclaimed service body fingerprints (`GitHub Pages`, `S3`, `Heroku`, `Azure`, `Netlify`, `Vercel`, `Fastly`, etc.) to report confirmed `CRITICAL` takeovers.
- **External Recon Interop (`--import-subdomains`, `--import-urls`, `sentinel.py`)**: Ingests `subfinder`/`amass`/`katana`/`gau`/`waymore` outputs directly into the correlated scan pipeline.

### Improved
- **Deep JS, Next.js & SourceMap Mining (`modules/crawler.py`)**: Extracts modern relative routes, normalized template-literal paths, cross-subdomain URLs, Next.js `__NEXT_DATA__` routes/secrets, and `.js.map` `sourcesContent` secrets without the 64 KB truncation limit.
- **SPA-Safe Fuzzer & Expanded Wordlists (`modules/fuzzer.py`, `core/config.py`)**: Suppresses SPA `index.html` catch-all 200 responses on non-HTML sensitive files (`.env`, `.git/HEAD`), verifies `.git/HEAD`/`KEY=VAL` content, and expands built-in subdomain (~100) and sensitive path (~90) lists.
- **Context-Aware DAST (`modules/dast_scanner.py`)**: Detects HTML attribute and inline `<script>` JS string XSS breakouts, `//` and `@` Open Redirect bypasses, multi-OS/filter-bypass LFI, ORM/NoSQL SQLi errors, WAF `403`/`406` short-circuiting, and stops root fallback parameter spam when real vectors exist.

## [5.1.0] - 2026-12-08

### Added
- **Out-of-Band (OAST) Engine (`core/oast.py`, `--oast-listen`, `--oast-url`, `--oast-poll-url`)**: Pure-stdlib HTTP callback listener and external OAST polling integrated into DAST (Blind SSRF, Blind XXE) and Template Engine v3 (`{{oast-url}}`, `type: oast` matcher).
- **DAST SSRF & REST Path Vectors (`modules/dast_scanner.py`)**: Added Cloud IMDSv1 SSRF detection, OAST Blind SSRF/XXE probes, and REST `{param}` path-segment injection support.
- **OpenAPI YAML Support (`modules/api_audit.py`)**: Discovers and parses `/openapi.yaml` & `/swagger.yaml` specs via `core/yaml_lite.py`, extracting path-parameter vectors, resource templates, and write operations.
- **Resilient Auth Macros (`core/auth.py`, `core/http_client.py`)**: Added pre-login anti-CSRF token extraction (`pre_login_url`) and automatic HTTP `401` session refresh/retry (`refresh_url` or login macro re-execution).
- **Module 12 Advanced AuthZ & Active JWT Proof (`modules/auth_audit.py`)**: Added active JWT verification (`alg:none` forgery & tampered-signature replay on auth-enforcing endpoints), untrusted `jwk`/`jku`/`x5u` header detection, cross-account BOLA/IDOR auditing (with JSON collection ID harvesting), and opt-in BFLA write-method checks (`--authz-write-probes`).

## [5.0.0] - 2026-12-08

### Added
- **Hybrid Core Architecture (`core/capabilities.py`, `pyproject.toml`)**: Core remains 100% pure Python stdlib (`dependencies = []`), while optional extras (`pip install "web-sentinel[yaml,http2,browser]"`) unlock full PyYAML 1.2, HTTP/2 multiplexing (`httpx`), and Playwright headless SPA rendering.
- **Official Plugin SDK (`core/plugin_loader.py`)**: Load custom `AuditPlugin` modules from `--plugins-dir` or Python `web_sentinel.plugins` entry points without forking.
- **Template Engine v3 — Nuclei-Compatible YAML (`core/yaml_lite.py`, `modules/templates_scanner.py`)**: Native support for `.json`, `.yaml`, and `.yml` templates (with built-in zero-dep YAML subset parser fallback), Nuclei-style schema normalization, `--update-templates <url>` rule updater, and **25 new YAML rules (60 bundled templates total)**.
- **Auth Profile & Login Macro Engine (`core/auth.py`)**: Declarative JSON auth profiles supporting `headers`, `basic`, `bearer`, `form_login`, and `json_login` flows with token extraction, session verification, and dual-role contexts.
- **Module 12 — Authentication, JWT Hygiene & Access-Control Differential Audit (`modules/auth_audit.py`)**: Passive JWT security audit (`alg:none`, missing/expired/long `exp`, sensitive claims) + multi-context differential endpoint replay for OWASP API1 / A01 Broken Access Control.
- **GraphQL Deep Audit & OpenAPI Security Coverage (`modules/api_audit.py`)**: Detects GraphQL introspection, field-suggestion schema disclosure, query batching acceptance, and OpenAPI write operations missing declared security schemes.
- **Optional Headless SPA Crawler & DOM Sink Hygiene (`modules/spa_crawler.py`, `--spa`)**: Optional Playwright integration to render React/Vue/Next.js SPAs, intercept XHR/Fetch JSON API calls into DAST vectors, and scan risky DOM sinks.
- **Checkpoint & Resume (`core/checkpoint.py`, `--resume <scan_id>`)**: Persists mid-scan correlated context to SQLite after each module so interrupted CLI or Web Dashboard scans can resume without repeating completed modules.
- **Enterprise Compliance, PoC `curl` Reproducers & New Exporters (`core/knowledge.py`, `core/reporter.py`, `core/http_client.py`)**: Every finding is enriched with OWASP Top 10, OWASP API Top 10 (2023), OWASP ASVS v4.0 control IDs, CVSS baseline, confidence tier, and secret-redacted `curl` PoC commands. Added `--format junit` (JUnit XML) and `--format csv` (formula-injection safe) plus Executive HTML Compliance Scorecard.
- **DevSecOps Distribution**: Production multi-stage `Dockerfile`, reusable GitHub Action (`action.yml`), and GHCR publish workflow (`.github/workflows/docker.yml`).
- **Web Dashboard v3 (`webui/`)**: Active capabilities pill, Compliance Scorecard bar, Copy PoC `curl` blocks, Checkpoint Resume panel, Module 12 / GraphQL / SPA renderers, and JSON+YAML Template Playground.

## [4.0.0] - 2026-12-07

### Added
- **HTTP Client v2**: bounded response reading (`max_bytes` OOM protection), adaptive 429/503 `Retry-After` throttling & retries, automatic thread-safe Cookie Jar, cooperative `cancel_event`, and per-scan HTTP telemetry (`requests`, `errors`, `retries`, `throttled`, `avg_latency_ms`, `rps`).
- **Module 10 — TLS/SSL & Certificate Security Audit** (`modules/tls_audit.py`): checks cert expiry, chain trust/self-signed, hostname/SAN match, deprecated TLS protocols, weak cipher suites, and feeds SAN subdomains back into the pipeline.
- **Module 11 — DNS & Email Security Hygiene** (`modules/dns_audit.py`): DoH-based audit of SPF, DMARC, CAA, MX/NS redundancy, and passive dangling CNAME hygiene checks on discovered subdomains.
- **API-Aware Discovery & JSON Body DAST** (`modules/api_audit.py`, `modules/dast_scanner.py`): automatically discovers and parses OpenAPI 3.x / Swagger 2.0 specs into structured `application/json` body vectors for DAST.
- **Template Engine v2** (`modules/templates_scanner.py`): multi-step chained requests (`requests: [...]`), dynamic variables (`{{Hostname}}`, `{{BaseURL}}`, extracted vars), `size` and `duration` matchers, `--tags` / `--severity` filters, custom `--templates-dir`, `--validate-templates`, plus 8 new bundled rules (35 total).
- **SQLite Persistence & Risk Scoring** (`core/storage.py`): stores scan history, findings, risk scores, finding triage (`open` / `false_positive` / `accepted_risk` / `fixed`), risk trends, and recurring monitoring schedules.
- **Continuous Monitoring & Watch Mode** (`core/monitor.py`, `--watch <minutes>`): periodic scanning with automatic baseline diffing and targeted alerts (Telegram, Discord, Slack, Generic JSON Webhook) only on new or regressed findings.
- **Config Profiles & Suppression Baselines** (`core/config_profile.py`): reusable `--config profile.json` and `.websentinel-ignore.json` (`--ignore`) respected by reports and CI `--fail-on`.
- **Web Dashboard v2** (`webui/`): concurrent multi-scan worker pool with thread-scoped console routing, real-time **Server-Sent Events (SSE)** log streaming, inline finding triage, Monitoring & pure-SVG Risk Trend view (`#/monitor`), Template Playground/Validator, and optional `--auth-token` protection.
- **Crawler & Security Header Upgrades**: concurrent BFS crawler with `robots.txt`/`sitemap.xml` seeding, passive anti-CSRF check on POST forms, multi-page JS version extraction, multi-endpoint parameter mining, Shannon entropy secret filtering (`core/secrets.py`), and Security Header policy quality inspection (`WEAK` CSP/HSTS/XFO/Referrer-Policy).

### Fixed
- Fixed overly broad `--exclude` matching via unified `core/scope.py`.
- Fixed DAST finding deduplication to key by `(type, method, path, param)` instead of dropping duplicate parameter names across different endpoints.
- Wired `banner_versions` into OSV.dev CVE lookup, rendered Template `extracted` values in reports, routed OSINT/notifications through `PersistentSession` (respecting `--proxy`), and enabled cooperative mid-module cancellation.

## [3.2.1] - 2026-12-07

### Changed
- Rewrote the README and project documentation in professional English (the PyPI project
  page updates with this release, since package metadata is immutable per version).

## [3.2.0] - 2026-12-07

### Added
- **Web Dashboard** (`--web`): interactive, zero-dependency browser UI with module presets, live console, cancel, aggregated findings (filter/search/sort), per-module views, saved-report browser, template catalog, keyboard shortcuts, and deep-linkable tabs.
- **Scan-to-scan comparison**: see new / fixed / regressed findings versus a previous report, in the dashboard and via `core/diff`.
- **Passive OSINT sources** (no API key): Wayback Machine, AlienVault OTX, HackerTarget, RapidDNS. Historical Wayback URLs feed the DAST module.
- **Subdomain deep scan**: live subdomains are auto-scanned with Template + Headers audits, bounded by `--max-sub-scan`.
- **Expanded DAST**: blind time-based & boolean SQL injection, Server-Side Template Injection (SSTI), and time-based OS command injection — all non-destructive (sleep/arithmetic only) with re-confirmation to cut false positives. Toggle with `--no-blind`.
- **Detection templates**: 15 → 27, plus matcher **extractors** (pull versions/keys from responses). New rules cover Laravel debug, Jenkins, Grafana, phpMyAdmin/Adminer, Kubernetes API, AWS credentials, SSH private keys, Spring Actuator heapdump, `.DS_Store`, Prometheus metrics, and more.
- **Remediation knowledge base**: every finding is enriched with OWASP Top 10 + CWE references and fix guidance (Markdown, HTML, and dashboard).
- **SARIF 2.1.0 export** (`--format sarif`) for GitHub code scanning / CI ingestion.
- **CI/CD controls**: `--fail-on {critical,high,medium,low}` sets a non-zero exit code; `-l/--list` for bulk multi-target scans.
- **Scope control**: `--exclude '<glob>'` keeps the crawler and DAST away from dangerous paths (e.g. `/logout`).
- **Notifications**: `--notify telegram|discord|all` sends a scan summary (credentials via environment variables).

### Changed
- CVE severity is now derived from the real OSV CVSS score instead of a hardcoded `HIGH`.
- Directory-fuzzer hits are aggregated into the normalized findings list.
- Packaging moved to PEP 621 `pyproject.toml` (single source of truth); `setup.py` removed.

### Fixed
- `pip install` now ships `core`, `modules`, `webui/static`, and all templates, and the console entry point works from an installed package.
- UTF-8 output is forced, preventing `UnicodeEncodeError` on legacy Windows consoles and when output is piped to a file.

## [3.1.0] - 2026

### Added
- Unified Keep-Alive HTTP client, Soft-404 calibration, correlated crawler → DAST → CVE pipeline, HTML report, and the offline test suite.

[5.2.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v5.2.0
[5.1.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v5.1.0
[5.0.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v5.0.0
[4.0.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v4.0.0
[3.2.1]: https://github.com/anggalabs/web-sentinel/releases/tag/v3.2.1
[3.2.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v3.2.0
[3.1.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v3.1.0
