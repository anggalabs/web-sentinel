# AGENTS.md — Web-Sentinel Project Memory & Engineering Guidelines

This file carries persistent architectural context, invariants, and workflow conventions for **Web-Sentinel** across machines and agent sessions.

---

## 1. Project Overview & Positioning

- **Repository**: `https://github.com/anggalabs/web-sentinel`
- **PyPI Package**: `web-sentinel` (latest published: **`v6.0.0`**)
- **Container Image**: `ghcr.io/anggalabs/web-sentinel`
- **Positioning**: Industry-grade modular Web/API Security Audit & Reconnaissance Platform serving **both Pentesters/Bug Bounty Hunters and AppSec/DevSecOps CI teams**.
- **User Preferences**:
  - Primary communication language: **Bahasa Indonesia** (technical terms in English are fine; keep replies concise and direct).
  - Documentation (`README.md`, `CHANGELOG.md`) and code comments/docstrings: **English** (or matching existing module style).

---

## 2. Core Architectural Rule: Hybrid Zero-Dependency Core

1. **Core MUST remain 100% pure Python standard library (`dependencies = []`, Python ≥ 3.8)** so `pip install web-sentinel` works out of the box on Linux, macOS, Windows, Termux (Android), and air-gapped CI environments.
2. **Optional Extras** (declared in `pyproject.toml` under `[project.optional-dependencies]`):
   - `yaml`: `PyYAML>=6.0` (fallback: built-in pure-Python `core/yaml_lite.py`)
   - `http2`: `httpx[http2]>=0.27` (fallback: stdlib `http.client` HTTP/1.1 keep-alive)
   - `browser`: `playwright>=1.45` (fallback: static concurrent crawler + DOM sink scanner)
   - `all`: installs all three extras
3. **Graceful Degradation**: Every optional capability MUST be probed via `core/capabilities.py` (`detect_capabilities()`) and never fail with an unhandled `ImportError`.

---

## 3. Codebase Map (v6.0.0)

### Entry Point
- `sentinel.py` — CLI entry point, grouped `--help` (`build_arg_parser`), `ScanContext`, Modules 1–12 pipeline, grouped interactive menu, `--list-modules`, `-q`/`--quiet`, `--no-color`, `--profile bugbounty`/`--bounty`, `--profile critical`/`--critical-hunt` (Critical Hunt: modules 1,3,4,5,6,7,9,11,12, template severities critical/high, prioritised DAST vectors/hosts, `finalize_critical_hunt` chaining+summary into reports), `--import-subdomains`/`--import-urls`/`--import-har`/`--import-burp` (`ingest_subdomains`/`ingest_urls`/`ingest_har`/`ingest_burp`), `--scope-file`, `--wordlist-profile`/`--list-wordlists`, `--config`, `--ignore`, `--export-ignore`/`--from-report`, `--ignore-add`/`--ignore-reason`, `--diff`/`--diff-reports`/`--fail-on-new`, `--summary-md`/`--github-summary`, `--workspace`/`--list-workspaces`/`--workspace-report`/`--workspace-trends`/`--workspace-digest`, `--export-issues`/`--issues-min-severity`/`--issues-dry-run`/`--issues-from-report`, `--org-name`/`--report-title`, `--resume`, `--plugins-dir`/`--plugin`/`--list-plugins`/`--validate-plugins`/`--new-plugin`, `--template-pack`/`--packs-dir`/`--list-packs`/`--new-template`, `--update-templates`, `--validate-templates`, `--oast-url`/`--oast-listen`, `--authz-write-probes`, `--csrf-verify`, `--session-replay`, `--async-http`, `--profile-scan`, `--watch`, `--web`.

### Core Engine (`core/`)
- `core/ui.py` — Pure-stdlib responsive terminal UI design system (`banner`, `print_header`, `print_kv_panel`, `print_audit_summary`, width-aware ANSI-safe `print_table`, `LiveProgress` TTY bar, semantic `severity_badge`, `configure_ui`, `NO_COLOR`/`--no-color`/`--quiet` support preserving ANSI for Web UI `StdoutRouter`).
- `core/critical.py` — Pure-stdlib Critical Hunt logic (no probing): profile data (`critical_hunt_profile`), host/DAST-vector prioritisation, exploit chaining over existing findings (`build_critical_chains`, confidence capped, deduped, evidence-required), and summary/coverage notes (`build_critical_summary`, explicit BOLA-not-tested note without two auth contexts) + Markdown renderer.
- `core/topology.py` — Pure-stdlib read-only attack-surface graph builder (`build_topology`) mapping existing module results + aggregated findings to `{nodes, edges, summary}` (target/host/ip/service/endpoint/finding/group, severity rollup, 140-node cap with "+N lainnya" groups); served via `GET /api/jobs/<id>/topology` & `GET /api/reports/<name>/topology`, rendered as zero-CDN SVG (`#/topology`, Topologi result tab) with `createElementNS`/`textContent` only.
- `core/discovery.py` — Authenticated deep crawl (`run_authenticated_crawl`, GET-only, bounded refresh, auth-only/primary-object harvesting) + aggressive JS/source-map/OpenAPI/GraphQL/HAR/Burp discovery (`DiscoveryCollector`, `merge_discovery_results`, per-source stats, value scoring); wired via `--auth-crawl` (auto in Critical Hunt with auth profiles).
- `modules/critical_checks.py` — Bounded non-destructive differential critical checks (`run_critical_checks`): race (declared benign candidates only), cache poisoning (unique cache-buster), password-reset poisoning (GET-only, no reset requested), OAuth flow, GraphQL mutation authz (benign allowlist only), WebSocket authz, JWT weak secret (offline, masked), second-order injection; runs in Module 12 (`--no-critical-checks` skips), findings aggregate via the `Critical Checks` reporter module.
- `core/nuclei_import.py` + `core/oast.py` — Safe read-only Nuclei subset import (`--nuclei-templates`, rejects unsafe/unsupported with reasons, dedupes vs bundled, `{{interactsh-url}}` -> operator OAST) and operator-configured external OAST (`--oast-server`/`--oast-token-env`, token redacted, off by default).
- `core/sbom.py` — Pure-stdlib CycloneDX 1.5 SBOM + VEX JSON exporter (`build_cyclonedx_sbom`, `.cdx.json`) mapping JS libs (`pkg:npm`), server banners, tech stack, OpenAPI/GraphQL/WebSocket `services[]`, OSV CVEs & high-signal findings.
- `core/traffic_import.py` — Pure-stdlib HAR 1.2 JSON & Burp Suite XML traffic importer (`parse_har_data`, `parse_burp_xml_data`, `summarize_traffic_bundle`, `<!ENTITY>` guard) extracting authenticated URLs, forms, JSON API vectors, params & JWTs.
- `core/config.py` — `VERSION` (keep in sync with `pyproject.toml`), default timeouts/threads, ports, WAF signatures, built-in wordlists & 5 curated tech-adaptive `WORDLIST_PROFILES` (`get_wordlist_profile`, `list_wordlist_profiles`).
- `core/capabilities.py` — Detects installed optional extras (`yaml`, `http2`, `browser_spa`).
- `core/baseline.py` — Pure-stdlib Dynamic Baseline Diffing engine (`normalize_dynamic_body`, `capture_endpoint_baseline`, `build_baseline_from_responses`, `is_meaningful_diff`) masking timestamps/UUIDs/CSRF/nonces/hex IDs and learning volatile line skeletons/prefixes to eliminate false positives on dynamic endpoints.
- `core/coverage.py` — Pure-stdlib WAF / Rate-Limit / Scan Coverage Monitor (`is_waf_block_response`, `assess_scan_coverage`) reporting `COMPLETE` / `DEGRADED` / `BLOCKED`, `coverage_score` (0–100), and actionable operator warnings across CLI, reports, CI summaries, and Web Dashboard.
- `core/http_client.py` — `PersistentSession` (keep-alive pool, bounded `max_bytes` reads, 429/503 `Retry-After` adaptive throttling, thread-safe Cookie Jar, `HttpTelemetry` with `waf_blocks` tracking, optional HTTP/2 via `httpx`, cooperative `cancel_event`) + `build_curl_reproducer()` (redacts `Authorization`/`Cookie`/`X-Api-Key`).
- `core/async_http.py` — Pure-stdlib `asyncio` concurrent HTTP/1.1 batch worker (`run_async_batch`, `run_async_probe_groups`) with bounded semaphore concurrency, chunked/gzip decoding, deterministic socket cleanup, `cancel_event`, and shared `HttpTelemetry`.
- `core/dsl.py` — Safe pure-Python AST-based DSL matcher evaluator (`validate_dsl_expression`, `eval_dsl_expression`, zero `eval()`, strict AST whitelist + arity/length/node guards).
- `core/profiler.py` — Thread-safe `ScanProfiler` measuring per-module wall/CPU time, HTTP request/byte/error/429 deltas, throughput (`req/s`), and actionable bottleneck recommendations.
- `core/concurrency.py` — `ScanThreadPool` (propagates per-thread log sinks for concurrent Web UI scans) & `ScanCancelled`.
- `core/scope.py` — Unified URL scope, `--exclude` glob/prefix matcher, and structured `ScopePolicy` (`--scope-file` HackerOne-style/JSON `in_scope` + `out_of_scope`).
- `core/issues.py` — Pure-stdlib fingerprint-deduped Issue Tracker Exporter (`IssueExporter`) for GitHub Issues, GitLab Issues, and Jira with dry-run preview.
- `core/auth.py` — Declarative Auth Profile Engine (`headers`, `basic`, `bearer`, `form_login`, `json_login`, and `multi_step` macros with sequential `steps[]`, variable extraction/interpolation, pre-login anti-CSRF token extraction, automatic `401` session refresh, JSON token extraction, session verification, and JWT harvesting).
- `core/oast.py` — Pure-stdlib Out-of-Band (OAST) client & local callback HTTP listener (`OastClient`) for Blind SSRF, Blind XXE, and `{{oast-url}}` template confirmation.
- `core/storage.py` — Thread-safe SQLite (`websentinel.db`, WAL mode) storing `workspaces`, `scans`, `findings`, `triage`, `schedules`, and `checkpoints` with automatic schema migration, multi-target workspace rollups (`list_workspaces`, `get_workspace_summary`), and `compute_risk_score()`.
- `core/checkpoint.py` — Serializes/restores correlated `ScanContext` state and partial `Reporter` outputs for `--resume`.
- `core/plugin_loader.py` — Official `AuditPlugin` SDK discovering plugins via `--plugins-dir` and `web_sentinel.plugins` entry points.
- `core/yaml_lite.py` — Pure-Python YAML subset parser (including wrapped multi-line plain scalars & chomped block scalars) with automatic `PyYAML` delegation.
- `core/config_profile.py` — JSON scan profile loader, `.websentinel-ignore.json` suppression engine, `finding_fingerprint()`, and baseline exporters (`build_ignore_entry`, `save_ignore_rules`, `export_ignore_from_triage`, `export_ignore_from_report`).
- `core/secrets.py` — Hardcoded secret detector with Shannon entropy filtering and evidence masking.
- `core/knowledge.py` — Maps findings to OWASP Top 10 (2021), OWASP API Top 10 (2023), OWASP ASVS v4.0, CWE (incl. `CWE-213`, `CWE-287`, `CWE-321`, `CWE-384`, `CWE-524`, `CWE-548`, `CWE-613`, `CWE-644`, `CWE-1385`), CVSS baseline, and remediation guidance.
- `core/reporter.py` — Exports Markdown, JSON, Executive HTML (with Compliance Scorecard, Coverage Warning Banner, Scan Performance Profile & PoC `curl`), SARIF 2.1.0, JUnit XML, formula-injection-safe CSV, GFM CI Step Summaries (`render_ci_summary`/`save_ci_summary`), consolidated Workspace reports (`save_workspace_reports`), client report branding (`org_name`/`report_title`), cross-module finding correlation (`correlate_cross_module_findings`, incl. OpenAPI/GraphQL API↔Template dedup), strict 3-tier confidence normalization (`normalize_confidence`: `confirmed`/`firm`/`tentative` + `evidence_snippet`), systemic root-cause grouping (`group_root_cause_findings` with `affected_locations`/`affected_count`), public RFC metadata path FP suppression (`/robots.txt`/`security.txt`), Open Directory Listing reporting (`CWE-548`), and `--profile bugbounty` high-signal noise filtering.
- `core/diff.py` & `core/monitor.py` — Scan-to-scan delta (`new`/`fixed`/`regressed`/`unchanged`), Risk Score delta, Executive HTML / PR Markdown / Delta SARIF 2.1.0 diff exporters (`render_diff_*`, `save_diff_reports`, `diff_fail_on_triggered`), CLI `--watch`, and background `ScheduleRunner`.
- `core/notify.py` — Telegram, Discord, Slack, and Generic JSON Webhook notifications routed through `PersistentSession`.

### Audit Modules (`modules/` — Pipeline Order 1 → 12)
1. `modules/subdomains.py` + `modules/osint_sources.py` + `modules/web_prober.py` — Passive OSINT (`crt.sh`, Wayback, OTX, HackerTarget, RapidDNS), wildcard-safe DNS, and live HTTP probing with bug bounty priority scoring (`staging`/`dev`/`api`/`admin` first).
2. `modules/ports.py` — Banner-first multi-threaded TCP port scanner.
3. `modules/headers_tech.py` — Security headers presence & policy quality (`PASS`/`WEAK`/`MISSING`), WAF, cookie flags, JS libraries & server banner versions.
4. `modules/crawler.py` + `modules/param_miner.py` + `modules/api_audit.py` + `modules/spa_crawler.py` — Concurrent BFS crawler (threaded or optional stdlib `asyncio` waves + async JS/SourceMap fetching, `robots.txt`/`sitemap.xml`), **SPA lazy-loaded JS chunk discovery** (`<link rel="modulepreload">`, Next.js `_next/static/chunks`/`_buildManifest.js`, Vite `/assets`/dynamic `import()`, Webpack `*.chunk.m?js` + bounded Wave 2 fetch), passive Open Directory Listing detection, Next.js `__NEXT_DATA__` & SourceMap `sourcesContent` secret/route mining, modern JS & base-prefixed template-literal API route/query-param extraction, cross-subdomain & passive WebSocket (`ws://`/`wss://`, `CWE-319`) / gRPC-Web discovery, **active RFC 6455 WebSocket security audit** (`audit_websocket_endpoints`: CSWSH `Origin` validation `CWE-1385` & unauthenticated upgrade check), passive anti-CSRF check, multi-endpoint param mining, OpenAPI 3.0/3.1 (`$ref`/`allOf`/`oneOf`/`anyOf`/`webhooks`, JSON+YAML+`swagger-ui-init.js`, async spec discovery, multi-spec deduplication) + path/JSON DAST vectors + resource templates, GraphQL deep audit (rich argument, scalar + 1-level `nested_fields` introspection with compact fallback, batching, alias-limit & cyclic query-depth limit checks), and optional Playwright SPA rendering + DOM sink checks.
5. `modules/fuzzer.py` — Soft-404 & SPA-HTML-fallback-calibrated directory/file fuzzer with `.git/HEAD` & `.env` content verification, curated tech-adaptive `wordlist_profile`, and optional stdlib `asyncio` batch mode.
6. `modules/misconfigs.py` — CORS, clickjacking, risky HTTP methods (`OPTIONS`/`TRACE`), Host Header / `X-Forwarded-Host` reflection (`CWE-644`), and authenticated `Cache-Control` hygiene (`CWE-524`) with PoC `curl`.
7. `modules/templates_scanner.py` — Template Engine v4 loading **75 bundled rules** (35 `.json` + 40 Nuclei-compatible `.yaml` in `templates/`), 9 curated Template Packs (`TEMPLATE_PACKS`, incl. `modern-cloud-ai`, `--template-pack`, `--list-packs`), `payloads` matrix (`batteringram`/`pitchfork`/`clusterbomb`), safe AST `dsl` matchers (incl. leading unary `!`), multi-step chained requests, variables (`{{oast-url}}`), extractors, size/duration/`oast` matchers, optional stdlib `asyncio` batch mode, `--tags`/`--severity`, `--update-templates`, and `validate_template()`.
8. `modules/threat_intel.py` — Shodan InternetDB + OSV.dev CVE lookup (JS packages + server `banner_versions`) with CVSS-derived severity.
9. `modules/dast_scanner.py` — Concurrent fast checks (context-aware HTML/attr/JS XSS, multi-bypass Open Redirect, multi-OS LFI, multi-DB/ORM/NoSQL SQLi incl. nested-paren `'))`, SSTI, WAF-block guard) + sequential timing-isolated blind checks + Cloud IMDS & OAST Blind SSRF/XXE across GET, POST form, REST path, and JSON API body vectors, with random-marker reflection confirmation that suppresses non-causal XSS canary false positives.
10. `modules/tls_audit.py` — TLS certificate expiry, chain/self-signed, SAN hostname match, deprecated protocols/ciphers, SAN subdomain extraction.
11. `modules/dns_audit.py` — DoH-based SPF, DMARC, CAA, NS redundancy, dangling CNAMEs, and HTTP-verified Subdomain Takeover fingerprinting.
12. `modules/auth_audit.py` — Passive JWT hygiene (`alg:none`, `jwk`/`jku`/`x5u`, `exp`, sensitive claims), active JWT `alg:none`/tampered-sig verification, passive **OAuth2 / OIDC Discovery & JWKS hygiene** (`audit_oauth_oidc`, `_audit_jwks_doc`), **API3:2023 Excessive Data Exposure (BOPLA)** sensitive property scanner (`scan_json_excessive_exposure`, `audit_excessive_data_exposure`, `CWE-213`), cross-account BOLA/IDOR (with OpenAPI path-param-prioritized ID harvesting), identity-aware differential access-control replay, GraphQL field-argument & nested-object access-control differential (`audit_graphql_authz`: read-only root-query replay with primary ID harvesting, scalar + 1-level nested subfield selection, error-inferred arg retry, and `__typename`/per-user FP suppression — mutations are NEVER executed), active CSRF verification (`audit_csrf`: cookieless-fallback SameSite hygiene always-on + opt-in `--csrf-verify` cross-origin token-enforcement probe), isolated Session Fixation & Post-Logout Session/Token Replay verification (`audit_session_replay`, `--session-replay`), and deepened BFLA write probes (schema-synthesized benign body + unauthenticated differential confirmation).

### Web Dashboard (`webui/`)
- `webui/server.py` — Pure-stdlib `ThreadingHTTPServer`, concurrent `JobManager` with thread-scoped `StdoutRouter`, full scan options (`profile`, `workspace`, `wordlist_profile`, `scope_rules`, `org_name`/`report_title`, `Bug Bounty` preset, `async_http`, `template_packs`, `max_pages`/`max_scripts`, `auth_profile`, `authz_write_probes`, `csrf_verify`, `session_replay`, `oast_*`, `import_*` with redacted summaries & OAST `finally:` cleanup), SSE live stream (`/api/jobs/<id>/stream`), SQLite workspaces/history/trends/triage/schedules/checkpoints APIs (`GET/POST /api/workspaces`, `GET/DELETE /api/workspaces/<name>`, `/export`, `GET /api/history/<id>`, `GET /api/history/diff` & `/export`), `GET /api/wordlists/profiles`, `POST /api/issues/export`, `GET /api/triage/export-ignore`, `GET /api/reports/<name>/diff/export`, `GET /api/templates/packs`, Engine v4 JSON+YAML Template Playground APIs, optional `--auth-token`.
- `webui/static/{index.html,app.js,style.css,manifest.webmanifest}` — Zero-CDN PWA-ready vanilla JS SPA, strict `textContent` & CSP `style-src 'self'` compliance, Dark/Light themes, adaptive desktop sidebar + tablet drawer + mobile 5-tab bottom bar (`100dvh`, `safe-area-inset`, iOS anti-zoom, `@media print`, `.checked` & `<dialog>` fallbacks), Executive Overview (`#/overview` SVG Risk Gauge), Command Palette (`Ctrl+K`/`⌘K`), Slide-Over Finding Inspector Drawer (triage/notes/PoC/1-click Issue Export), Hub (`#/hub` Plugins, HAR/Burp drag-and-drop previewer & Wordlists), Workspace Remediation Delta + Scheduled Digests (`#/monitor`), browser file pickers, `csrf_verify`/`session_replay` opt-in checkboxes, `SPA Lazy Chunks`/`WebSockets Audited`/`Host Header`/`Cache-Control`/`OIDC / JWKS`/`BOPLA JSON` UI cards, `✓ +Module` corroboration badges, SBOM download links, and Engine v4 Template Playground.

### DevSecOps Distribution & Benchmarks
- `benchmarks/accuracy_benchmark.py` — Pure-stdlib offline Scientific Accuracy Benchmark measuring Precision %, Recall %, F1 %, Trap Suppression Rate %, and WAF coverage alerting (`--json`, `--min-precision`, `--min-recall`).
- `benchmarks/realworld_benchmark.py` — Pure-stdlib Real-World Benchmark Harness targeting OWASP Juice Shop, OWASP crAPI, and DVWA across both live external targets (`--url`) and offline faithful behavioral suites (`--suite all`, `--min-precision`, `--min-recall`, `--min-critical-recall`, `--json`); crAPI suite is a 13-expected/4-trap offline replica with severity-aware critical scoring, live `--url` mode targets a user-run crAPI (harness never starts Docker).
- `Dockerfile`, `.dockerignore` — Non-root multi-stage Python 3.12 image (`ARG EXTRAS=""`).
- `action.yml` — Reusable composite GitHub Action (Node 24 actions) with safe `env:` wiring, `--template-pack`, `--async-http`, `--diff`/`--fail-on-new`, Delta SARIF upload, and automatic `$GITHUB_STEP_SUMMARY`.
- `.github/workflows/`: `ci.yml` (Node 24 actions, syntax/templates, `-W error::ResourceWarning` unit tests, `accuracy_benchmark.py` & `realworld_benchmark.py` gates), `release.yml` (PyPI publish on `v*` tag), `docker.yml` (GHCR push on `v*` tag).

---

## 4. Critical Engineering Invariants (Do Not Regress)

- **SQLite Connections**: Always close connections in a `finally:` block (`SentinelStore._connect` uses `@contextmanager`). Python 3.14 treats unclosed `sqlite3.Connection` as `ResourceWarning`; all tests must pass under `-W error::ResourceWarning`.
- **Keep-Alive Truncation**: When `PersistentSession._read_bounded` truncates a response (`truncated=True`), always drop the pooled socket so unread trailing bytes never corrupt subsequent requests.
- **Atomic Job Completion in Web UI**: In `JobManager._run()`, set `job.status = final_status` inside `finally:` *after* final `snapshot_results()`, `flush_log()`, `save_scan()`, and `clear_scan_checkpoint()`.
- **DAST Deduplication & Timing**: Deduplicate findings by `(type, method, path, param)` (never drop distinct endpoints sharing a param name). Keep blind time-based checks sequential so latency baselines remain accurate.
- **Dashboard Bind/Host/Auth Safety**: Default bind is localhost-only; `--lan` (or any non-loopback bind) must always require an auth token (auto-generated if none configured, never silently open on LAN), and Host validation must stay mode-aware (LAN: private/link-local IPs + `*.local` with the dashboard port; public/rebinding Hosts rejected). The printed Phone URL must use the detected LAN IP, not `127.0.0.1`.
- **Dashboard XSS Safety**: Never inject scan output via `innerHTML` in `webui/static/app.js`; always use `el()` / `textContent`.
- **CSV Formula Neutralization**: Always sanitize CSV cells with `csv_safe()` in `core/reporter.py`.
- **Safe DSL Sandbox**: `core/dsl.py` must NEVER use `eval()`/`exec()` or allow `ast.Attribute`, `ast.Subscript`, lambdas, comprehensions, or dunder identifiers; always enforce AST node count, expression length, and repeat-length caps.
- **Async HTTP Cleanup**: `core/async_http.py` must always close `StreamWriter` (`writer.close()` + `wait_closed()`) and isolate/close its event loop cleanly so `-W error::ResourceWarning` passes with 0 warnings on Python 3.14.
- **GitHub Push Protection in Tests**: Never commit literal token-shaped test strings (e.g., Slack `xoxb-...`, AWS `AKIA...`, raw JWTs). Always construct synthetic test fixtures dynamically at runtime (string concatenation or `base64.urlsafe_b64encode`).
- **Authorized Defensive Focus**: Keep all modules, templates, and docs focused strictly on authorized security auditing, configuration hygiene, and non-destructive verification.

---

## 5. Standard Verification & Release Commands

### Run Full Local Verification (Cross-Platform: Windows & Termux)
```bash
# Recommended cross-platform verifier (syntax + version + templates + tests + handoff check)
python scripts/verify.py
python scripts/verify.py --quick   # Fast check for docs-only sessions

# Equivalent manual commands (use python -m compileall on Windows PowerShell)
python -m compileall -q sentinel.py core modules webui benchmarks tests scripts
python sentinel.py --version
python sentinel.py --validate-templates
python benchmarks/accuracy_benchmark.py --min-precision 95 --min-recall 90
python -W error::ResourceWarning -m unittest discover -s tests -v
```
*(Baseline `v6.0.0`: **304/304 tests OK**, **75/75 templates valid**, **100% Precision / 100% Recall / 100% Trap Suppression / 100% Critical Recall** across `accuracy_benchmark.py` & `realworld_benchmark.py`, **0 ResourceWarnings**.)*

### Release Checklist (GitHub + PyPI + GHCR Docker)
1. Bump version in both `pyproject.toml` and `core/config.py` (`VERSION`).
2. Update `CHANGELOG.md`, `README.md`, and `HANDOFF.md`.
3. Run `python scripts/verify.py`.
4. Commit and push with an annotated semver tag matching `pyproject.toml`:
   ```bash
   git add -A && git commit -m "release: vX.Y.Z — ..."
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin master && git push origin vX.Y.Z
   ```
5. Pushing `vX.Y.Z` automatically triggers `Web-Sentinel CI`, `Release to PyPI`, and `Publish Docker Image` (GHCR). Verify with `gh run list --limit 5`.

---

## 6. Multi-Agent & Multi-Device Session Handoff Protocol

This project is developed across **Gemini / Antigravity** and **Claude Code** on **Laptop (Windows)** and **Phone (Android Termux)**. Keep context usage lean and state synchronized via Git:

### Start of Session (Token-Saving Rules)
1. Read `HANDOFF.md` first (alongside `AGENTS.md` / `CLAUDE.md` / `GEMINI.md`) to restore current state in ~500 tokens.
2. Check `git status --short`; do **not** scan the full repo or read `CHANGELOG.md` / `README.md` / `git log` unless specifically needed by the current task.
3. On Termux (Android), do not assume `playwright`, `httpx`, `docker`, or `rg` are available; rely on pure Python stdlib and `python scripts/verify.py`.

### End of Session (Automatic — Never Wait for Manual `/handoff`)
**Do NOT wait for the user to type `/handoff` or `handoff`.** Whenever a turn or task modifies any repository file (code, templates, web UI, configs, or docs), **automatically** execute this checklist BEFORE concluding your final reply (also enforced automatically via `Stop`/`AfterAgent` hooks in `.agents/hooks.json`, `.claude/settings.json`, and `.gemini/settings.json` calling `scripts/handoff_guard.py`):
1. **Update `HANDOFF.md`** (strict cap **<= 60 lines**): record timestamp, Agent (`Gemini` / `Claude Code`), Device (`Laptop-Win` / `Termux-Android`), files changed, verified test baseline, and exact `Next Up` items. Overwrite older session details (`git log` holds history).
2. **Update Stable Docs Only If Impacted**:
   - `AGENTS.md`: only when architecture, modules, invariants, or workflows change.
   - `README.md`: only when CLI flags, supported formats, or user-facing features change.
   - `CHANGELOG.md`: when releasing or noting significant unreleased changes.
3. **Verify**: run `python scripts/verify.py` (or `--quick` if only docs/memory files changed).
4. **Git Sync Handoff**: report `git status --short` and provide ready-to-copy `git add ... && git commit -m "..." && git push` commands (execute `commit`/`push` only if the user explicitly requests it).
