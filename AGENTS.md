# AGENTS.md — Web-Sentinel Project Memory & Engineering Guidelines

This file carries persistent architectural context, invariants, and workflow conventions for **Web-Sentinel** across machines and agent sessions.

---

## 1. Project Overview & Positioning

- **Repository**: `https://github.com/anggalabs/web-sentinel`
- **PyPI Package**: `web-sentinel` (latest published: **`v5.0.0`**)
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

## 3. Codebase Map (v5.0.0)

### Entry Point
- `sentinel.py` — CLI entry point, `ScanContext`, Modules 1–12 pipeline, interactive menu, `--config`, `--ignore`, `--resume`, `--plugins-dir`, `--update-templates`, `--validate-templates`, `--watch`, `--web`.

### Core Engine (`core/`)
- `core/config.py` — `VERSION` (keep in sync with `pyproject.toml`), default timeouts/threads, ports, WAF signatures, wordlists.
- `core/capabilities.py` — Detects installed optional extras (`yaml`, `http2`, `browser_spa`).
- `core/http_client.py` — `PersistentSession` (keep-alive pool, bounded `max_bytes` reads, 429/503 `Retry-After` adaptive throttling, thread-safe Cookie Jar, `HttpTelemetry`, optional HTTP/2 via `httpx`, cooperative `cancel_event`) + `build_curl_reproducer()` (redacts `Authorization`/`Cookie`/`X-Api-Key`).
- `core/concurrency.py` — `ScanThreadPool` (propagates per-thread log sinks for concurrent Web UI scans) & `ScanCancelled`.
- `core/scope.py` — Unified URL scope & `--exclude` glob/prefix matcher.
- `core/auth.py` — Declarative Auth Profile Engine (`headers`, `basic`, `bearer`, `form_login`, `json_login` macros with JSON token extraction, session verification, and JWT harvesting).
- `core/storage.py` — Thread-safe SQLite (`websentinel.db`, WAL mode) storing `scans`, `findings`, `triage`, `schedules`, and `checkpoints` + `compute_risk_score()`.
- `core/checkpoint.py` — Serializes/restores correlated `ScanContext` state and partial `Reporter` outputs for `--resume`.
- `core/plugin_loader.py` — Official `AuditPlugin` SDK discovering plugins via `--plugins-dir` and `web_sentinel.plugins` entry points.
- `core/yaml_lite.py` — Pure-Python YAML subset parser with automatic `PyYAML` delegation.
- `core/config_profile.py` — JSON scan profile loader, `.websentinel-ignore.json` suppression engine, and `finding_fingerprint()`.
- `core/secrets.py` — Hardcoded secret detector with Shannon entropy filtering and evidence masking.
- `core/knowledge.py` — Maps findings to OWASP Top 10 (2021), OWASP API Top 10 (2023), OWASP ASVS v4.0, CWE, CVSS baseline, and remediation guidance.
- `core/reporter.py` — Exports Markdown, JSON, Executive HTML (with Compliance Scorecard & PoC `curl`), SARIF 2.1.0, JUnit XML, and formula-injection-safe CSV.
- `core/diff.py` & `core/monitor.py` — Scan-to-scan delta (`new`/`fixed`/`regressed`/`unchanged`), CLI `--watch`, and background `ScheduleRunner`.
- `core/notify.py` — Telegram, Discord, Slack, and Generic JSON Webhook notifications routed through `PersistentSession`.

### Audit Modules (`modules/` — Pipeline Order 1 → 12)
1. `modules/subdomains.py` + `modules/osint_sources.py` — Passive OSINT (`crt.sh`, Wayback, OTX, HackerTarget, RapidDNS) + wildcard-safe DNS.
2. `modules/ports.py` — Banner-first multi-threaded TCP port scanner.
3. `modules/headers_tech.py` — Security headers presence & policy quality (`PASS`/`WEAK`/`MISSING`), WAF, cookie flags, JS libraries & server banner versions.
4. `modules/crawler.py` + `modules/param_miner.py` + `modules/api_audit.py` + `modules/spa_crawler.py` — Concurrent BFS crawler (`robots.txt`/`sitemap.xml`), secrets, passive anti-CSRF check, multi-endpoint param mining, OpenAPI/Swagger security coverage + JSON DAST vectors, GraphQL deep audit (introspection, field suggestions, batching), and optional Playwright SPA rendering + DOM sink checks.
5. `modules/fuzzer.py` — Soft-404-calibrated directory/file fuzzer.
6. `modules/misconfigs.py` — CORS, clickjacking, risky HTTP methods (`OPTIONS`/`TRACE`) with PoC `curl`.
7. `modules/templates_scanner.py` — Template Engine v3 loading **60 bundled rules** (35 `.json` + 25 Nuclei-compatible `.yaml` in `templates/`), multi-step chained requests, variables, extractors, size/duration matchers, `--tags`/`--severity`, `--update-templates`, and `validate_template()`.
8. `modules/threat_intel.py` — Shodan InternetDB + OSV.dev CVE lookup (JS packages + server `banner_versions`) with CVSS-derived severity.
9. `modules/dast_scanner.py` — Concurrent fast checks + sequential timing-isolated blind checks across GET, POST form, and JSON API body vectors.
10. `modules/tls_audit.py` — TLS certificate expiry, chain/self-signed, SAN hostname match, deprecated protocols/ciphers, SAN subdomain extraction.
11. `modules/dns_audit.py` — DoH-based SPF, DMARC, CAA, NS redundancy, and passive dangling CNAME hygiene on discovered subdomains.
12. `modules/auth_audit.py` — Passive JWT hygiene audit (`alg:none`, missing/expired/long `exp`, sensitive claims) + multi-context differential access-control replay.

### Web Dashboard (`webui/`)
- `webui/server.py` — Pure-stdlib `ThreadingHTTPServer`, concurrent `JobManager` with thread-scoped `StdoutRouter`, SSE live stream (`/api/jobs/<id>/stream`), SQLite history/trends/triage/schedules/checkpoints APIs, JSON+YAML Template Playground APIs, optional `--auth-token`.
- `webui/static/{index.html,app.js,style.css}` — Vanilla JS SPA, zero external CDN/assets, strict `textContent` rendering.

### DevSecOps Distribution
- `Dockerfile`, `.dockerignore` — Non-root multi-stage Python 3.12 image (`ARG EXTRAS=""`).
- `action.yml` — Reusable composite GitHub Action with optional SARIF upload.
- `.github/workflows/`: `ci.yml` (push/PR tests), `release.yml` (PyPI publish on `v*` tag), `docker.yml` (GHCR push on `v*` tag).

---

## 4. Critical Engineering Invariants (Do Not Regress)

- **SQLite Connections**: Always close connections in a `finally:` block (`SentinelStore._connect` uses `@contextmanager`). Python 3.14 treats unclosed `sqlite3.Connection` as `ResourceWarning`; all tests must pass under `-W error::ResourceWarning`.
- **Keep-Alive Truncation**: When `PersistentSession._read_bounded` truncates a response (`truncated=True`), always drop the pooled socket so unread trailing bytes never corrupt subsequent requests.
- **Atomic Job Completion in Web UI**: In `JobManager._run()`, set `job.status = final_status` inside `finally:` *after* final `snapshot_results()`, `flush_log()`, `save_scan()`, and `clear_scan_checkpoint()`.
- **DAST Deduplication & Timing**: Deduplicate findings by `(type, method, path, param)` (never drop distinct endpoints sharing a param name). Keep blind time-based checks sequential so latency baselines remain accurate.
- **Dashboard XSS Safety**: Never inject scan output via `innerHTML` in `webui/static/app.js`; always use `el()` / `textContent`.
- **CSV Formula Neutralization**: Always sanitize CSV cells with `csv_safe()` in `core/reporter.py`.
- **GitHub Push Protection in Tests**: Never commit literal token-shaped test strings (e.g., Slack `xoxb-...`, AWS `AKIA...`, raw JWTs). Always construct synthetic test fixtures dynamically at runtime (string concatenation or `base64.urlsafe_b64encode`).
- **Authorized Defensive Focus**: Keep all modules, templates, and docs focused strictly on authorized security auditing, configuration hygiene, and non-destructive verification.

---

## 5. Standard Verification & Release Commands

### Run Full Local Verification (Offline)
```bash
python3 -m py_compile sentinel.py core/*.py modules/*.py webui/*.py tests/*.py
python3 sentinel.py --version
python3 sentinel.py --validate-templates
python3 -W error::ResourceWarning -m unittest discover -s tests -v
```
*(Baseline at v5.0.0: **55/55 tests OK**, **60/60 templates valid**, **0 ResourceWarnings**.)*

### Release Checklist (GitHub + PyPI + GHCR Docker)
1. Bump version in both `pyproject.toml` and `core/config.py` (`VERSION`).
2. Update `CHANGELOG.md` and `README.md`.
3. Run the full verification commands above.
4. Commit and push with an annotated semver tag matching `pyproject.toml`:
   ```bash
   git add -A && git commit -m "release: vX.Y.Z — ..."
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin master && git push origin vX.Y.Z
   ```
5. Pushing `vX.Y.Z` automatically triggers `Web-Sentinel CI`, `Release to PyPI`, and `Publish Docker Image` (GHCR). Verify with `gh run list --limit 5`.
