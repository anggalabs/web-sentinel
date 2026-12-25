# Changelog

All notable changes to Web-Sentinel are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [6.0.0] - 2026-12-25 — Critical Hunt, Deep Critical Checks, Auth Discovery, Topology, Operator OAST, Nuclei Import & LAN Dashboard

### Added
- **Dashboard LAN / phone access (`--web --lan`, `webui/server.py`)**: fixes phone browsers (Android Chrome etc.) being unable to reach the dashboard — the default bind is localhost-only and the printed URL pointed at `127.0.0.1`. `--lan` binds `0.0.0.0`, auto-detects and prints the phone URL (`http://<LAN-IP>:8765/?token=...`), and auto-generates an auth token when none is configured so the dashboard is never silently open on the LAN; opening the link once exchanges the token for an HttpOnly `SameSite=Strict` cookie and redirects to a clean URL. Host-header validation is now mode-aware in every bind mode: localhost-only accepts loopback only, LAN accepts private/link-local IPs and `*.local` names with the dashboard port, and public domain names (DNS rebinding) are rejected with `421` even in LAN mode (previously LAN mode accepted any Host).
- **Authenticated deep crawl + aggressive discovery (`core/discovery.py`, `--auth-crawl`)**: bounded GET-only crawl of the post-login area with primary/secondary auth profiles (auto-enabled in Critical Hunt when a profile is set), harvesting auth-only endpoints, forms, parameters, and primary object IDs/URLs for DAST/BOLA; session-expiry detection with a single bounded refresh, destructive paths never fetched, credentials never sent cross-host. Route/parameter/ID extraction from JS bundles, lazy chunks, source maps, OpenAPI, GraphQL schema, and HAR/Burp imports is normalised, deduped by URL template, scored by value, and reported with per-source discovery statistics (`crawl/js/sourcemap/openapi/graphql/har/burp/auth-crawl/spa`).
- **Critical Checks phase (`modules/critical_checks.py`, runs in Module 12; `--no-critical-checks` to skip)**: bounded, non-destructive, differential checks for race conditions (confirmed only for declared benign single-use candidates with verify/revert), web cache poisoning (unique cache-buster, never poisons shared entries), password-reset poisoning (GET-only host-reflection evidence, no reset email ever requested), OAuth flow abuse (redirect_uri/state/PKCE/response-type, no login completed), GraphQL mutation authz (benign allowlisted mutations only, sensitive mutations never executed), WebSocket authz/CSWSH (benign ping frames), JWT weak HMAC secrets (fully offline, secret masked), and second-order injection (inert marker + safe arithmetic).
- **Live-validation harness (`benchmarks/realworld_benchmark.py`)**: Juice Shop (14 expected/8 traps), DVWA (10/4), and crAPI (13/4) suites with severity-aware scoring and `--min-critical-recall` gate; `--local-live` scans a lightweight localhost replica through the exact live path (`upstream_validated: false`); `--json-summary` writes a compact per-suite scorecard; `--help` documents running Juice Shop/DVWA/crAPI yourself via Docker (the harness never starts Docker, and upstream live runs have not been performed by the project).
- **Operator-configured external OAST (`core/oast.py`, `--oast-server`/`--oast-token-env`)**: callback/polling against an OAST server you own and explicitly configure (`{{token}}` placeholder support, poll auth token read from an environment variable, token redacted from logs/reports); nothing is sent to any third party by default and no service account is registered.
- **Safe Nuclei template import (`core/nuclei_import.py`, `--nuclei-templates PATH`)**: converts the safe read-only subset of Nuclei YAML templates to internal Engine v4 templates (status/word/regex/size/DSL matchers), dedupes against the 75 bundled rules, and rejects unsafe/unsupported templates (code/flow/raw/fuzzing/non-read-only methods/destructive payloads) with per-file reasons; imported templates run in normal and Critical Hunt scans, and `{{interactsh-url}}` maps to your configured OAST only.
- **Critical Hunt Mode (`--profile critical` / `--critical-hunt`, `core/critical.py`, `sentinel.py`, Web UI preset/profile)**: high-signal critical/high pathways only — template exposures (`critical,high`; packs `quick-wins/secrets-vcs/cloud-devops/api-graphql`), prioritised DAST vectors (id/url/file/cmd/upload/JSON-write first), auth/BOLA/BOPLA audit, subdomain takeover with priority-host ordering, and explicit exploit chaining over existing findings (SSRF+cloud metadata, open redirect+OAuth, takeover+cookie scope, exposed secret+service, BOLA+excessive data; confidence capped by the weakest ingredient, no chain without evidence). Defaults to modules `1,3,4,5,6,7,9,11,12`; Markdown/JSON/HTML reports gain a Critical Hunt section, and without two auth profiles the report states cross-account BOLA/IDOR was not tested.
- **DAST critical-surface checks (`modules/dast_scanner.py`, `modules/crawler.py`, `modules/api_audit.py`)**: bounded sequential differential checks for unrestricted file upload (inert text marker, dangerous filename extensions only, RCE never claimed), mass assignment (benign marker field; privilege-like schema fields are stripped and never set), and prototype pollution (unique inert key, fresh-object differential required), from crawler multipart forms, OpenAPI `multipart/form-data` upload vectors, and JSON write endpoints.
- **crAPI critical-capture benchmark (`benchmarks/realworld_benchmark.py`)**: offline crAPI replica deepened to 13 expected / 4 trap cases with severity-aware scoring (overall, critical-only, and high+critical Precision/Recall/F1) and a `--min-critical-recall` gate (default 80; CI uses 100 offline). Live mode (`--url` + two auth profiles) measures a user-run crAPI instance; the harness never starts Docker.
- **Interactive Attack Surface Topology (`core/topology.py`, `webui/server.py`, `webui/static/{index.html,app.js,style.css}`)**:
  - Pure-stdlib, read-only graph builder (`build_topology`) that turns existing scan results into a deterministic `{nodes, edges, summary}` graph: target, subdomain/host, IP, service/port, endpoint/API (incl. GraphQL, OpenAPI, WebSocket, gRPC-Web), and finding nodes, with severity/finding-count rollup (finding -> endpoint -> host -> target), node deduplication, and a 140-node cap that groups overflow as "+N lainnya" rollup nodes while keeping critical findings.
  - New read-only dashboard endpoints `GET /api/jobs/<id>/topology` and `GET /api/reports/<name>/topology` behind the existing Host/auth checks.
  - Zero-dependency SVG graph in the dashboard (new **Topologi** result tab, standalone `#/topology` view with scan/report source picker, `G` shortcut, Command Palette entry): radial deterministic layout, severity colours, click/keyboard node selection with detail panel, severity/type filters, zoom + drag-pan + reset, legend, and mobile stacking. All scan-derived labels render via `createElementNS` + `textContent` under the existing strict CSP; no new probing or exploitation capability.

### Verification
- `304/304 tests OK` (`-W error::ResourceWarning`), `75/75 templates valid`, `accuracy_benchmark.py` `100%`, `realworld_benchmark.py` offline & `--local-live` `100%` (`TP=37/37`, `Critical 8/8`, `Trap Suppression 16/16`), `0 ResourceWarnings`, Python 3.8 AST OK.

## [5.10.0] - 2026-12-24 — WebSocket CSWSH Audit, API3 BOPLA, Host/Cache Hygiene & 75 Modern Templates

### Added
- **Active RFC 6455 WebSocket Security Audit (`modules/api_audit.py`, `sentinel.py`, `core/knowledge.py`)**:
  - Pure-stdlib RFC 6455 HTTP/1.1 Upgrade handshake auditor (`_ws_handshake_check`, `audit_websocket_endpoints`) testing discovered `ws://`/`wss://` endpoints for **Cross-Site WebSocket Hijacking (CSWSH, `CWE-1385`)** with untrusted cross-site `Origin` + session cookies (`HIGH` / `confirmed`, or `MEDIUM` / `firm` when permissive without cookies) and **Unauthenticated WebSocket Handshake** acceptance on sensitive paths (`/ws/admin`, `/chat`, `/socket.io`, etc.).
- **API3:2023 Excessive Data Exposure (BOPLA) Audit (`modules/auth_audit.py`, `core/knowledge.py`)**:
  - Added recursive JSON response property auditor (`scan_json_excessive_exposure`, `audit_excessive_data_exposure`) detecting leaked sensitive internal/credential properties (`passwordHash`, `totpSecret`, `privateKey`, `clientSecret`, `ssn`, `creditCard`, `salt`, `internalNotes`, etc.) with strict OpenAPI-schema and redacted-placeholder false-positive suppression, reporting only property paths (`CWE-213`) without ever echoing raw values.
- **Host Header Reflection & Authenticated Cache-Control Hygiene (`modules/misconfigs.py`, `core/reporter.py`, `core/knowledge.py`)**:
  - Added `test_host_header()` verifying untrusted `X-Forwarded-Host` reflection in redirect headers (`Location`/`Refresh`, `HIGH`, `CWE-644`) or HTML `<base>`/`<link rel="canonical">`/`<script>`/`<form>` URLs (`MEDIUM`).
  - Added `test_cache_control()` auditing authenticated/session-issuing responses for `Cache-Control: public` (`MEDIUM`, `CWE-524`) or missing `no-store` (`LOW`) while skipping public unauthenticated pages (`0` FP).
- **Modern Template Expansion (`templates/`, `modules/templates_scanner.py`)**:
  - Added 12 Engine v4 YAML rules bringing the bundled library from `63` to **75 rules** (`35` JSON + `40` YAML) and added the 9th curated pack **`modern-cloud-ai`** covering Ollama (`/api/tags`), OpenAI-compatible/vLLM (`/v1/models`), AI Agent/MCP manifests, Argo CD, HashiCorp Vault, Keycloak master realm, Supabase/PostgREST, Next.js dev manifest, Vite dev server (`/@vite/client`), GraphQL Playground/Altair, Traefik routers API, and MinIO cluster metrics.
- **Web Dashboard Metrics Upgrade (`webui/static/app.js`)**:
  - Surfaced `SPA Lazy Chunks` in Web Crawler, `WebSockets Audited`, GraphQL Alias/Depth badges & API/WS findings table in API Security Audit, `Host Header` & `Cache-Control` cards in Misconfiguration Audit, and `BOPLA JSON` counter in Module 12.

### Fixed (Validated Live Against DVWA Docker)
- **Multi-Step Auth Macro & Login-Redirect Verification (`core/auth.py`)**: Fixed `_execute_multi_step_macro()` so `dict` step `body` payloads are encoded via `urlencode`/`json.dumps` identically to `payload`, and hardened `verify_url` verification to fail when the target redirects back to a login/signin page.
- **Engine v4 DSL Leading Unary `!` (`core/dsl.py`)**: Stripped leading whitespace after translating unary `!` in `_translate_dsl_ops()` so standalone negated DSL expressions (e.g., `!icontains(...)`) parse cleanly without `IndentationError`.

### Verification
- `176/176 tests OK` (added `tests/test_v510_ws_bopla_host_templates.py`), `75/75 templates valid` (`40/40` YAML validated under pure-stdlib `yaml_lite`), `accuracy_benchmark.py` `100%`, `realworld_benchmark.py` `100%`, `0 ResourceWarnings`, Python 3.8 AST OK.

## [5.9.0] - 2026-12-23 — OAuth2/OIDC & JWKS Audit, SPA Lazy Chunks, Deep GraphQL & Node 24 CI

### Added
- **Passive OAuth2 / OIDC Discovery & JWKS Hygiene Audit (`modules/auth_audit.py`, `core/knowledge.py`, `webui/static/app.js`)**:
  - Automatically probes `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, same-host `jwks_uri`, and `/.well-known/jwks.json` (read-only `GET`, content-hash deduplicated).
  - Detects unsigned JWT `alg:none` advertisement (`CRITICAL`), deprecated Implicit Flow (`token` response type, `MEDIUM`), missing or weak/`plain` PKCE policies (`MEDIUM`/`LOW`), cleartext `http://` endpoints advertised under an HTTPS issuer (`HIGH`, `CWE-319`), legacy ROPC `password` grant (`LOW`), private RSA/EC or symmetric `oct` key parameters leaked in JWKS (`CRITICAL`, `CWE-321`), and duplicate `kid` collisions (`LOW`); surfaces `OIDC / JWKS` probe counts in Module 12 Web UI stats.
- **SPA Lazy-Loaded JS Chunk Discovery (`modules/crawler.py`)**:
  - Captures `<link rel="modulepreload">` and `<link rel="preload" as="script">` bundles plus Next.js (`/_next/static/chunks/*`, `_buildManifest.js`/`_ssgManifest.js`), Vite (`/assets/*.js`, dynamic `import()`), and Webpack (`*.chunk.m?js`) chunk references, fetching a bounded Wave 2 batch (async or threaded) to uncover routes, query parameters, secrets, and `.map` files inside code-split chunks.
- **Deep GraphQL Auditing (`modules/api_audit.py`, `modules/auth_audit.py`)**:
  - Added 1-level nested object subfield extraction (`nested_fields`) in GraphQL schema analysis and read-only GraphQL AuthZ query generation (e.g., `viewer { profile { id email } }`) with scalar/`__typename` fallbacks.
  - Added non-destructive **GraphQL Alias Limit** (`10` `__typename` aliases, `LOW`) and **GraphQL Query Depth Limit** (bounded depth `8` on cyclic object schemas, `MEDIUM`) configuration checks.
- **CI / DevSecOps Hygiene (`.github/workflows/{ci,release,docker}.yml`, `action.yml`)**:
  - Upgraded all GitHub Actions (`checkout@v7`, `setup-python@v7`, `upload-artifact@v7`, `download-artifact@v8`, `docker/*`, `codeql-action/upload-sarif@v4`) to native Node.js 24 releases.
  - Added `--validate-templates`, `-W error::ResourceWarning` unit tests, `benchmarks/accuracy_benchmark.py`, and `benchmarks/realworld_benchmark.py --suite all` quality gates directly into `.github/workflows/ci.yml`.

### Improved (Validated Live Against VAmPI Docker)
- **Pure-Stdlib YAML Multiline OpenAPI Parsing (`core/yaml_lite.py`)**: Added support for wrapped multi-line plain scalars and chomped block scalars (`|-`, `>-`, `|+`, `>+`), unlocking full route/parameter extraction on multi-line OpenAPI YAML specs without `PyYAML`.
- **REST API Tuning (`modules/api_audit.py`, `modules/auth_audit.py`, `core/reporter.py`)**:
  - Prioritized OpenAPI path-parameter names (e.g., `{book_title}`, `{username}`) during parent-collection object ID harvesting for cross-account BOLA detection.
  - Deduplicated endpoints, DAST vectors, resource templates, write operations, and webhooks across multiple discovered spec formats (e.g., `/openapi.json` + `/openapi.yaml`).
  - Added cross-module corroboration merging overlapping OpenAPI/Swagger and GraphQL Introspection findings on the exact same URL between `API Security Audit` and `Template Vulnerability Audit`.

### Verification
- `169/169 tests OK` (added `tests/test_v59_oidc_spa_graphql_ci.py`), `63/63 templates valid`, `accuracy_benchmark.py` `100% Precision / 100% Recall / 100% Trap Suppression`, `realworld_benchmark.py` `100% Precision / 100% Recall / 100% Trap Suppression`, live VAmPI Docker validation, `0 ResourceWarnings`, Python 3.8 AST OK.

## [5.8.0] - 2026-12-22 — Real-World Benchmark Tuning, GraphQL Arg-Aware AuthZ, Multi-Step/Replay Auth & Web UI

### Added
- **GraphQL Field-Argument-Aware AuthZ Probing (`modules/api_audit.py`, `modules/auth_audit.py`)**:
  - Extended GraphQL introspection (with compact fallback) to capture root query arguments (`NON_NULL`/`LIST`/`ENUM`/`INPUT_OBJECT`), return types, and preferred scalar subfields (`query_details`).
  - `audit_graphql_authz` now harvests primary-owned concrete IDs from zero-arg queries & REST object URLs, synthesizes read-only arguments (plus error-inferred argument fallback), selects identifying scalar subfields, and suppresses `__typename`-only and isolated per-user identity false positives. Mutations remain strictly unexecuted.
- **Multi-Step Auth Macros & Isolated Session-Replay Verification (`core/auth.py`, `modules/auth_audit.py`, `core/knowledge.py`, `sentinel.py`)**:
  - Added declarative `type: "multi_step"` login macro engine (`steps[]` with `csrf`/`json`/`regex`/`header`/`cookie` variable extraction, `{{var}}` interpolation, `set_header`, `verify_url`, and `401` auto-refresh).
  - Added opt-in `--session-replay` (or profile `logout_url`) isolated verification (`audit_session_replay`) checking **Session Fixation** (unrotated session cookie across login, `CWE-384`) and **Post-Logout Session/Token Replay** (`CWE-613`) without mutating the live scan session.
- **Web UI Checkbox & Payload Wiring (`webui/server.py`, `webui/static/app.js`)**:
  - Fixed `csrf_verify` parsing in `validate_scan_payload()`, added `session_replay` validation, wired `f-csrfverify` and `f-sessionreplay` opt-in checkboxes in the New Scan form, and surfaced GraphQL AuthZ, CSRF, and Session Replay probe counters in Module 12 results.
- **Real-World Benchmark Validation Harness (`benchmarks/realworld_benchmark.py`)**:
  - Pure-stdlib benchmark harness targeting OWASP Juice Shop, OWASP crAPI, and DVWA across both live external targets (`--url`) and offline faithful behavioral suites (`--suite all`), gated on Precision, Recall, F1, and Trap Suppression.

### Improved (Validated Live Against OWASP Juice Shop v20.5.0)
- **Public Metadata FP Suppression (`core/reporter.py`)**: Excluded standard RFC web metadata files (`/robots.txt`, `/.well-known/security.txt`, `/sitemap.xml`, etc.) from Directory Fuzzer `MEDIUM` `Exposed Sensitive Path` findings while retaining them in fuzzer discovery output.
- **Real-World Discovery & Recall Tuning (`modules/crawler.py`, `modules/api_audit.py`, `modules/dast_scanner.py`, `modules/auth_audit.py`, `core/knowledge.py`)**:
  - Extracted base-prefixed JS template-literal API routes (e.g. `` `${this.hostServer}/rest/products/search?q=${t}` ``), forwarded external JS query parameters into DAST vectors, and prioritized parameterized API routes.
  - Added `swagger-ui-express` embedded `"swaggerDoc"` OpenAPI parsing from `/api-docs/swagger-ui-init.js`.
  - Added passive **Open Directory Listing** detection (`CWE-548`) and nested-parenthesis SQL error probe (`'))`).
  - Added JSON identity-conflict guard (`_json_identities_conflict`) in cross-account differential & GraphQL AuthZ replay, cookieless `Set-Cookie` SameSite observation in `audit_csrf`, token-boundary snapping in `core/baseline.py` `_common_prefix` to eliminate volatile-token prefix over-fitting, and fixed `core/knowledge.py` match precedence so `CWE-347`/`CWE-384`/`CWE-613` are not shadowed by `CWE-284`.

### Verification
- `156/156 tests OK` (added `tests/test_v58_realworld_gql_replay_webui.py`), `63/63 templates valid`, `accuracy_benchmark.py` `100% Precision / 100% Recall / 100% Trap Suppression`, `realworld_benchmark.py` `100% Precision / 100% Recall / 100% Trap Suppression` (offline all suites + live Docker OWASP Juice Shop v20.5.0), `0 ResourceWarnings`, Python 3.8 AST OK.

## [5.7.0] - 2026-12-13 — Scan-Result Quality Phase 2 (GraphQL AuthZ, Active CSRF, BFLA Deepening & DAST Reflection Verification)

### Added
- **GraphQL Access-Control Differential (`modules/auth_audit.py` `audit_graphql_authz`, `sentinel.py`, `webui/server.py`)**:
  - Flows discovered GraphQL endpoints + introspected root-query field names from `modules/api_audit.py` into Module 12 (`ScanContext.graphql_endpoints`).
  - Replays **read-only** root queries across primary vs secondary/unauthenticated sessions to detect cross-account **GraphQL BOLA** (secondary user reads a primary user's auth-enforcing field) and **unauthenticated BAC** on sensitive fields (`me`/`viewer`/`account`/...). Publicly-readable fields are proven public (unauth also reads) and never flagged.
  - **Mutations are never executed** (non-destructive invariant): only query-root fields are probed, and fields requiring arguments are skipped.
- **Active CSRF Verification (`modules/auth_audit.py` `audit_csrf`, `--csrf-verify`, `webui/server.py`)**:
  - Always-on, non-destructive session-cookie **SameSite hygiene** check (flags auth cookies that omit SameSite or set `SameSite=None`).
  - Opt-in (`--csrf-verify`, cookie-auth only) **token-enforcement probe**: replays discovered state-changing requests with a cross-site `Origin`/`Referer` and no anti-CSRF token; a `2xx` response flags missing origin/token enforcement. Login/logout/token/OAuth paths are excluded.

### Improved
- **REST BFLA Deepening (`modules/auth_audit.py` `audit_access_control_diff`)**:
  - Write probes now send a **schema-synthesized benign body** (from OpenAPI `sample_body` example siblings) instead of a bare `{}`, reducing spurious `400` validation rejections.
  - Added **unauthenticated differential confirmation**: a write accepted by the secondary role but rejected unauthenticated is upgraded to `confirmed` BFLA; a write accepted by both is reported as *Missing Function-Level Authorization (open to any session)*. `400`/`422` (request reaching validation past the authz layer) is still reported as a `likely` BFLA signal.
- **Deeper DAST Reflection Verification (`modules/dast_scanner.py` `test_vector_xss`, `_confirm_param_reflection`)**:
  - Every reflected-XSS candidate (raw canary + context-breakout) is re-requested with a fresh random alphanumeric marker; the finding is kept (and marked `confirmed` with an `evidence_snippet`) only when the marker causally reflects, suppressing non-causal / cached / coincidental canary false positives.
- **Web UI robustness (`webui/server.py`)**: `/api/templates/validate` and `POST /api/templates` now catch template parse errors (e.g. malformed YAML under PyYAML) and return a graceful validation failure instead of HTTP 500.

### Verification
- `148/148 tests OK` (added `tests/test_v57_authz_csrf_dast.py`), `63/63 templates valid`, `100% Precision / 100% Recall / 100% Trap Suppression`, `0 ResourceWarnings`.

## [5.6.0] - 2026-12-10 — Scan-Result Quality Engine (Dynamic Baseline, WAF Coverage, Strict Confidence & Accuracy Benchmark)

### Added
- **Dynamic Baseline Diffing Engine (`core/baseline.py`, `modules/param_miner.py`, `modules/auth_audit.py`)**:
  - Captures multi-sample baselines per endpoint, masks high-churn dynamic tokens (ISO/RFC timestamps, UUIDs, CSRF hidden inputs, `nonce`/`data-nonce`, JSON trace/timing keys, Unix epochs, long hex IDs), and automatically learns per-endpoint volatile line skeletons & prefixes.
  - Wired into `modules/param_miner.py` (with re-verification of non-reflection diffs) to achieve **0 false positives** on volatile dynamic pages while reliably catching genuine hidden parameters, and into `modules/auth_audit.py` so dynamic tokens never skew BOLA/IDOR or soft-404 similarity checks.
- **WAF / Rate-Limit / Scan Coverage Monitor (`core/coverage.py`, `core/http_client.py`, `core/async_http.py`, `core/reporter.py`, `core/ui.py`, `sentinel.py`, `webui/`)**:
  - Tracks explicit WAF/challenge block responses (`waf_blocks` in `HttpTelemetry` across both `PersistentSession` and `core/async_http.py`) while distinguishing real WAF challenge/block pages (Cloudflare, Akamai, AWS WAF/CloudFront, Imperva, Sucuri, ModSecurity, F5 BIG-IP ASM) from normal application `403` authorization responses.
  - Computes transparent `coverage_score` (0–100), health status (`COMPLETE` / `DEGRADED` / `BLOCKED`), and actionable operator warnings surfaced across CLI Executive Audit Summary, JSON (`summary.coverage`), Markdown, Executive HTML (strictly escaped), GFM CI Step Summaries (`> [!WARNING]`/`> [!CAUTION]`), and the Web Dashboard.
- **Strict 3-Tier Confidence Normalization & Root-Cause Grouping (`core/reporter.py`, `webui/static/app.js`)**:
  - Standardizes every finding strictly into `confirmed` / `firm` / `tentative` (`normalize_confidence`) and populates concise `evidence_snippet` excerpts.
  - Added `group_root_cause_findings()` to collapse repeated systemic misconfigurations (`Missing Security Headers`, `Weak Security Header`, `Cookie Missing Flags`, `Clickjacking`, `CORS`, `Anti-CSRF`) across `>= 2` locations into a single actionable root-cause finding with `affected_locations` and `affected_count` (rendered in Markdown, HTML, and the Web UI Finding Inspector Drawer) while keeping active DAST/Template/AuthZ/Secret/CVE findings distinct per endpoint.
- **Offline Scientific Accuracy Benchmark Harness (`benchmarks/accuracy_benchmark.py`)**:
  - Self-contained pure-stdlib benchmark suite measuring real True Positives, False Negatives, False Positives on modern-app traps (SPA HTML catch-all 200 on `/.env`/`/.aws/credentials`/`/backup.sql` & volatile dynamic pages), Precision %, Recall %, F1 %, Trap Suppression Rate %, and WAF coverage degradation detection, with CI threshold gating (`--min-precision`, `--min-recall`, `--json`).

## [5.5.1] - 2026-12-10 — Enterprise Web Dashboard & Universal Cross-Browser/Device Compatibility

### Improved
- **Enterprise Web Dashboard & Universal Cross-Browser/Device Compatibility (`webui/`)**:
  - **Executive Overview (`#/overview`)**: Added pure-SVG Risk Score Radial Gauge, enterprise KPI strip, Severity Distribution bar, Quick Launch bar, Workspaces posture table, and recent activity feed.
  - **Global Command Palette (`Ctrl+K`/`⌘K`) & Slide-Over Finding Inspector Drawer**: Instant fuzzy navigation across views, actions, scans, workspaces & reports; clicking any finding opens a full inspector drawer with PoC `curl`, corroboration tags, inline triage + note editor, and 1-click GitHub/GitLab/Jira export.
  - **Hub & Ecosystem Workbench (`#/hub`) + Enhanced `#/monitor`**: Added visual Plugin Manager + 1-click `.py` scaffold, drag-and-drop HAR 1.2 / Burp XML Traffic Previewer (`POST /api/import/preview` → 1-click New Scan), Wordlist Profiles Explorer, Workspace Remediation Delta table, Scheduled Workspace Digests CRUD, SBOM download buttons, and native browser file pickers on New Scan.
  - **Cross-Device & Cross-Browser Hardening**: Added Dark/Light WCAG-AA theme switcher, PWA `manifest.webmanifest`, strict `style-src 'self'` CSP compliance (zero inline `style:` attributes), explicit `.mod-card.checked` & non-native `<dialog>` fallbacks (older Safari/Firefox/WebViews), `kids()` fallback without `replaceChildren`, `100dvh` + `viewport-fit=cover` + `safe-area-inset-bottom`, iOS 16px anti-zoom inputs, `@media (hover: none)` always-visible copy buttons, adaptive tablet sidebar drawer + native-feel mobile 5-tab bottom bar, and `@media print` stylesheet.

## [5.5.0] - 2026-12-10 — CycloneDX 1.5 SBOM+VEX, Workspace Digests/Trends, Custom Packs/Plugin Hub & HAR/Burp Import

### Added
- **CycloneDX 1.5 SBOM + VEX Exporter (`core/sbom.py`, `core/reporter.py`, `--format sbom` / `full`)**: Generates OWASP Dependency-Track-compatible `.cdx.json` SBOMs harvesting detected JS libraries (`pkg:npm`), server banners, technologies, OpenAPI/GraphQL/WebSocket `services[]`, OSV.dev CVEs linked to affected components, and high-signal application findings; grouped cleanly in Web Dashboard `ReportStore`.
- **Workspace Scheduled Digest Alerts & Multi-Target Remediation Trends (`core/storage.py`, `core/notify.py`, `core/monitor.py`, `sentinel.py`, `webui/`)**:
  - Added `SentinelStore.get_workspace_trends()` computing per-target risk deltas & remediation stats (`new`/`fixed`/`regressed`/`improving`/`regressing`), plus SQLite `workspace_digests` table and `ScheduleRunner` automated consolidated digest dispatching to Slack, Discord, Telegram, and JSON Webhooks (`Notifier.send_workspace_digest()`).
  - Added CLI `--workspace-trends <name>` & `--workspace-digest <name>`, Web APIs `GET /api/workspaces/<name>/trends`, `POST /api/workspaces/<name>/digest`, `GET/POST/DELETE /api/digests`, and one-click Digest Preview in `#/monitor`.
- **Community Template & Plugin Hub (`modules/templates_scanner.py`, `core/plugin_loader.py`, `sentinel.py`, `webui/`)**:
  - Added Custom Template Pack Loader auto-discovering JSON/YAML pack manifests from `~/.websentinel/packs/`, `--packs-dir`, or direct `--template-pack <file.yaml>` paths.
  - Added validated scaffolding & plugin health tooling: `--new-template <id>`, `--new-plugin <id>`, `--list-plugins`, `--validate-plugins`, selective `--plugin <id>` execution, plus Web APIs `GET /api/plugins`, `POST /api/plugins/scaffold`, and per-scan `enabled_plugins` filtering.
- **Browser HAR 1.2 & Burp Suite XML Traffic Importer + Live TTY Progress (`core/traffic_import.py`, `core/ui.py`, `sentinel.py`, `modules/`, `webui/`)**:
  - Added pure-stdlib `--import-har` & `--import-burp` (with XML `<!ENTITY>` protection) extracting in-scope URLs, forms, JSON API vectors, parameters, subdomains, and JWT tokens (never logged raw) straight into DAST/API/AuthZ, plus `POST /api/import/preview` and Web UI import fields.
  - Added thread-safe `LiveProgress` pure-stdlib TTY progress bar for Fuzzer, Template Scanner, and Live Web Prober (automatically silent in `--quiet`, CI pipes, and Web UI `StdoutRouter`).

## [5.4.1] - 2026-12-10 — Industry-Standard Responsive CLI UX Overhaul

### Improved
- **Industry-Standard Responsive CLI UX (`core/ui.py`, `sentinel.py`, `core/profiler.py`, `webui/server.py`)**:
  - Replaced the flat 75-flag `--help` wall with 9 logical argument groups, compact 3-line `usage:`, concise single-line metavars, Quick Start examples, and `--list-modules`.
  - Built a terminal-width-adaptive UI engine (`core/ui.py`) that renders cleanly from Termux portrait (50–60 cols) to desktop monitors without broken ASCII art or unruly table wrapping, with ANSI-safe truncation, semantic severity/status badges, and numeric column alignment.
  - Added Scan Configuration Card, step-numbered `[step/total]` module headers, Executive Audit Summary Card (Risk Score, severity strip, telemetry, format-tagged report paths), grouped interactive menu, Web Dashboard startup card, and standard `-q`/`--quiet` + `--no-color` (`NO_COLOR` env) output controls.

## [5.4.0] - 2026-12-10 — Workspaces, Correlation, OpenAPI 3.1, Scope Policy, Wordlist Profiles, Issue Exporter & Branding

### Added
- **Program Scope Policy Engine (`core/scope.py`, `--scope-file`)**: Added `ScopePolicy` supporting JSON (`in_scope` / `out_of_scope`) and HackerOne/Bugcrowd line syntax (`*.example.com`, `!staging.example.com`, `!/admin/delete*`) enforced across subdomain ingestion, recon, live prober, crawler, DAST, AuthZ, and Web Dashboard.
- **Curated Tech-Adaptive Wordlist Profiles (`core/config.py`, `modules/fuzzer.py`, `--wordlist-profile`, `--list-wordlists`)**: Added 5 built-in profiles (`quick`, `api`, `cloud`, `backup`, `full`) with automatic tech-stack path boosts (`WordPress`, `Laravel`, `Spring`, `Django`, `PHP`, `Node`), `GET /api/wordlists/profiles`, and Web UI dropdown selector.
- **Fingerprint-Deduped Issue Tracker Exporter (`core/issues.py`, `--export-issues`)**: Pure-stdlib exporter for **GitHub Issues**, **GitLab Issues**, and **Jira** that queries open tickets and matches `<!-- ws-fp:<fingerprint> -->` / `ws-fp-*` labels to prevent duplicate tickets; supports `--issues-min-severity`, `--issues-dry-run`, offline `--issues-from-report`, and `POST /api/issues/export`.
- **Client Report Branding (`core/reporter.py`, `core/diff.py`, `--org-name`, `--report-title`)**: Customizable organization/client name and report title (strictly HTML-escaped) across Executive HTML, Markdown, Executive Diff, Workspace reports, and Web Dashboard scan options.
- **Multi-Target Workspaces (`core/storage.py`, `core/reporter.py`, `sentinel.py`, `webui/`)**:
  - Added backward-compatible SQLite `workspaces` table and `workspace` column migrations for `scans` & `schedules` (`create_workspace`, `list_workspaces`, `get_workspace_summary`, `delete_workspace` safely reassigning scans back to `default`).
  - Added CLI `--workspace <name>`, `--list-workspaces`, and `--workspace-report <name>` exporting consolidated printable HTML, Markdown, and JSON executive workspace reports (`render_workspace_report_*`, `save_workspace_reports`).
  - Added Web Dashboard REST APIs (`GET/POST /api/workspaces`, `GET/DELETE /api/workspaces/<name>`, `GET /api/workspaces/<name>/export?format=html|md|json`, `?workspace=` filtering on history/trends/schedules) plus interactive Workspace switcher & quick-create UI in `#/monitor` and New Scan form.
- **Cross-Module Finding Correlation (`core/reporter.py`, `webui/static/app.js`)**: Automatically merges redundant generic `Directory Fuzzer` hits with richer verified `Template`/`API`/`DAST`/`Crawler` findings on the exact same URL (attaching `corroborated_by` and `✓ +Module` badges in the dashboard) and deduplicates root vs `Subdomain Deep Scan` overlaps.
- **OpenAPI 3.1 Deep Schema Resolver, Async Spec Discovery & Realtime/RPC Discovery (`modules/api_audit.py`, `modules/crawler.py`)**:
  - Upgraded `parse_openapi_spec()` with cycle-safe chained `$ref` resolution, `allOf`/`oneOf`/`anyOf` composition, OpenAPI 3.1 nullable type arrays, format-aware sample bodies (`email`/`uuid`/`uri`/`enum`/`example`), inherited path-item parameters, and OpenAPI 3.1 `webhooks` security checks.
  - Extended `--async-http` concurrent batching to OpenAPI/Swagger spec discovery (`run_api_discovery(..., use_async=True)`) and added GraphQL `queries`/`mutations` extraction during introspection.
  - Added passive **WebSocket (`ws://`/`wss://`)** & **gRPC-Web** endpoint discovery to `modules/crawler.py`, flagging cleartext `ws://` references on `https://` origins (`CWE-319`, `MEDIUM`) and rendering discovered endpoints in the Web Dashboard.

## [5.3.0] - 2026-12-09 — Template Engine v4, Async HTTP Worker, Executive Diff & DevSecOps CI Upgrade

### Added
- **CI/CD Step Summary & Upgraded GitHub Action (`core/reporter.py`, `sentinel.py`, `action.yml`)**:
  - Added `Reporter.render_ci_summary()` / `save_ci_summary()` plus CLI `--summary-md <file>` and `--github-summary` (auto-writing GFM Risk Score, severity table & baseline delta into `$GITHUB_STEP_SUMMARY`).
  - Upgraded `action.yml` with safe `env:` parameter passing, inputs `profile`, `template-packs`, `async-http`, `profile-scan`, `diff-baseline`, `fail-on-new`, `step-summary`, automatic Delta SARIF upload when diffing, and outputs (`sarif-file`, `diff-summary-file`, `exit-code`).
- **SQLite History Scan-to-Scan Diff & Engine v4 Card Polish (`webui/server.py`, `webui/static/app.js`)**:
  - Added `GET /api/history/<scan_id>`, `GET /api/history/diff`, and `GET /api/history/diff/export?format=html|md|sarif` (with triage suppression, `REPORT_CSP`, and attachment downloads) so scans stored in SQLite can be compared even without JSON report files on disk.
  - Added interactive SQLite History Comparison card & `async_http`/`template_packs` schedule inputs in `#/monitor`, plus Engine v4 `dsl` matchers, `payloads` matrix badges, and `pack:*` chips on Template Catalog cards.
- **Async Directory Fuzzer & Web Crawler (`modules/fuzzer.py`, `modules/crawler.py`, `sentinel.py`)**: Extended `--async-http` pure-stdlib `asyncio` batch worker to Module 4 (BFS page waves + external JS/SourceMap inspection) and Module 5 (directory/sensitive-file fuzzing while preserving Soft-404 calibration, SPA fallback filtering, and `.git/HEAD`/`.env` verification).
- **Executive Diff Exporters & PR CI Gating (`core/diff.py`, `sentinel.py`, `webui/server.py`, `webui/static/app.js`)**:
  - Added `--diff <baseline.json>`, offline `--diff-reports <old.json> <new.json>`, and `--fail-on-new` (fail CI only on new/regressed findings >= `--fail-on`).
  - Added self-contained printable **Executive HTML Diff / Retest Report** (with Risk Score delta & strict HTML escaping), **PR-ready Markdown Diff**, and **Delta SARIF 2.1.0** (exporting only new/regressed findings with `deltaStatus`).
  - Added `GET /api/reports/<name>/diff/export?other=<other>&format=html|md|sarif` (with sandbox CSP + attachment headers) and one-click HTML/MD/Delta SARIF diff download buttons + Risk Delta chip in Web Dashboard.
- **Curated Template Packs (`modules/templates_scanner.py`, `sentinel.py`, `webui/`)**: Added 8 built-in packs (`quick-wins`, `cloud-devops`, `api-graphql`, `java-spring`, `php-cms`, `python-web`, `secrets-vcs`, `v4-dsl`), CLI `--template-pack` / `--list-packs`, `GET /api/templates/packs`, and one-click pack filter chips in Web Dashboard.
- **Template Engine v4 (`core/dsl.py`, `modules/templates_scanner.py`, `templates/`)**:
  - Added safe pure-Python AST-based **`dsl` matchers** (zero `eval()`, strict AST node & function arity whitelist supporting `&&`, `||`, `!`, `contains`, `icontains`, `contains_any`, `contains_all`, `regex`, `header_value`, `has_header`, `json_field`, `len`, hashing/encoding helpers, and runtime DoS guards).
  - Added declarative **`payloads` matrix** engine (`batteringram`, `pitchfork`, `clusterbomb`, bounded combinations, `stop_at_first_match`, and `matched_payloads` finding metadata) plus strict schema/DSL validation in `validate_template()`.
  - Added 3 defensive Engine v4 YAML templates (`spring_actuator_sensitive_matrix.yaml`, `debug_pprof_exposure.yaml`, `exposed_config_matrix_dsl.yaml`), bringing bundled rules to **63** (35 JSON + 28 YAML).
- **Pure-Stdlib Async HTTP Batch Worker (`core/async_http.py`, `--async-http`)**: Added zero-dependency `asyncio` concurrent HTTP/1.1 worker (`run_async_batch`, `run_async_probe_groups`) supporting bounded concurrency, chunked/gzip decoding, redirects, truncation safety, cooperative cancellation, and shared `HttpTelemetry`, integrated into `modules/web_prober.py`, `modules/templates_scanner.py`, CLI, and Web Dashboard.
- **Scan Performance Profiler (`core/profiler.py`, `--profile-scan`)**: Tracks per-module wall/CPU time, request/byte/error/429 deltas, throughput (`req/s`), transport mode (`async-h1` / `stdlib-h1` / `httpx-h2`), and bottleneck hints — exported in JSON, Markdown, HTML reports, CLI summary table, and Web Dashboard results viewer.
- **CLI Baseline & Suppression Management (`core/config_profile.py`, `sentinel.py`)**: Added `--export-ignore` (exporting `.websentinel-ignore.json` from SQLite triage or `--from-report <report.json>` with optional `--severity` filter) and `--ignore-add` / `--ignore-reason` for direct fingerprint baseline maintenance without manual JSON editing.
- **Web Dashboard v5.2/Stage 2 Feature Parity (`webui/server.py`, `webui/static/app.js`)**:
  - Exposed `--profile bugbounty` / `appsec`, `Bug Bounty` module preset, crawler caps (`max_pages`, `max_scripts`), declarative `auth_profile` & `auth_profile_secondary` (strictly redacted from summaries and never saved to `localStorage`), `--authz-write-probes`, OAST settings (`oast_url`, `oast_poll_url`, `oast_listen`, `oast_public_url` with guaranteed cleanup in `finally:`), `--async-http` toggle, and external subdomain/URL imports.
  - Added `GET /api/triage/export-ignore` endpoint (with `?dl=1` attachment mode) and one-click `.websentinel-ignore.json` export buttons in both the Findings triage toolbar and Monitoring view.
  - Added `'Live Web Prober'` module renderer (priority-ranked HTTP/HTTPS service table), collapsible **Scan Performance Profile** viewer, Engine v4 Template Playground (`payloads` + `dsl` sample), updated Module 12 UI (`JWT Active Probes`, `BOLA/IDOR Probes`, replay `Method`), and synchronized module metadata (`Template Scanner v4 (63 Rules)`).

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

[5.3.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v5.3.0
[5.2.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v5.2.0
[5.1.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v5.1.0
[5.0.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v5.0.0
[4.0.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v4.0.0
[3.2.1]: https://github.com/anggalabs/web-sentinel/releases/tag/v3.2.1
[3.2.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v3.2.0
[3.1.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v3.1.0
