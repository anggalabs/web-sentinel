# HANDOFF.md — Active Session State

> Keep this file **<= 60 lines** (latest 1-2 sessions only; older history lives in `git log` & `CHANGELOG.md`).
> Read this first at session start. Updated automatically before ending any session/turn that changes files.

## Snapshot
- **Version / Branch**: **`v5.4.0`** released on `master` (GitHub + PyPI + GHCR Docker)
- **Last Verified**: `2026-12-10` (`115/115 tests OK`, `63/63 templates valid`, `0 ResourceWarnings`)
- **Last Session**: `2026-12-10 00:35 WIB` | Agent: `Gemini (Antigravity)` | Device: `Termux-Android`

## Completed in Last Session (`v5.4.0` — Stages 5–8)
- **Stage 5 — Multi-Target Workspaces & Cross-Module Correlation (`core/storage.py`, `core/reporter.py`, `sentinel.py`, `webui/`)**:
  - SQLite `workspaces` table + idempotent `PRAGMA table_info` migration for `scans`/`schedules`, rollup Risk Score, CLI `--workspace`/`--list-workspaces`/`--workspace-report`, Web UI workspace switcher & export APIs, plus `correlate_cross_module_findings()` (`corroborated_by` + `✓ +Module` badges).
- **Stage 6 — OpenAPI 3.1 Deep Resolver, Async Spec Discovery & WebSocket/gRPC-Web (`modules/api_audit.py`, `modules/crawler.py`)**:
  - Cycle-safe chained `$ref`, `allOf`/`oneOf`/`anyOf`, nullable types, format-aware sample bodies, `webhooks` checks, async OpenAPI discovery, GraphQL `queries`/`mutations`, and passive WebSocket (`ws://`/`wss://`, `CWE-319`) & gRPC-Web discovery.
- **Stage 7 — Program Scope Policy & Curated Wordlist Profiles (`core/scope.py`, `core/config.py`, `modules/fuzzer.py`)**:
  - `ScopePolicy` (`--scope-file`, HackerOne syntax & JSON `in_scope`/`out_of_scope`) + 5 tech-adaptive `WORDLIST_PROFILES` (`quick`, `api`, `cloud`, `backup`, `full`, `--wordlist-profile`, `--list-wordlists`, `GET /api/wordlists/profiles`).
- **Stage 8 — Fingerprint-Deduped Issue Tracker Exporter & Client Branding (`core/issues.py`, `core/reporter.py`, `core/diff.py`, `webui/`)**:
  - `IssueExporter` for GitHub/GitLab/Jira (`<!-- ws-fp:<fp> -->` & `ws-fp-*` dedup, `--export-issues`, `--issues-min-severity`, `--issues-dry-run`, `--issues-from-report`, `POST /api/issues/export`) + HTML-escaped `--org-name`/`--report-title` branding.
- Bumped `pyproject.toml` + `core/config.py` to `5.4.0`, finalized `CHANGELOG.md`/`README.md`/`AGENTS.md`, tagged `v5.4.0`, pushed to GitHub -> PyPI + GHCR.

## Next Up (Start Here)
1. On Laptop or another device: `git pull` and run `python scripts/verify.py`.
2. Next roadmap candidates (`v5.5.0`): Plugin Marketplace / custom YAML pack loader, Webhook/Slack digest scheduler for Workspaces, or optional SARIF/CycloneDX SBOM correlation.

## Active Decisions & Environment Notes
- **Issue Deduplication**: `core/issues.py` queries open issues labeled `web-sentinel` and matches `<!-- ws-fp:<fp> -->` (GitHub/GitLab) or `ws-fp-<fp[:12]>` (Jira) to prevent duplicates.
- **Branding & Migration Safety**: `--org-name`/`--report-title` strictly escaped with `html.escape(..., quote=True)`; SQLite migrations are idempotent via `PRAGMA table_info`.
- **Auto-Handoff**: `.agents/hooks.json`, `.claude/settings.json`, and `.gemini/settings.json` enforce `HANDOFF.md` updates automatically.
