# HANDOFF.md — Active Session State

> Keep this file **<= 60 lines** (latest 1-2 sessions only; older history lives in `git log` & `CHANGELOG.md`).
> Read this first at session start. Updated automatically before ending any session/turn that changes files.

## Snapshot
- **Version / Branch**: `v5.3.0` released on `master` (tag `v5.3.0` -> GitHub, PyPI & GHCR Docker)
- **Last Verified**: `2026-12-09` (`105/105 tests OK`, `63/63 templates valid`, `0 ResourceWarnings`)
- **Last Session**: `2026-12-09 23:20 WIB` | Agent: `Gemini (Antigravity)` | Device: `Termux-Android`

## Completed in Last Session (Release `v5.3.0`: Stages 2–4)
- **Stage 2 — Template Engine v4, Async HTTP & Scan Profiler (`core/dsl.py`, `core/async_http.py`, `core/profiler.py`, `modules/templates_scanner.py`, `modules/web_prober.py`, `templates/`)**:
  - Safe zero-`eval` AST `dsl` matchers + `payloads` matrix (`batteringram`/`pitchfork`/`clusterbomb`) + 3 defensive v4 YAML templates (**63 bundled rules**).
  - Pure-stdlib `asyncio` HTTP worker (`--async-http`) + `ScanProfiler` (`--profile-scan`) across CLI, JSON/MD/HTML reports, and Web Dashboard.
- **Stage 3 — Async Fuzzer/Crawler, Executive Diff Exporters & Curated Template Packs (`modules/fuzzer.py`, `modules/crawler.py`, `core/diff.py`, `modules/templates_scanner.py`)**:
  - Extended `--async-http` to Module 4 (BFS waves + JS/SourceMap batches) and Module 5 (Soft-404/SPA-safe fuzzer).
  - Executive HTML / PR Markdown / Delta SARIF 2.1.0 diff exporters (`--diff`, `--diff-reports`, `--fail-on-new`, `/api/reports/<name>/diff/export`) + 8 curated Template Packs (`--template-pack`, `--list-packs`, `/api/templates/packs`).
- **Stage 4 — CI Step Summary, GitHub Action v5.3 & SQLite History Diff (`core/reporter.py`, `sentinel.py`, `action.yml`, `webui/`)**:
  - Added `--summary-md` / `--github-summary` (`Reporter.render_ci_summary` / `save_ci_summary`) and upgraded `action.yml` with safe `env:` inputs (`profile`, `template-packs`, `async-http`, `diff-baseline`, `fail-on-new`, `step-summary`), Delta SARIF upload, and structured outputs.
  - Added `GET /api/history/<id>`, `GET /api/history/diff`, `GET /api/history/diff/export` (triage-aware) + interactive SQLite History Diff panel & Engine v4 Template Card badges in `webui/static/app.js`.
- Bumped version to `5.3.0` (`pyproject.toml`, `core/config.py`, `README.md`, `CHANGELOG.md`, `AGENTS.md`) and pushed `master` + tag `v5.3.0`.

## Next Up (Start Here)
1. On Laptop or another device: `git pull` and run `python scripts/verify.py`.
2. Next feature candidates (`v5.4.0`): Multi-target Workspace/Project grouping in SQLite & Web UI, Async DAST fast-check acceleration, or OpenAPI v3.1 / gRPC-Web discovery.

## Active Decisions & Environment Notes
- **Action Security**: `action.yml` passes all inputs via `env: WS_*` variables (never raw `${{ inputs.* }}` inside shell `run:`).
- **Diff & Sandbox Safety**: HTML diff escapes all cells; Web UI diff exports enforce `REPORT_CSP` (`sandbox;`); `core/async_http.py` cleans loops/sockets (`0 ResourceWarnings` on Python 3.14); `core/dsl.py` uses strict AST whitelist.
- **Auto-Handoff**: `.agents/hooks.json`, `.claude/settings.json`, and `.gemini/settings.json` enforce `HANDOFF.md` updates automatically.
