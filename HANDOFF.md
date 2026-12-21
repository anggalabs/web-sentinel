# HANDOFF.md — Active Session State

> Keep this file **<= 60 lines** (latest 1-2 sessions only; older history lives in `git log` & `CHANGELOG.md`).
> Read this first at session start. Updated automatically before ending any session/turn that changes files.

## Snapshot
- **Version / Branch**: **`v5.8.0`** released on `master` (GitHub + PyPI + GHCR Docker)
- **Last Verified**: `2026-12-22` (`156/156 tests OK`, `63/63 templates valid`, `accuracy_benchmark 100%`, `realworld_benchmark 100%` offline + live Docker OWASP Juice Shop v20.5.0, `0 ResourceWarnings`, Python 3.8 AST OK)
- **Last Session**: `2026-12-22 05:03 WIB` | Agent: `Gemini (Antigravity)` | Device: `Cloud-VM-Linux`

## Completed in Last Session (`v5.8.0` — Real-World Benchmark Tuning, GraphQL Arg AuthZ, Multi-Step/Replay Auth & Web UI)
- **GraphQL Field-Argument-Aware AuthZ** (`modules/api_audit.py`, `modules/auth_audit.py`): rich introspection (`query_details` args + scalar subfields, compact fallback), primary-owned ID seeding, error-inferred arg retry, `__typename`-only & per-user JSON identity-conflict FP suppression (strictly read-only; mutations never run).
- **Multi-Step Auth & Session-Replay Verification** (`core/auth.py`, `modules/auth_audit.py`, `core/knowledge.py`, `sentinel.py`): added `type: "multi_step"` login macro (`steps[]`, `{{var}}` extract/interpolate, `401` auto-refresh) + opt-in `--session-replay` isolated Session Fixation (`CWE-384`) & Post-Logout Token Replay (`CWE-613`) verification; fixed `core/knowledge.py` CWE precedence (`CWE-347`/`384`/`613` before `CWE-284`).
- **Web UI Wiring** (`webui/server.py`, `webui/static/app.js`): fixed `csrf_verify` validation, added `session_replay` validation, wired `f-csrfverify` & `f-sessionreplay` checkboxes + Module 12 probe counters (strict CSP / `el()`/`textContent`).
- **Real-World Benchmark & Live Juice Shop v20.5.0 Tuning** (`benchmarks/realworld_benchmark.py`, `core/reporter.py`, `core/baseline.py`, `modules/crawler.py`, `modules/api_audit.py`, `modules/dast_scanner.py`, `modules/auth_audit.py`): built Juice Shop / crAPI / DVWA harness (`--url` live + `--suite all` offline); tuned public metadata FP suppression (`/robots.txt`/`security.txt`), template-literal JS API routes & query params, `swagger-ui-init.js` parsing, Open Directory Listing (`CWE-548`), nested-paren SQL probe (`'))`), cookieless `SameSite` fallback, and dynamic baseline prefix boundary snapping (25/25 stress runs OK).
- **Release**: added `tests/test_v58_realworld_gql_replay_webui.py`, synced `README.md` / `CHANGELOG.md` / `AGENTS.md`, bumped to `5.8.0`, tagged `v5.8.0`, and published to GitHub + PyPI + GHCR Docker.

## Next Up (Start Here)
1. On Laptop or Termux: `git pull` and run `python scripts/verify.py`.
2. Next milestone (**v5.9.0** candidates):
   - Live Docker benchmark tuning against OWASP crAPI & DVWA containers using `benchmarks/realworld_benchmark.py --url`.
   - GraphQL nested/fragment query coverage or automated OAuth2 / OIDC PKCE & refresh-token rotation audit checks.

## Active Decisions & Environment Notes
- **Core Invariants**: 100% stdlib core (`dependencies = []`, Python `>=3.8`), `0 ResourceWarnings`, strict Web UI CSP + `el()`/`textContent`, and strictly authorized **non-destructive** auditing (`--csrf-verify`, `--authz-write-probes`, `--session-replay` opt-in; GraphQL AuthZ read-only).
- **Auto-Handoff**: `.agents/hooks.json`, `.claude/settings.json`, and `.gemini/settings.json` enforce `HANDOFF.md` updates automatically.
