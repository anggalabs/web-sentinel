# HANDOFF.md — Active Session State

> Keep this file **<= 60 lines** (latest 1-2 sessions only; older history lives in `git log` & `CHANGELOG.md`).
> Read this first at session start. Updated automatically before ending any session/turn that changes files.

## Snapshot
- **Version / Branch**: **`v5.7.0`** STAGED (not yet released) on branch `claude/halo-fe9ou0` (base `ad25358`). `master` is still `v5.6.0`.
- **Last Verified**: `2026-12-13` (`148/148 tests OK`, `63/63 templates valid`, `100% Precision/Recall/Trap-Suppression`, `0 ResourceWarnings`) on Python 3.13 + PyYAML.
- **Last Session**: `2026-12-13` | Agent: `Claude Code (Opus 4.8)` | Device: `Cloud`

## Completed in Last Session (`v5.7.0` — Scan-Result Quality Phase 2)
- **GraphQL AuthZ differential (`modules/auth_audit.py:audit_graphql_authz`, `sentinel.py`, `webui/server.py`)**: discovered GraphQL endpoints + introspected query fields now flow into Module 12 (`ScanContext.graphql_endpoints`); read-only root-query replay across primary/secondary/unauth detects GraphQL BOLA + unauthenticated BAC. Mutations are NEVER executed; public fields proven public are not flagged.
- **Active CSRF verification (`audit_csrf`, `--csrf-verify`)**: always-on session-cookie SameSite hygiene + opt-in (cookie-auth) cross-origin token-enforcement probe on write endpoints.
- **BFLA deepening (`audit_access_control_diff`)**: schema-synthesized benign body (from OpenAPI `sample_body`) + unauthenticated differential (secondary-accepted/unauth-rejected => `confirmed`; both-accepted => "open to any session"); 400/422 still a `likely` signal.
- **Deeper DAST verification (`modules/dast_scanner.py:_confirm_param_reflection`)**: random-marker re-request confirms causal reflection; suppresses non-causal canary XSS false positives; sets `confirmed` + `evidence_snippet`.
- **Pre-existing fix (unrelated to Phase 2)**: `webui/server.py` `/api/templates/validate` & `POST /api/templates` now catch template parse errors (malformed YAML under PyYAML) => graceful failure instead of HTTP 500.
- Bumped version (`pyproject.toml`, `core/config.py`), added `tests/test_v57_authz_csrf_dast.py` (8 tests), updated `AGENTS.md`/`README.md`/`CHANGELOG.md`.

## Next Up (Start Here)
1. Review the staged diff, then (only if you want to ship): commit on `claude/halo-fe9ou0`, open PR to `master`, and after merge tag `v5.7.0` to trigger PyPI + GHCR release workflows.
2. Optional Phase 2 extension: GraphQL field-argument-aware probing (currently fields requiring args are skipped), and multi-step/session-replay auth verification.

## Active Decisions & Environment Notes
- **Core Invariants held**: 100% stdlib core (`dependencies = []`), `0 ResourceWarnings` on `-W error`, strict Web UI CSP + `el()`/`textContent`, and strictly authorized **non-destructive** auditing — CSRF-active & BFLA write probes stay opt-in (`--csrf-verify` / `--authz-write-probes`); GraphQL replay is read-only (no mutations).
- **Env note**: baseline was recorded on Python 3.14 w/o PyYAML; this container is Python 3.13 **with PyYAML** (`yaml_engine=pyyaml`), which is what surfaced the webui parse-500 (now fixed).
- **Auto-Handoff**: `.agents/hooks.json`, `.claude/settings.json`, `.gemini/settings.json` enforce `HANDOFF.md` updates automatically.
