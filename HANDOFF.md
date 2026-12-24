# HANDOFF.md — Active Session State

> Keep this file **<= 60 lines** (latest 1-2 sessions only; older history lives in `git log` & `CHANGELOG.md`).
> Read this first at session start. Updated automatically before ending any session/turn that changes files.

## Snapshot
- **Version / Branch**: **`v5.10.0`** released on `master` (GitHub + PyPI + GHCR Docker)
- **Last Verified**: `2026-12-24` (`176/176 tests OK`, `75/75 templates valid` incl. `40/40` under `yaml_lite`, `accuracy_benchmark 100%`, `realworld_benchmark 100%`, `0 ResourceWarnings`, Python 3.8 AST OK)
- **Last Session**: `2026-12-24 22:17 WIB` | Agent: `Gemini (Antigravity)` | Device: `Cloud-VM-Linux`

## Completed in Last Session (`v5.10.0` — WebSocket CSWSH Audit, API3 BOPLA, Host/Cache Hygiene & 75 Modern Templates)
- **Live DVWA Validation & Core Auth/DSL Fixes** (`core/auth.py`, `core/dsl.py`):
  - Fixed `multi_step` dict `body` form/JSON encoding and `verify_url` redirect-to-login detection (ephemeral `ws-dvwa` cleaned up).
  - Fixed leading unary `!` whitespace bug in `core/dsl.py` `_translate_dsl_ops()`.
- **Active RFC 6455 WebSocket Security Audit** (`modules/api_audit.py`, `sentinel.py`, `core/knowledge.py`):
  - Added pure-stdlib `_ws_handshake_check()` & `audit_websocket_endpoints()` testing CSWSH (`CWE-1385`) cross-origin upgrades and unauthenticated upgrades on sensitive WS paths, wired from crawler into Module 4 API audit.
- **API3:2023 BOPLA + Host Header & Cache-Control Hygiene** (`modules/auth_audit.py`, `modules/misconfigs.py`, `core/reporter.py`, `core/knowledge.py`):
  - Added recursive JSON sensitive-property scanner (`scan_json_excessive_exposure`, `audit_excessive_data_exposure`, `CWE-213`, redacted values + schema/placeholder FP suppression).
  - Added `test_host_header()` (`CWE-644`) and authenticated `test_cache_control()` (`CWE-524`) to Module 6 & Reporter.
- **Modern Template Expansion, Web UI & Release** (`templates/`, `modules/templates_scanner.py`, `webui/static/app.js`, `tests/test_v510_ws_bopla_host_templates.py`):
  - Expanded bundled library from `63` to **`75` rules** (`35` JSON + `40` YAML) with 12 Cloud/SPA/AI-LLM rules + 9th pack `modern-cloud-ai`.
  - Surfaced `SPA Lazy Chunks`, `WebSockets Audited`, GraphQL Alias/Depth badges, `Host Header`/`Cache-Control` cards, and `BOPLA JSON` counter in Web UI; added 7 offline tests, bumped to `5.10.0`, tagged `v5.10.0`, and published to GitHub + PyPI + GHCR Docker.

## Next Up (Start Here)
1. On Laptop or Termux: `git pull --tags && python scripts/verify.py`.
2. Next milestone (**v6.0.0** candidates):
   - Optional DevOps: configure PyPI Trusted Publishing (OIDC) on pypi.org and migrate `.github/workflows/release.yml` off `PYPI_API_TOKEN`.
   - Interactive Attack Surface Topology / Dependency Graph in Web Dashboard or OWASP crAPI live multi-container Docker benchmark validation.

## Active Decisions & Environment Notes
- **Core Invariants**: 100% stdlib core (`dependencies = []`, Python `>=3.8`), `0 ResourceWarnings`, strict Web UI CSP + `el()`/`textContent`, and strictly authorized **non-destructive** auditing.
- **Auto-Handoff**: `.agents/hooks.json`, `.claude/settings.json`, and `.gemini/settings.json` enforce `HANDOFF.md` updates automatically.
