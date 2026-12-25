# HANDOFF.md — Active Session State

> Keep this file **<= 60 lines** (latest 1-2 sessions only; older history lives in `git log` & `CHANGELOG.md`).
> Read this first at session start. Updated automatically before ending any session/turn that changes files.

## Snapshot
- **Version / Branch**: **`v6.0.0`** released on `master` (GitHub + PyPI + GHCR Docker)
- **Last Verified**: `2026-12-25` (`304/304 tests OK`, `75/75 templates valid`, `accuracy_benchmark 100%`, `realworld_benchmark` offline & `--local-live` `100%` incl. critical recall `8/8`, `0 ResourceWarnings`, Python 3.8 AST OK)
- **Last Session**: `2026-12-25 07:35 WIB` | Agent: `Gemini (Antigravity)` | Device: `Cloud-VM-Linux`

## Completed in Last Session (`v6.0.0` — Critical Hunt, Deep Critical Checks, Auth Discovery, Topology, OAST, Nuclei Import & LAN Dashboard)
- **Dashboard LAN / Phone Access (`--web --lan`)** (`webui/server.py`, `sentinel.py`, `webui/static/app.js`, `tests/test_webui_lan_access.py`): default bind remains localhost-only; `--lan` binds `0.0.0.0`, prints Local + Phone URL, auto-generates auth token if unset, exchanges `?token=` for `HttpOnly; SameSite=Strict` cookie + clean redirect, and enforces private/link-local/`*.local` Host validation (`421` on public/rebinding Hosts).
- **Authenticated Deep Crawl & Discovery (`--auth-crawl`)** (`core/discovery.py`, crawler/api/param/spa/traffic/auth): GET-only two-account post-login crawl, auth-only endpoints + primary object IDs, bounded refresh, deduped/value-scored routes with per-source stats.
- **Critical Hunt (`--critical-hunt`) & Critical Checks** (`core/critical.py`, `modules/critical_checks.py`, `modules/dast_scanner.py`): high-signal critical/high pathways, exploit chaining, upload/mass-assignment/prototype-pollution differential checks, plus race/cache/reset/OAuth/GraphQL-mutation/WebSocket/JWT-weak-secret/second-order checks (all bounded & non-destructive).
- **Interactive Attack Surface Topology (`#/topology`, shortcut `G`)** (`core/topology.py`, `webui/server.py`, `webui/static/{index.html,app.js,style.css}`): pure-stdlib read-only SVG topology graph with 140-node rollup cap & strict CSP/`textContent`.
- **Operator OAST, Safe Nuclei Import & Benchmarks** (`core/oast.py`, `core/nuclei_import.py`, `benchmarks/realworld_benchmark.py`, `.github/workflows/ci.yml`): `--oast-server`/`--oast-token-env`, read-only `--nuclei-templates` importer, expanded 37-case/16-trap real-world benchmark + `--local-live` + `--min-critical-recall 100` CI gate; audited, verified, bumped to `6.0.0`, tagged `v6.0.0`, and published to GitHub + PyPI + GHCR Docker.

## Next Up (Start Here)
1. On Laptop or Termux: `git pull --tags && python scripts/verify.py`.
2. Optional live upstream validation against self-hosted Juice Shop/DVWA/crAPI (`--suite <name> --url ... --min-critical-recall 80`).
3. Optional DevOps: configure PyPI Trusted Publishing (OIDC) on pypi.org and migrate `.github/workflows/release.yml` off `PYPI_API_TOKEN`.

## Active Decisions & Environment Notes
- **Core Invariants**: 100% stdlib core (`dependencies = []`, Python `>=3.8`), `0 ResourceWarnings`, strict Web UI CSP + `el()`/`textContent`, LAN-safe auth/Host checks, strictly authorized **non-destructive** auditing.
- **Auto-Handoff**: `.agents/hooks.json`, `.claude/settings.json`, and `.gemini/settings.json` enforce `HANDOFF.md` updates automatically.
