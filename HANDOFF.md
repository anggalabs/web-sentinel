# HANDOFF.md — Active Session State

> Keep this file **<= 60 lines** (latest 1-2 sessions only; older history lives in `git log` & `CHANGELOG.md`).
> Read this first at session start. Updated automatically before ending any session/turn that changes files.

## Snapshot
- **Version / Branch**: **`v5.5.0`** released on `master` (GitHub + PyPI + GHCR Docker)
- **Last Verified**: `2026-12-10` (`125/125 tests OK`, `63/63 templates valid`, `0 ResourceWarnings`)
- **Last Session**: `2026-12-10 02:15 WIB` | Agent: `Gemini (Antigravity)` | Device: `Termux-Android`

## Completed in Last Session (`v5.5.0` — Stages 9–12)
- **Stage 9 — CycloneDX 1.5 SBOM + VEX (`core/sbom.py`, `core/reporter.py`, `sentinel.py`, `webui/`)**:
  - `build_cyclonedx_sbom()` + `Reporter.save_sbom()` (`.cdx.json`, `--format sbom` & `--format full`) mapping JS libs (`pkg:npm`), server banners, technologies, OpenAPI/GraphQL/WS `services[]`, OSV CVEs & findings; grouped under `sbom` in `ReportStore`.
- **Stage 10 — Workspace Digests & Remediation Trends (`core/storage.py`, `core/notify.py`, `core/monitor.py`, `webui/`)**:
  - `get_workspace_trends()` per-target remediation deltas, SQLite `workspace_digests` table, `Notifier.send_workspace_digest()`, `ScheduleRunner` automated digests, CLI `--workspace-trends`/`--workspace-digest`, and Web APIs (`/api/workspaces/<name>/trends`, `/digest`, `/api/digests`).
- **Stage 11 — Custom Packs, Scaffolding & Plugin Hub (`modules/templates_scanner.py`, `core/plugin_loader.py`, `webui/`)**:
  - Custom JSON/YAML template packs (`~/.websentinel/packs/`, `--packs-dir`, direct file `--template-pack`), `scaffold_template()` (`--new-template`), `scaffold_plugin()` (`--new-plugin`), `validate_plugins()` (`--list-plugins`, `--validate-plugins`), selective `--plugin`, and `/api/plugins` + `/api/plugins/scaffold`.
- **Stage 12 — HAR 1.2 / Burp XML Importer & Live TTY Progress (`core/traffic_import.py`, `core/ui.py`, `modules/`, `webui/`)**:
  - `parse_har_data()` & `parse_burp_xml_data()` (`--import-har`, `--import-burp`, `<!ENTITY>` guard, `/api/import/preview`) feeding in-scope URLs, forms, JSON API vectors, params & JWTs into DAST/AuthZ + thread-safe `LiveProgress` TTY bar.
- Bumped `pyproject.toml` + `core/config.py` to `5.5.0`, finalized `CHANGELOG.md`/`README.md`/`AGENTS.md`, tagged `v5.5.0`, pushed to GitHub -> PyPI + GHCR.

## Next Up (Start Here)
1. On Laptop or another device: `git pull` and run `python scripts/verify.py`.
2. Next roadmap candidates (`v5.6.0` / `v6.0.0`): GraphQL/OpenAPI fuzzing depth, distributed worker queue, or CI policy-as-code rules.

## Active Decisions & Environment Notes
- **Token & XML Safety**: `core/traffic_import.py` preserves JWT dicts (`{"token", "source"}`) for Module 12 without echoing raw tokens in summaries/job APIs, and blocks XML `<!ENTITY>` declarations.
- **Python 3.8 Syntax & XSS Safety**: Verified `ast.parse(..., feature_version=(3, 8))` across all core/modules/CLI/WebUI and zero untrusted `innerHTML` in `webui/static/app.js`.
- **Auto-Handoff**: `.agents/hooks.json`, `.claude/settings.json`, and `.gemini/settings.json` enforce `HANDOFF.md` updates automatically.
