# CLAUDE.md — Claude Code Project Entry Point

@AGENTS.md
@HANDOFF.md

## Claude Code Session Workflow (Low Context Overhead)
- **User Language**: Reply in **Bahasa Indonesia** (technical terms in English are fine; keep replies concise and direct). Repo docs and code comments stay in **English**.
- **Session Start**: `AGENTS.md` and `HANDOFF.md` are already imported above—do **not** burn context reading `CHANGELOG.md`, `README.md`, or scanning unrelated modules unless the task requires it.
- **Cross-Platform Commands**: Development switches between **Windows (PowerShell)** and **Android Termux (bash)**. Prefer `python scripts/verify.py` over POSIX-only globs like `core/*.py`.
- **Automatic Session End (No Manual `/handoff` Needed)**: Whenever you modify files in a task, **automatically** update `HANDOFF.md` (`<= 60` lines) and impacted docs (`AGENTS.md`/`README.md`/`CHANGELOG.md` only if warranted), run `python scripts/verify.py` (or `--quick`), and output a copy-paste `git` sync command **before** concluding your reply. `.claude/settings.json` also runs `scripts/handoff_guard.py` automatically on `Stop` as a safety net.
