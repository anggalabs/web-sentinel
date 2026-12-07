---
description: Wrap up the session and update HANDOFF.md for switching AI agents or devices with minimal context overhead
argument-hint: "[optional note about next step or device]"
---

Execute the **End-of-Session Handoff Protocol** for Web-Sentinel (note from user, if any: `$ARGUMENTS`):

1. **Inspect Workspace**: Run `git status --short` and `git diff --stat`.
2. **Verify**:
   - Run `python scripts/verify.py` if any `.py`, template, or webui asset changed.
   - Run `python scripts/verify.py --quick` if only `.md` or config/memory files changed.
3. **Update `HANDOFF.md` (Strict cap: <= 60 lines)**:
   - Overwrite the previous session's details (keep only the latest 1–2 sessions; older history stays in `git log`).
   - Update `Snapshot` (version/branch, exact verified test count, timestamp, Agent: `Claude Code`, Device: `Laptop-Win` or `Termux-Android`).
   - Summarize changes in 3–5 bullets with exact file paths.
   - Write concrete `Next Up (Start Here)` items (incorporate `$ARGUMENTS` if provided).
4. **Sync Stable Docs Only If Impacted**:
   - `AGENTS.md` (architecture/invariants), `README.md` (CLI/features), `CHANGELOG.md` (notable/release changes). Skip if unaffected.
5. **Final Output (Bahasa Indonesia)**:
   - Give a concise summary of changes, actual verification result, and a copy-paste `git add ... && git commit -m "..." && git push` block (do not commit/push automatically unless explicitly requested).
