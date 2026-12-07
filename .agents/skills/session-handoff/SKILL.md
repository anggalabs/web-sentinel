---
name: session-handoff
description: >-
  End-of-session handoff workflow for Web-Sentinel across Gemini, Claude Code,
  Laptop, and Termux. Activate when wrapping up a task or when the user says
  handoff, selesai, wrap up, pindah agent, or pindah device.
---

# Session Handoff Checklist (Zero Context Waste)

Run this procedure at the end of a coding session before switching AI agents or devices:

1. **Inspect Changes**:
   - Run `git status --short` and `git diff --stat` to see exactly what changed.
2. **Verify Quality**:
   - If code or templates changed, run `python scripts/verify.py`.
   - If only documentation/memory files changed, run `python scripts/verify.py --quick`.
3. **Update `HANDOFF.md` (Strict Cap: <= 60 lines)**:
   - Update **Snapshot**: current version/branch, date/time (WIB), Agent (`Gemini (Antigravity)` or `Gemini CLI`), Device (`Laptop-Win` or `Termux-Android`), and exact test/template verification results observed.
   - Replace **Completed in Last Session** with 3–5 concise bullets mentioning exact file paths.
   - Update **Next Up (Start Here)** with the exact next actions or open blockers so the next agent starts with zero repo exploration.
   - Keep **Active Decisions & Environment Notes** trimmed to active items only.
4. **Update Stable Docs Only If Needed**:
   - Update `AGENTS.md` only if architecture, modules, invariants, or workflows changed.
   - Update `README.md` only if CLI flags, supported outputs, or user-facing features changed.
   - Update `CHANGELOG.md` only for releases or notable unreleased changes.
5. **Present Handoff Summary (in Bahasa Indonesia)**:
   - Summarize what changed, verification output, and any open items.
   - Provide a ready-to-copy `git add ... && git commit -m "..." && git push` command (only execute `commit`/`push` if the user explicitly requested it).
