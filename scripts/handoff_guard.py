"""Automatic end-of-turn handoff guard for Antigravity, Claude Code, and Gemini CLI.

Reads lifecycle hook JSON from stdin and prompts the agent to update HANDOFF.md
automatically whenever project files changed more recently than HANDOFF.md, so the
user never has to invoke /handoff manually.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
HANDOFF_FILE = "HANDOFF.md"
MAX_HANDOFF_LINES = 60
MTIME_TOLERANCE_SEC = 2.0
IGNORED_PREFIXES = ("reports/", "__pycache__/", "dist/", "build/", ".pytest_cache/")
IGNORED_SUFFIXES = (".pyc", ".pyo", ".db", ".db-wal", ".db-shm")


def _read_stdin_payload() -> dict:
    """Parse JSON hook payload from stdin without failing on empty/invalid input."""
    try:
        raw = sys.stdin.read().strip()
        if not raw:
            return {}
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _should_ignore(rel_path: str) -> bool:
    """Return True for runtime artifacts that do not require a session handoff update."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm == HANDOFF_FILE:
        return True
    if any(norm.startswith(prefix) or f"/{prefix}" in norm for prefix in IGNORED_PREFIXES):
        return True
    return norm.endswith(IGNORED_SUFFIXES)


def _git_changed_files(repo_root: Path) -> Tuple[bool, List[str]]:
    """Return (handoff_dirty, work_files) from `git status --porcelain -z -uall`."""
    proc = subprocess.run(
        ["git", "status", "--porcelain", "-z", "-uall"],
        cwd=str(repo_root),
        capture_output=True,
    )
    if proc.returncode != 0:
        return False, []

    tokens = proc.stdout.decode("utf-8", errors="replace").split("\0")
    handoff_dirty = False
    work_files = []
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if len(entry) < 4:
            continue
        status = entry[:2]
        path = entry[3:]
        if "R" in status or "C" in status:
            # Rename/copy entries are followed by the original path token.
            if idx < len(tokens):
                idx += 1
        norm = path.replace("\\", "/")
        if norm == HANDOFF_FILE:
            handoff_dirty = True
            continue
        if not _should_ignore(norm):
            work_files.append(norm)
    return handoff_dirty, work_files


def _check_handoff_needed(repo_root: Path) -> Optional[str]:
    """Return a concise action reason if HANDOFF.md needs updating, else None."""
    handoff_dirty, work_files = _git_changed_files(repo_root)
    handoff_path = repo_root / HANDOFF_FILE

    if not handoff_path.exists():
        if work_files:
            return (
                "HANDOFF.md is missing while files were changed. Create HANDOFF.md "
                "(<= 60 lines) and run `python scripts/verify.py --quick` before finishing."
            )
        return None

    lines = handoff_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if len(lines) > MAX_HANDOFF_LINES:
        return (
            f"HANDOFF.md has {len(lines)} lines (limit <= {MAX_HANDOFF_LINES}). "
            "Trim older session details so context stays minimal before finishing."
        )

    if not work_files:
        return None

    if not handoff_dirty:
        sample = ", ".join(work_files[:5])
        more = f" (+{len(work_files) - 5} more)" if len(work_files) > 5 else ""
        return (
            f"Modified/new files detected ({sample}{more}) without updating HANDOFF.md. "
            "Automatically update HANDOFF.md (<= 60 lines) and impacted docs, then run "
            "`python scripts/verify.py --quick` (or full `python scripts/verify.py` for code/template edits) "
            "before concluding."
        )

    handoff_mtime = handoff_path.stat().st_mtime
    newer_files = []
    for rel in work_files:
        fp = repo_root / rel
        if fp.exists() and fp.stat().st_mtime > handoff_mtime + MTIME_TOLERANCE_SEC:
            newer_files.append(rel)

    if newer_files:
        sample = ", ".join(newer_files[:5])
        more = f" (+{len(newer_files) - 5} more)" if len(newer_files) > 5 else ""
        return (
            f"Files changed after HANDOFF.md was last saved ({sample}{more}). "
            "Refresh HANDOFF.md (<= 60 lines) and run `python scripts/verify.py --quick` before concluding."
        )

    return None


def _is_loop_guarded(runtime: str, payload: dict) -> bool:
    """Prevent infinite hook loops or blocking non-normal terminations."""
    if runtime == "antigravity":
        if payload.get("continuationActive"):
            return True
        if payload.get("fullyIdle") is False:
            return True
        reason = payload.get("terminationReason", "")
        if reason and reason not in ("NO_TOOL_CALL",):
            return True
        return False

    return bool(payload.get("stop_hook_active", False))


def evaluate_hook(runtime: str, payload: dict, repo_root: Path = ROOT_DIR) -> dict:
    """Return runtime-specific JSON response dict for Stop / AfterAgent hooks."""
    if _is_loop_guarded(runtime, payload):
        return {}

    reason = _check_handoff_needed(repo_root)
    if not reason:
        return {}

    if runtime == "antigravity":
        return {"decision": "continue", "reason": reason}
    if runtime == "claude":
        return {"decision": "block", "reason": reason}
    if runtime == "gemini-cli":
        return {"decision": "deny", "reason": reason}
    return {}


def main() -> int:
    """CLI entry point for agent lifecycle Stop / AfterAgent hooks."""
    parser = argparse.ArgumentParser(description="Automatic HANDOFF.md stop-hook guard")
    parser.add_argument(
        "--runtime",
        choices=["antigravity", "claude", "gemini-cli"],
        required=True,
        help="Target AI agent runtime hook schema",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Optional repository root override (for testing)",
    )
    args = parser.parse_args()

    payload = _read_stdin_payload()
    repo_root = Path(args.repo_root).resolve() if args.repo_root else ROOT_DIR
    result = evaluate_hook(args.runtime, payload, repo_root=repo_root)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
