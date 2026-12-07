"""
SQLite Persistence Layer for Web-Sentinel (Pure Python Standard Library).

Stores scan history, normalized findings, finding triage state (open / false_positive /
accepted_risk / fixed), risk score trends over time, and continuous monitoring schedules.
Thread-safe with WAL mode.
"""

import os
import json
import time
import uuid
import sqlite3
import threading
from contextlib import contextmanager

from core.config_profile import finding_fingerprint

VALID_TRIAGE_STATUSES = ("open", "false_positive", "accepted_risk", "fixed")


def compute_risk_score(counts: dict) -> int:
    """Compute a 0-100 risk score weighted by finding severities."""
    if not counts:
        return 0
    weights = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 6, "LOW": 2, "INFO": 0}
    raw = sum(int(counts.get(k, 0) or 0) * w for k, w in weights.items())
    return min(100, raw)


class SentinelStore:
    """Thread-safe SQLite store for scan history, findings, triage, trends & schedules."""

    def __init__(self, db_path: str):
        self.db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
            except sqlite3.Error:
                pass
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self):
        with self._lock, self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    domain TEXT,
                    url TEXT,
                    status TEXT NOT NULL,
                    modules_json TEXT,
                    options_json TEXT,
                    counts_json TEXT,
                    telemetry_json TEXT,
                    risk_score INTEGER DEFAULT 0,
                    saved_files_json TEXT,
                    error TEXT,
                    created_at REAL NOT NULL,
                    started_at REAL,
                    finished_at REAL
                );
                CREATE INDEX IF NOT EXISTS idx_scans_domain_created
                    ON scans(domain, created_at DESC);

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    module TEXT NOT NULL,
                    title TEXT NOT NULL,
                    location TEXT,
                    detail TEXT,
                    owasp TEXT,
                    cwe TEXT,
                    remediation TEXT,
                    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_findings_scan
                    ON findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_fp
                    ON findings(fingerprint);

                CREATE TABLE IF NOT EXISTS triage (
                    fingerprint TEXT PRIMARY KEY,
                    target TEXT,
                    status TEXT NOT NULL DEFAULT 'open',
                    note TEXT DEFAULT '',
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS schedules (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    modules_json TEXT NOT NULL,
                    options_json TEXT,
                    interval_minutes INTEGER NOT NULL DEFAULT 60,
                    notify_channels_json TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    last_run_at REAL,
                    next_run_at REAL,
                    last_scan_id TEXT,
                    last_diff_json TEXT
                );

                CREATE TABLE IF NOT EXISTS checkpoints (
                    scan_id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    domain TEXT,
                    url TEXT,
                    planned_modules_json TEXT NOT NULL,
                    completed_modules_json TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
            """)

    # ------------------------------------------------------------------ scans
    def save_scan(
        self,
        scan_id: str,
        target: str,
        domain: str,
        url: str,
        status: str,
        modules: list,
        options: dict,
        counts: dict,
        findings: list,
        telemetry: dict = None,
        saved_files: list = None,
        error: str = None,
        created_at: float = None,
        started_at: float = None,
        finished_at: float = None,
    ):
        now = time.time()
        risk = compute_risk_score(counts)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                    (id, target, domain, url, status, modules_json, options_json,
                     counts_json, telemetry_json, risk_score, saved_files_json, error,
                     created_at, started_at, finished_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    target,
                    domain,
                    url,
                    status,
                    json.dumps(modules or []),
                    json.dumps(options or {}, default=str),
                    json.dumps(counts or {}),
                    json.dumps(telemetry or {}),
                    risk,
                    json.dumps(saved_files or []),
                    error,
                    created_at or now,
                    started_at,
                    finished_at or now,
                ),
            )
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
            rows = []
            for f in findings or []:
                fp = f.get("fingerprint") or finding_fingerprint(f)
                rows.append((
                    scan_id,
                    fp,
                    str(f.get("severity", "INFO")).upper(),
                    str(f.get("module", "")),
                    str(f.get("title", "")),
                    str(f.get("location", "")),
                    str(f.get("detail", "")),
                    str(f.get("owasp", "")),
                    str(f.get("cwe", "")),
                    str(f.get("remediation", "")),
                ))
            if rows:
                conn.executemany(
                    """
                    INSERT INTO findings
                        (scan_id, fingerprint, severity, module, title, location,
                         detail, owasp, cwe, remediation)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )

    def _row_to_scan(self, row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "target": row["target"],
            "domain": row["domain"],
            "url": row["url"],
            "status": row["status"],
            "modules": json.loads(row["modules_json"] or "[]"),
            "options": json.loads(row["options_json"] or "{}"),
            "counts": json.loads(row["counts_json"] or "{}"),
            "telemetry": json.loads(row["telemetry_json"] or "{}"),
            "risk_score": row["risk_score"] or 0,
            "saved_files": json.loads(row["saved_files_json"] or "[]"),
            "error": row["error"],
            "created": row["created_at"],
            "started": row["started_at"],
            "finished": row["finished_at"],
        }

    def list_scans(self, limit: int = 100, domain: str = None) -> list:
        with self._lock, self._connect() as conn:
            if domain:
                cur = conn.execute(
                    "SELECT * FROM scans WHERE domain = ? ORDER BY created_at DESC LIMIT ?",
                    (domain, limit),
                )
            else:
                cur = conn.execute(
                    "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                )
            return [self._row_to_scan(r) for r in cur.fetchall()]

    def get_scan(self, scan_id: str):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            scan = self._row_to_scan(row)
            f_rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
            scan["findings"] = [dict(fr) for fr in f_rows]
            return scan

    def get_previous_scan_findings(self, domain: str, exclude_scan_id: str = None) -> list:
        """Return findings from the most recent completed scan for `domain`."""
        with self._lock, self._connect() as conn:
            if exclude_scan_id:
                row = conn.execute(
                    """SELECT id FROM scans WHERE domain = ? AND status = 'done' AND id != ?
                       ORDER BY created_at DESC LIMIT 1""",
                    (domain, exclude_scan_id),
                ).fetchone()
            else:
                row = conn.execute(
                    """SELECT id FROM scans WHERE domain = ? AND status = 'done'
                       ORDER BY created_at DESC LIMIT 1""",
                    (domain,),
                ).fetchone()
            if not row:
                return []
            f_rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (row["id"],)).fetchall()
            return [dict(fr) for fr in f_rows]

    def get_trends(self, domain: str = None, limit: int = 30) -> list:
        """Return chronological risk_score and severity counts for charting."""
        with self._lock, self._connect() as conn:
            if domain:
                cur = conn.execute(
                    """SELECT id, domain, target, risk_score, counts_json, created_at, status
                       FROM scans WHERE domain = ? AND status = 'done'
                       ORDER BY created_at DESC LIMIT ?""",
                    (domain, limit),
                )
            else:
                cur = conn.execute(
                    """SELECT id, domain, target, risk_score, counts_json, created_at, status
                       FROM scans WHERE status = 'done'
                       ORDER BY created_at DESC LIMIT ?""",
                    (limit,),
                )
            points = []
            for r in reversed(cur.fetchall()):
                counts = json.loads(r["counts_json"] or "{}")
                points.append({
                    "id": r["id"],
                    "domain": r["domain"],
                    "target": r["target"],
                    "risk_score": r["risk_score"] or 0,
                    "counts": counts,
                    "total": sum(int(v or 0) for v in counts.values()),
                    "created": r["created_at"],
                })
            return points

    # ------------------------------------------------------------------ triage
    def set_triage(self, fingerprint: str, status: str, note: str = "", target: str = "") -> dict:
        status = str(status or "open").lower().strip()
        if status not in VALID_TRIAGE_STATUSES:
            raise ValueError(f"Status triage tidak valid: {status}. Pilihan: {', '.join(VALID_TRIAGE_STATUSES)}")
        fp = str(fingerprint or "").strip().lower()
        if not fp:
            raise ValueError("Fingerprint finding wajib diisi.")
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO triage (fingerprint, target, status, note, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    status = excluded.status,
                    note = excluded.note,
                    target = COALESCE(NULLIF(excluded.target, ''), triage.target),
                    updated_at = excluded.updated_at
                """,
                (fp, target or "", status, str(note or "")[:500], now),
            )
        return {"fingerprint": fp, "target": target or "", "status": status, "note": str(note or "")[:500], "updated_at": now}

    def get_triage_map(self) -> dict:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM triage").fetchall()
            return {r["fingerprint"]: dict(r) for r in rows}

    # ------------------------------------------------------------------ schedules
    def create_schedule(
        self,
        target: str,
        modules: list,
        interval_minutes: int = 60,
        options: dict = None,
        notify_channels: list = None,
        enabled: bool = True,
    ) -> dict:
        sid = uuid.uuid4().hex[:12]
        interval = max(1, min(int(interval_minutes or 60), 43200))
        now = time.time()
        next_run = now + (interval * 60)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO schedules
                    (id, target, modules_json, options_json, interval_minutes,
                     notify_channels_json, enabled, created_at, last_run_at, next_run_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    sid,
                    target,
                    json.dumps(modules or []),
                    json.dumps(options or {}, default=str),
                    interval,
                    json.dumps(notify_channels or []),
                    1 if enabled else 0,
                    now,
                    next_run,
                ),
            )
        return self.get_schedule(sid)

    def _row_to_schedule(self, row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "target": row["target"],
            "modules": json.loads(row["modules_json"] or "[]"),
            "options": json.loads(row["options_json"] or "{}"),
            "interval_minutes": row["interval_minutes"],
            "notify_channels": json.loads(row["notify_channels_json"] or "[]"),
            "enabled": bool(row["enabled"]),
            "created": row["created_at"],
            "last_run": row["last_run_at"],
            "next_run": row["next_run_at"],
            "last_scan_id": row["last_scan_id"],
            "last_diff": json.loads(row["last_diff_json"]) if row["last_diff_json"] else None,
        }

    def list_schedules(self) -> list:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM schedules ORDER BY created_at DESC").fetchall()
            return [self._row_to_schedule(r) for r in rows]

    def get_schedule(self, schedule_id: str):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
            return self._row_to_schedule(row) if row else None

    def delete_schedule(self, schedule_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
            return cur.rowcount > 0

    def update_schedule_run(self, schedule_id: str, scan_id: str, diff_summary: dict = None):
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT interval_minutes FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
            if not row:
                return
            next_run = now + (int(row["interval_minutes"]) * 60)
            conn.execute(
                """
                UPDATE schedules
                SET last_run_at = ?, next_run_at = ?, last_scan_id = ?, last_diff_json = ?
                WHERE id = ?
                """,
                (now, next_run, scan_id, json.dumps(diff_summary) if diff_summary is not None else None, schedule_id),
            )

    def due_schedules(self, now: float = None) -> list:
        now = now if now is not None else time.time()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM schedules WHERE enabled = 1 AND (next_run_at IS NULL OR next_run_at <= ?)",
                (now,),
            ).fetchall()
            return [self._row_to_schedule(r) for r in rows]

    # ------------------------------------------------------------------ checkpoints
    def save_checkpoint(
        self,
        scan_id: str,
        target: str,
        domain: str,
        url: str,
        planned_modules: list,
        completed_modules: list,
        state: dict,
    ):
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO checkpoints
                    (scan_id, target, domain, url, planned_modules_json,
                     completed_modules_json, state_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    completed_modules_json = excluded.completed_modules_json,
                    state_json = excluded.state_json,
                    updated_at = excluded.updated_at
                """,
                (
                    scan_id,
                    target,
                    domain or "",
                    url or "",
                    json.dumps(planned_modules or []),
                    json.dumps(completed_modules or []),
                    json.dumps(state or {}, default=str),
                    now,
                ),
            )

    def load_checkpoint(self, scan_id: str):
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM checkpoints WHERE scan_id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            return {
                "scan_id": row["scan_id"],
                "target": row["target"],
                "domain": row["domain"],
                "url": row["url"],
                "planned_modules": json.loads(row["planned_modules_json"] or "[]"),
                "completed_modules": json.loads(row["completed_modules_json"] or "[]"),
                "state": json.loads(row["state_json"] or "{}"),
                "updated_at": row["updated_at"],
            }

    def list_checkpoints(self, limit: int = 30) -> list:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT scan_id, target, domain, url, planned_modules_json, completed_modules_json, updated_at "
                "FROM checkpoints ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                {
                    "scan_id": r["scan_id"],
                    "target": r["target"],
                    "domain": r["domain"],
                    "url": r["url"],
                    "planned_modules": json.loads(r["planned_modules_json"] or "[]"),
                    "completed_modules": json.loads(r["completed_modules_json"] or "[]"),
                    "updated_at": r["updated_at"],
                }
                for r in rows
            ]

    def delete_checkpoint(self, scan_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM checkpoints WHERE scan_id = ?", (scan_id,))
            return cur.rowcount > 0
