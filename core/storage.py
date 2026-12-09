"""
SQLite Persistence Layer for Web-Sentinel (Pure Python Standard Library).

Stores scan history, normalized findings, finding triage state (open / false_positive /
accepted_risk / fixed), risk score trends over time, and continuous monitoring schedules.
Thread-safe with WAL mode.
"""

import os
import re
import json
import time
import uuid
import sqlite3
import threading
from contextlib import contextmanager

from core.config_profile import finding_fingerprint

VALID_TRIAGE_STATUSES = ("open", "false_positive", "accepted_risk", "fixed")
DEFAULT_WORKSPACE = "default"
_WORKSPACE_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]{0,63}$")


def normalize_workspace(name: str = None) -> str:
    """Normalize and validate a workspace/project slug (defaults to 'default')."""
    raw = str(name or "").strip().lower()
    if not raw:
        return DEFAULT_WORKSPACE
    cleaned = re.sub(r"[^a-z0-9._\-]+", "-", raw).strip("-")[:64]
    if not cleaned or not _WORKSPACE_RE.match(cleaned):
        raise ValueError("Nama workspace harus diawali huruf/angka dan hanya boleh berisi a-z, 0-9, ., _, - (maks 64 karakter).")
    return cleaned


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

    def _ensure_column(self, conn: sqlite3.Connection, table: str, column: str, ddl: str):
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")

    def _init_db(self):
        with self._lock, self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS workspaces (
                    name TEXT PRIMARY KEY,
                    description TEXT DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    workspace TEXT NOT NULL DEFAULT 'default',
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
                    workspace TEXT NOT NULL DEFAULT 'default',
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

                CREATE TABLE IF NOT EXISTS workspace_digests (
                    id TEXT PRIMARY KEY,
                    workspace TEXT NOT NULL DEFAULT 'default',
                    interval_minutes INTEGER NOT NULL DEFAULT 1440,
                    notify_channels_json TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    last_sent_at REAL,
                    next_run_at REAL,
                    last_summary_json TEXT
                );
            """)
            # Backward-compatible migrations for pre-v5.4 databases
            self._ensure_column(conn, "scans", "workspace", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column(conn, "schedules", "workspace", "TEXT NOT NULL DEFAULT 'default'")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_workspace_created ON scans(workspace, created_at DESC)"
            )
            now = time.time()
            conn.execute(
                "INSERT OR IGNORE INTO workspaces (name, description, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (DEFAULT_WORKSPACE, "Default workspace", now, now),
            )

    # ------------------------------------------------------------------ workspaces
    def create_workspace(self, name: str, description: str = "") -> dict:
        ws = normalize_workspace(name)
        desc = str(description or "").strip()[:300]
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO workspaces (name, description, created_at, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    description = CASE WHEN excluded.description != '' THEN excluded.description ELSE workspaces.description END,
                    updated_at = excluded.updated_at
                """,
                (ws, desc, now, now),
            )
            row = conn.execute("SELECT * FROM workspaces WHERE name = ?", (ws,)).fetchone()
        return dict(row)

    def delete_workspace(self, name: str) -> bool:
        ws = normalize_workspace(name)
        if ws == DEFAULT_WORKSPACE:
            raise ValueError("Workspace 'default' tidak dapat dihapus.")
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE scans SET workspace = ? WHERE workspace = ?", (DEFAULT_WORKSPACE, ws))
            conn.execute("UPDATE schedules SET workspace = ? WHERE workspace = ?", (DEFAULT_WORKSPACE, ws))
            cur = conn.execute("DELETE FROM workspaces WHERE name = ?", (ws,))
            return cur.rowcount > 0

    def list_workspaces(self) -> list:
        """List all workspaces with aggregate target count, latest risk score & severity rollup."""
        with self._lock, self._connect() as conn:
            ws_rows = conn.execute("SELECT * FROM workspaces ORDER BY name ASC").fetchall()
            scan_rows = conn.execute(
                "SELECT id, workspace, domain, target, status, counts_json, risk_score, created_at "
                "FROM scans ORDER BY created_at DESC"
            ).fetchall()

        by_ws = {}
        for wr in ws_rows:
            by_ws[wr["name"]] = {
                "name": wr["name"],
                "description": wr["description"] or "",
                "created": wr["created_at"],
                "updated": wr["updated_at"],
                "scan_count": 0,
                "targets": [],
                "latest_per_domain": {},
                "last_scan_at": None,
            }

        for sr in scan_rows:
            ws_name = sr["workspace"] or DEFAULT_WORKSPACE
            bucket = by_ws.setdefault(ws_name, {
                "name": ws_name, "description": "", "created": sr["created_at"], "updated": sr["created_at"],
                "scan_count": 0, "targets": [], "latest_per_domain": {}, "last_scan_at": None,
            })
            bucket["scan_count"] += 1
            if bucket["last_scan_at"] is None:
                bucket["last_scan_at"] = sr["created_at"]
            dom = sr["domain"] or sr["target"]
            if dom and dom not in bucket["targets"]:
                bucket["targets"].append(dom)
            if sr["status"] == "done" and dom not in bucket["latest_per_domain"]:
                bucket["latest_per_domain"][dom] = {
                    "id": sr["id"],
                    "risk_score": int(sr["risk_score"] or 0),
                    "counts": json.loads(sr["counts_json"] or "{}"),
                    "created": sr["created_at"],
                }

        out = []
        for ws_name, b in sorted(by_ws.items(), key=lambda kv: (kv[0] != DEFAULT_WORKSPACE, kv[0])):
            agg_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            max_risk = 0
            for latest in b["latest_per_domain"].values():
                max_risk = max(max_risk, latest["risk_score"])
                for sev in agg_counts:
                    agg_counts[sev] += int(latest["counts"].get(sev, 0) or 0)
            out.append({
                "name": b["name"],
                "description": b["description"],
                "created": b["created"],
                "updated": b["updated"],
                "scan_count": b["scan_count"],
                "target_count": len(b["targets"]),
                "targets": b["targets"],
                "counts": agg_counts,
                "total_findings": sum(agg_counts.values()),
                "risk_score": compute_risk_score(agg_counts),
                "max_target_risk": max_risk,
                "last_scan_at": b["last_scan_at"],
            })
        return out

    def get_workspace_summary(self, name: str) -> dict:
        """Build a consolidated multi-target security summary for a workspace from latest scans."""
        ws = normalize_workspace(name)
        with self._lock, self._connect() as conn:
            ws_row = conn.execute("SELECT * FROM workspaces WHERE name = ?", (ws,)).fetchone()
            scans = conn.execute(
                "SELECT * FROM scans WHERE workspace = ? ORDER BY created_at DESC",
                (ws,),
            ).fetchall()
            if not ws_row and not scans:
                return None

            latest_done = {}
            for s in scans:
                dom = s["domain"] or s["target"]
                if s["status"] == "done" and dom not in latest_done:
                    latest_done[dom] = self._row_to_scan(s)

            triage_map = {r["fingerprint"]: dict(r) for r in conn.execute("SELECT * FROM triage").fetchall()}
            suppressed_states = {"false_positive", "accepted_risk"}

            consolidated = []
            seen_fp = set()
            target_summaries = []
            for dom, sc in sorted(latest_done.items()):
                f_rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (sc["id"],)).fetchall()
                active_for_dom = []
                for fr in f_rows:
                    item = dict(fr)
                    fp = item.get("fingerprint") or ""
                    t_st = (triage_map.get(fp) or {}).get("status", "open")
                    if t_st in suppressed_states:
                        continue
                    item["target_domain"] = dom
                    active_for_dom.append(item)
                    if fp not in seen_fp:
                        seen_fp.add(fp)
                        consolidated.append(item)
                dom_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
                for f in active_for_dom:
                    sv = str(f.get("severity", "INFO")).upper()
                    if sv in dom_counts:
                        dom_counts[sv] += 1
                target_summaries.append({
                    "domain": dom,
                    "scan_id": sc["id"],
                    "url": sc["url"],
                    "last_scan_at": sc["created"],
                    "counts": dom_counts,
                    "risk_score": compute_risk_score(dom_counts),
                    "total_findings": len(active_for_dom),
                })

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        consolidated.sort(key=lambda f: sev_order.get(str(f.get("severity", "INFO")).upper(), 5))
        total_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in consolidated:
            sv = str(f.get("severity", "INFO")).upper()
            if sv in total_counts:
                total_counts[sv] += 1
        target_summaries.sort(key=lambda t: (-t["risk_score"], t["domain"]))

        return {
            "name": ws,
            "description": (ws_row["description"] or "") if ws_row else "",
            "scan_count": len(scans),
            "target_count": len(target_summaries),
            "targets": target_summaries,
            "counts": total_counts,
            "risk_score": compute_risk_score(total_counts),
            "total_findings": len(consolidated),
            "findings": consolidated,
        }

    def get_workspace_trends(self, name: str, limit: int = 30) -> dict:
        """Compute multi-target chronological trends and per-target remediation deltas for a workspace."""
        from core.diff import diff_findings

        ws = normalize_workspace(name)
        summary = self.get_workspace_summary(ws)
        if not summary:
            return None

        points = self.get_trends(workspace=ws, limit=limit)
        with self._lock, self._connect() as conn:
            triage_map = {r["fingerprint"]: dict(r) for r in conn.execute("SELECT * FROM triage").fetchall()}
            suppressed = {"false_positive", "accepted_risk"}
            scans = conn.execute(
                "SELECT id, domain, target, risk_score, created_at FROM scans "
                "WHERE workspace = ? AND status = 'done' ORDER BY created_at DESC",
                (ws,),
            ).fetchall()

            per_dom = {}
            for s in scans:
                dom = s["domain"] or s["target"]
                bucket = per_dom.setdefault(dom, [])
                if len(bucket) < 2:
                    bucket.append(dict(s))

            def _active_findings(scan_id: str) -> list:
                rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
                out = []
                for fr in rows:
                    d = dict(fr)
                    if (triage_map.get(d.get("fingerprint") or "") or {}).get("status", "open") in suppressed:
                        continue
                    out.append(d)
                return out

            targets_delta = []
            total_new = total_fixed = total_reg = net_risk_delta = 0
            improving = regressing = stable = 0

            for dom, pair in sorted(per_dom.items()):
                curr_s = pair[0]
                curr_f = _active_findings(curr_s["id"])
                curr_risk = int(curr_s.get("risk_score") or 0)
                if len(pair) >= 2:
                    prev_s = pair[1]
                    prev_f = _active_findings(prev_s["id"])
                    prev_risk = int(prev_s.get("risk_score") or 0)
                    delta = diff_findings(prev_f, curr_f)
                    ds = delta["summary"]
                    r_delta = curr_risk - prev_risk
                    has_prev = True
                else:
                    prev_risk = curr_risk
                    ds = {"new": 0, "fixed": 0, "regressed": 0, "unchanged": len(curr_f)}
                    r_delta = 0
                    has_prev = False

                total_new += ds["new"]
                total_fixed += ds["fixed"]
                total_reg += ds["regressed"]
                net_risk_delta += r_delta
                if r_delta < 0 or (ds["fixed"] > 0 and ds["new"] == 0 and ds["regressed"] == 0):
                    improving += 1
                elif r_delta > 0 or ds["new"] > 0 or ds["regressed"] > 0:
                    regressing += 1
                else:
                    stable += 1

                targets_delta.append({
                    "domain": dom,
                    "current_scan_id": curr_s["id"],
                    "has_previous": has_prev,
                    "current_risk_score": curr_risk,
                    "previous_risk_score": prev_risk,
                    "risk_delta": r_delta,
                    "new": ds["new"],
                    "fixed": ds["fixed"],
                    "regressed": ds["regressed"],
                    "unchanged": ds["unchanged"],
                })

        targets_delta.sort(key=lambda t: (-t["risk_delta"], -t["current_risk_score"], t["domain"]))
        return {
            "workspace": ws,
            "risk_score": summary["risk_score"],
            "target_count": summary["target_count"],
            "total_findings": summary["total_findings"],
            "counts": summary["counts"],
            "points": points,
            "targets_delta": targets_delta,
            "remediation_summary": {
                "total_new": total_new,
                "total_fixed": total_fixed,
                "total_regressed": total_reg,
                "net_risk_delta": net_risk_delta,
                "improving_targets": improving,
                "regressing_targets": regressing,
                "stable_targets": stable,
            },
        }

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
        workspace: str = DEFAULT_WORKSPACE,
    ):
        now = time.time()
        ws = normalize_workspace(workspace)
        risk = compute_risk_score(counts)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO workspaces (name, description, created_at, updated_at) VALUES (?, '', ?, ?)",
                (ws, now, now),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                    (id, workspace, target, domain, url, status, modules_json, options_json,
                     counts_json, telemetry_json, risk_score, saved_files_json, error,
                     created_at, started_at, finished_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    ws,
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
        keys = row.keys()
        return {
            "id": row["id"],
            "workspace": row["workspace"] if "workspace" in keys and row["workspace"] else DEFAULT_WORKSPACE,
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

    def list_scans(self, limit: int = 100, domain: str = None, workspace: str = None) -> list:
        clauses, params = [], []
        if workspace:
            clauses.append("workspace = ?")
            params.append(normalize_workspace(workspace))
        if domain:
            clauses.append("domain = ?")
            params.append(domain)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                f"SELECT * FROM scans {where} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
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

    def get_trends(self, domain: str = None, limit: int = 30, workspace: str = None) -> list:
        """Return chronological risk_score and severity counts for charting."""
        clauses, params = ["status = 'done'"], []
        if workspace:
            clauses.append("workspace = ?")
            params.append(normalize_workspace(workspace))
        if domain:
            clauses.append("domain = ?")
            params.append(domain)
        where = "WHERE " + " AND ".join(clauses)
        params.append(limit)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                f"""SELECT id, workspace, domain, target, risk_score, counts_json, created_at, status
                    FROM scans {where}
                    ORDER BY created_at DESC LIMIT ?""",
                tuple(params),
            )
            points = []
            for r in reversed(cur.fetchall()):
                counts = json.loads(r["counts_json"] or "{}")
                points.append({
                    "id": r["id"],
                    "workspace": r["workspace"] or DEFAULT_WORKSPACE,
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
        workspace: str = DEFAULT_WORKSPACE,
    ) -> dict:
        sid = uuid.uuid4().hex[:12]
        ws = normalize_workspace(workspace)
        interval = max(1, min(int(interval_minutes or 60), 43200))
        now = time.time()
        next_run = now + (interval * 60)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO workspaces (name, description, created_at, updated_at) VALUES (?, '', ?, ?)",
                (ws, now, now),
            )
            conn.execute(
                """
                INSERT INTO schedules
                    (id, workspace, target, modules_json, options_json, interval_minutes,
                     notify_channels_json, enabled, created_at, last_run_at, next_run_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    sid,
                    ws,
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
        keys = row.keys()
        return {
            "id": row["id"],
            "workspace": row["workspace"] if "workspace" in keys and row["workspace"] else DEFAULT_WORKSPACE,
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

    def list_schedules(self, workspace: str = None) -> list:
        with self._lock, self._connect() as conn:
            if workspace:
                rows = conn.execute(
                    "SELECT * FROM schedules WHERE workspace = ? ORDER BY created_at DESC",
                    (normalize_workspace(workspace),),
                ).fetchall()
            else:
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

    # ------------------------------------------------------------------ workspace digests
    def _row_to_digest(self, row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "workspace": row["workspace"] or DEFAULT_WORKSPACE,
            "interval_minutes": row["interval_minutes"],
            "notify_channels": json.loads(row["notify_channels_json"] or "[]"),
            "enabled": bool(row["enabled"]),
            "created_at": row["created_at"],
            "last_sent_at": row["last_sent_at"],
            "next_run_at": row["next_run_at"],
            "last_summary": json.loads(row["last_summary_json"]) if row["last_summary_json"] else None,
        }

    def create_workspace_digest(
        self,
        workspace: str,
        interval_minutes: int = 1440,
        notify_channels: list = None,
        enabled: bool = True,
    ) -> dict:
        ws = normalize_workspace(workspace)
        self.create_workspace(ws)
        digest_id = uuid.uuid4().hex[:10]
        interval = max(5, min(int(interval_minutes or 1440), 43200))
        now = time.time()
        next_run = now + interval * 60
        channels = list(notify_channels or [])
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO workspace_digests
                    (id, workspace, interval_minutes, notify_channels_json, enabled, created_at, next_run_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (digest_id, ws, interval, json.dumps(channels), 1 if enabled else 0, now, next_run),
            )
            row = conn.execute("SELECT * FROM workspace_digests WHERE id = ?", (digest_id,)).fetchone()
            return self._row_to_digest(row)

    def list_workspace_digests(self, workspace: str = None) -> list:
        with self._lock, self._connect() as conn:
            if workspace:
                ws = normalize_workspace(workspace)
                rows = conn.execute(
                    "SELECT * FROM workspace_digests WHERE workspace = ? ORDER BY created_at DESC",
                    (ws,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM workspace_digests ORDER BY created_at DESC").fetchall()
            return [self._row_to_digest(r) for r in rows]

    def delete_workspace_digest(self, digest_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM workspace_digests WHERE id = ?", (digest_id,))
            return cur.rowcount > 0

    def due_workspace_digests(self, now: float = None) -> list:
        now = now if now is not None else time.time()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM workspace_digests WHERE enabled = 1 AND (next_run_at IS NULL OR next_run_at <= ?)",
                (now,),
            ).fetchall()
            return [self._row_to_digest(r) for r in rows]

    def mark_workspace_digest_sent(self, digest_id: str, summary_meta: dict = None):
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT interval_minutes FROM workspace_digests WHERE id = ?", (digest_id,)).fetchone()
            interval = int(row["interval_minutes"]) if row else 1440
            next_run = now + max(5, interval) * 60
            conn.execute(
                "UPDATE workspace_digests SET last_sent_at = ?, next_run_at = ?, last_summary_json = ? WHERE id = ?",
                (now, next_run, json.dumps(summary_meta) if summary_meta is not None else None, digest_id),
            )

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
