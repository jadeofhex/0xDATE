"""Persistent scan state backed by SQLite.

Responsibilities:
  - scan registry (ids, targets, profiles, status, config snapshot)
  - task tracking per engine (for resume: skip completed tasks)
  - normalized inventories (assets, endpoints, JS files, analyses, findings)
  - correlation records, evidence index, checkpoints, request counters
  - scan history listing

All writes go through a single connection guarded by an RLock; SQLite handles
durability. Reads are cheap enough to stay synchronous inside the async
pipeline (local file, sub-millisecond).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from zeroxdate.config import DATA_DIR
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    Asset,
    CorrelationRecord,
    Endpoint,
    Finding,
    FindingStatus,
    JSAnalysis,
    JSFileRecord,
    ScanStatus,
    Severity,
    TaskStatus,
    TestingProfile,
    utcnow,
)

log = get_logger("state")

DEFAULT_DB = DATA_DIR / "0xdate.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    profile TEXT NOT NULL DEFAULT 'safe',
    status TEXT NOT NULL DEFAULT 'pending',
    config_json TEXT NOT NULL DEFAULT '{}',
    started_at REAL,
    finished_at REAL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    task_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    started_at REAL,
    finished_at REAL,
    error TEXT NOT NULL DEFAULT '',
    UNIQUE(scan_id, engine, name)
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    UNIQUE(scan_id, kind, value)
);
CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    key TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    url TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    status INTEGER,
    content_type TEXT NOT NULL DEFAULT '',
    content_length INTEGER,
    redirect TEXT NOT NULL DEFAULT '',
    classification TEXT NOT NULL DEFAULT 'unknown',
    sources_json TEXT NOT NULL DEFAULT '[]',
    params_json TEXT NOT NULL DEFAULT '{}',
    discovery_notes TEXT NOT NULL DEFAULT '',
    confidence TEXT NOT NULL DEFAULT 'medium',
    priority REAL NOT NULL DEFAULT 0,
    is_api INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    UNIQUE(scan_id, key)
);
CREATE TABLE IF NOT EXISTS js_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    url TEXT NOT NULL,
    local_path TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    status INTEGER,
    size INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT '',
    discovery TEXT NOT NULL DEFAULT '',
    observed_at REAL NOT NULL,
    UNIQUE(scan_id, url)
);
CREATE TABLE IF NOT EXISTS js_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    js_url TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    analyzed_at REAL NOT NULL,
    UNIQUE(scan_id, js_url)
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    asset TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS correlations (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS checkpoints (
    scan_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    ts REAL NOT NULL,
    PRIMARY KEY (scan_id, engine, key)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    ts REAL NOT NULL,
    level TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS request_stats (
    scan_id TEXT PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0,
    last_ts REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS endpoint_intel (
    scan_id TEXT NOT NULL,
    key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    ts REAL NOT NULL,
    PRIMARY KEY (scan_id, key)
);
CREATE INDEX IF NOT EXISTS idx_tasks_scan ON tasks(scan_id);
CREATE INDEX IF NOT EXISTS idx_endpoints_scan ON endpoints(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
"""


def new_scan_id() -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return f"scan-{stamp}-{uuid.uuid4().hex[:6]}"


@dataclass
class ScanStats:
    subdomains: int = 0
    hosts: int = 0
    endpoints: int = 0
    js_files: int = 0
    api_endpoints: int = 0
    leads: int = 0
    confirmed: int = 0
    requests: int = 0
    tasks_done: int = 0
    tasks_failed: int = 0
    tasks_total: int = 0


class StateManager:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path) if db_path else DEFAULT_DB
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # Optional live observer: called with the Finding on every upsert
        # (used by the terminal UI to print leads/confirmed as they appear).
        self.on_finding: Optional[Callable[[Any], None]] = None
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
                self._conn.close()
            except sqlite3.Error:
                pass

    # -- scans ----------------------------------------------------------------

    def create_scan(self, target: str, profile: TestingProfile, config: dict[str, Any],
                    scan_id: Optional[str] = None) -> str:
        scan_id = scan_id or new_scan_id()
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO scans (scan_id, target, profile, status, config_json, started_at, created_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (scan_id, target, profile.value, ScanStatus.RUNNING.value,
                 json.dumps(config), now, now),
            )
            self._conn.commit()
        return scan_id

    def set_scan_status(self, scan_id: str, status: ScanStatus) -> None:
        with self._lock:
            fields = ["status=?"]
            values: list[Any] = [status.value]
            if status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED, ScanStatus.INTERRUPTED):
                fields.append("finished_at=?")
                values.append(time.time())
            values.append(scan_id)
            self._conn.execute(f"UPDATE scans SET {', '.join(fields)} WHERE scan_id=?", values)
            self._conn.commit()

    def get_scan(self, scan_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
        return dict(row) if row else None

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # -- tasks ------------------------------------------------------------------

    def ensure_task(self, scan_id: str, engine: str, name: str) -> str:
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO tasks (scan_id, engine, name, status) VALUES (?,?,?,?)",
                (scan_id, engine, name, TaskStatus.PENDING.value),
            )
            self._conn.commit()
        return name

    def task_status(self, scan_id: str, engine: str, name: str) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM tasks WHERE scan_id=? AND engine=? AND name=?",
                (scan_id, engine, name),
            ).fetchone()
        return row["status"] if row else None

    def start_task(self, scan_id: str, engine: str, name: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE tasks SET status=?, started_at=?, attempts=attempts+1 WHERE scan_id=? AND engine=? AND name=?",
                (TaskStatus.RUNNING.value, time.time(), scan_id, engine, name),
            )
            self._conn.commit()

    def finish_task(self, scan_id: str, engine: str, name: str,
                    status: TaskStatus, error: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE tasks SET status=?, finished_at=?, error=? WHERE scan_id=? AND engine=? AND name=?",
                (status.value, time.time(), error[:500], scan_id, engine, name),
            )
            self._conn.commit()

    def tasks_for_scan(self, scan_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM tasks WHERE scan_id=? ORDER BY task_id", (scan_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    # -- assets -------------------------------------------------------------------

    def upsert_asset(self, scan_id: str, kind: str, value: str, source: str = "") -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO assets (scan_id, kind, value, source, first_seen, last_seen) VALUES (?,?,?,?,?,?)"
                " ON CONFLICT(scan_id, kind, value) DO UPDATE SET last_seen=excluded.last_seen",
                (scan_id, kind, value, source, now, now),
            )
            self._conn.commit()

    def get_assets(self, scan_id: str, kind: Optional[str] = None) -> list[Asset]:
        sql = "SELECT * FROM assets WHERE scan_id=?"
        args: list[Any] = [scan_id]
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        with self._lock:
            rows = self._conn.execute(sql + " ORDER BY id", args).fetchall()
        return [
            Asset(
                kind=r["kind"],  # type: ignore[arg-type]
                value=r["value"],
                source=r["source"] or "built-in",  # type: ignore[arg-type]
            )
            for r in rows
        ]

    # -- endpoints ------------------------------------------------------------------

    def upsert_endpoint(self, scan_id: str, ep: Endpoint) -> None:
        now = time.time()
        with self._lock:
            existing = self._conn.execute(
                "SELECT id, sources_json FROM endpoints WHERE scan_id=? AND key=?",
                (scan_id, ep.key),
            ).fetchone()
            if existing:
                sources = set(json.loads(existing["sources_json"] or "[]"))
                sources.update(s.value for s in ep.sources)
                self._conn.execute(
                    """UPDATE endpoints SET status=?, content_type=?, content_length=?, redirect=?,
                       classification=?, sources_json=?, priority=?, is_api=?, last_seen=?,
                       discovery_notes=CASE WHEN ? != '' THEN ? ELSE discovery_notes END
                       WHERE id=?""",
                    (ep.status, ep.content_type, ep.content_length, ep.redirect,
                     ep.classification.value, json.dumps(sorted(sources)), ep.priority,
                     int(ep.is_api), now, ep.discovery_notes, ep.discovery_notes,
                     existing["id"]),
                )
            else:
                self._conn.execute(
                    """INSERT INTO endpoints (scan_id, key, method, url, host, path, status,
                       content_type, content_length, redirect, classification, sources_json,
                       params_json, discovery_notes, confidence, priority, is_api, first_seen, last_seen)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (scan_id, ep.key, ep.method, ep.url, ep.host, ep.path, ep.status,
                     ep.content_type, ep.content_length, ep.redirect, ep.classification.value,
                     json.dumps([s.value for s in ep.sources]), json.dumps(ep.params),
                     ep.discovery_notes, ep.confidence.value, ep.priority, int(ep.is_api),
                     now, now),
                )
            self._conn.commit()

    def get_endpoints(self, scan_id: str, api_only: bool = False) -> list[Endpoint]:
        sql = "SELECT * FROM endpoints WHERE scan_id=?"
        args: list[Any] = [scan_id]
        if api_only:
            sql += " AND is_api=1"
        sql += " ORDER BY priority DESC, id"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [_endpoint_from_row(r) for r in rows]

    # -- JS -------------------------------------------------------------------------

    def upsert_js_file(self, scan_id: str, js: JSFileRecord) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO js_files (scan_id, url, local_path, sha256, status, size, source, discovery, observed_at)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(scan_id, url) DO UPDATE SET
                     local_path=COALESCE(NULLIF(excluded.local_path,''), js_files.local_path),
                     sha256=COALESCE(NULLIF(excluded.sha256,''), js_files.sha256),
                     status=COALESCE(excluded.status, js_files.status),
                     size=COALESCE(NULLIF(excluded.size,0), js_files.size)""",
                (scan_id, js.normalized_url, js.local_path, js.sha256, js.status,
                 js.size_bytes, js.source_url, js.discovery.value, time.time()),
            )
            self._conn.commit()

    def get_js_files(self, scan_id: str) -> list[JSFileRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM js_files WHERE scan_id=? ORDER BY id", (scan_id,)
            ).fetchall()
        return [
            JSFileRecord(
                url=r["url"], local_path=r["local_path"], sha256=r["sha256"],
                status=r["status"], size_bytes=r["size"], source_url=r["source"],
                discovery=r["discovery"] or "html_parse",  # type: ignore[arg-type]
            )
            for r in rows
        ]

    def save_js_analysis(self, scan_id: str, analysis: JSAnalysis) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO js_analysis (scan_id, js_url, payload_json, analyzed_at) VALUES (?,?,?,?)",
                (scan_id, analysis.js_url, analysis.model_dump_json(), time.time()),
            )
            self._conn.commit()

    def get_js_analyses(self, scan_id: str) -> list[JSAnalysis]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM js_analysis WHERE scan_id=?", (scan_id,)
            ).fetchall()
        return [JSAnalysis.model_validate_json(r["payload_json"]) for r in rows]

    # -- findings ---------------------------------------------------------------------

    def upsert_finding(self, scan_id: str, f: Finding) -> None:
        f.scan_id = scan_id
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO findings
                   (id, scan_id, title, category, severity, status, asset, endpoint, payload_json, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (f.id, scan_id, f.title, f.category, f.severity.value, f.status.value,
                 f.asset, f.endpoint, f.model_dump_json(), time.time()),
            )
            self._conn.commit()
        if self.on_finding is not None:
            try:
                self.on_finding(f)
            except Exception:  # noqa: BLE001 - UI observers must never break state
                pass

    def get_findings(self, scan_id: str, status: Optional[FindingStatus] = None) -> list[Finding]:
        sql = "SELECT payload_json FROM findings WHERE scan_id=?"
        args: list[Any] = [scan_id]
        if status is not None:
            sql += " AND status=?"
            args.append(status.value)
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        out = [Finding.model_validate_json(r["payload_json"]) for r in rows]
        out.sort(key=lambda f: (-_sev_rank(f.severity), f.category))
        return out

    def update_finding_status(self, scan_id: str, finding_id: str,
                              status: FindingStatus, notes: str = "") -> None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM findings WHERE scan_id=? AND id=?",
                (scan_id, finding_id),
            ).fetchone()
            if not row:
                return
            f = Finding.model_validate_json(row["payload_json"])
            f.status = status
            f.validated = status == FindingStatus.CONFIRMED
            f.validator_notes = notes
            f.updated_at = utcnow()
            self._conn.execute(
                "UPDATE findings SET status=?, payload_json=?, updated_at=? WHERE scan_id=? AND id=?",
                (status.value, f.model_dump_json(), time.time(), scan_id, finding_id),
            )
            self._conn.commit()

    # -- correlations -------------------------------------------------------------------

    def save_correlation(self, scan_id: str, rec: CorrelationRecord) -> None:
        rec.scan_id = scan_id
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO correlations (id, scan_id, summary, payload_json, created_at)"
                " VALUES (?,?,?,?,?)",
                (rec.id, scan_id, rec.summary, rec.model_dump_json(), time.time()),
            )
            self._conn.commit()

    def get_correlations(self, scan_id: str) -> list[CorrelationRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM correlations WHERE scan_id=?", (scan_id,)
            ).fetchall()
        return [CorrelationRecord.model_validate_json(r["payload_json"]) for r in rows]

    # -- evidence -----------------------------------------------------------------------

    def add_evidence(self, scan_id: str, evidence_id: str, kind: str, title: str, path: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO evidence (id, scan_id, kind, title, path, created_at) VALUES (?,?,?,?,?,?)",
                (evidence_id, scan_id, kind, title, path, time.time()),
            )
            self._conn.commit()

    # -- endpoint intelligence (response behavior, params, timing) -----------------

    def upsert_endpoint_intel(self, scan_id: str, key: str, payload: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO endpoint_intel (scan_id, key, payload_json, ts) VALUES (?,?,?,?)",
                (scan_id, key, json.dumps(payload, default=str), time.time()),
            )
            self._conn.commit()

    def get_endpoint_intel(self, scan_id: str) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT key, payload_json FROM endpoint_intel WHERE scan_id=?", (scan_id,)
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            try:
                out[r["key"]] = json.loads(r["payload_json"])
            except ValueError:
                continue
        return out

    def get_evidence(self, scan_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, kind, title, path, created_at FROM evidence WHERE scan_id=? ORDER BY created_at",
                (scan_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # -- checkpoints / resume ---------------------------------------------------------------

    def set_checkpoint(self, scan_id: str, engine: str, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO checkpoints (scan_id, engine, key, value_json, ts) VALUES (?,?,?,?,?)",
                (scan_id, engine, key, json.dumps(value, default=str), time.time()),
            )
            self._conn.commit()

    def get_checkpoint(self, scan_id: str, engine: str, key: str) -> Optional[Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT value_json FROM checkpoints WHERE scan_id=? AND engine=? AND key=?",
                (scan_id, engine, key),
            ).fetchone()
        return json.loads(row["value_json"]) if row else None

    # -- events / stats -------------------------------------------------------------------------

    def add_event(self, scan_id: str, message: str, level: str = "info") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO events (scan_id, ts, level, message) VALUES (?,?,?,?)",
                (scan_id, time.time(), level, message[:1000]),
            )
            self._conn.commit()

    def add_requests(self, scan_id: str, count: int = 1) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO request_stats (scan_id, count, last_ts) VALUES (?,?,?)
                   ON CONFLICT(scan_id) DO UPDATE
                     SET count = request_stats.count + excluded.count,
                         last_ts = excluded.last_ts""",
                (scan_id, count, time.time()),
            )
            self._conn.commit()

    def stats(self, scan_id: str) -> ScanStats:
        with self._lock:
            def q(sql: str, *a: object) -> int:
                row = self._conn.execute(sql, a).fetchone()
                return int(row[0]) if row and row[0] is not None else 0

            stats = ScanStats(
                subdomains=q("SELECT COUNT(*) FROM assets WHERE scan_id=? AND kind IN ('subdomain','domain')", scan_id),
                hosts=q("SELECT COUNT(*) FROM assets WHERE scan_id=? AND kind='host'", scan_id),
                endpoints=q("SELECT COUNT(*) FROM endpoints WHERE scan_id=?", scan_id),
                api_endpoints=q("SELECT COUNT(*) FROM endpoints WHERE scan_id=? AND is_api=1", scan_id),
                js_files=q("SELECT COUNT(*) FROM js_files WHERE scan_id=?", scan_id),
                leads=q("SELECT COUNT(*) FROM findings WHERE scan_id=? AND status='lead'", scan_id),
                confirmed=q("SELECT COUNT(*) FROM findings WHERE scan_id=? AND status='confirmed'", scan_id),
                requests=q("SELECT COALESCE((SELECT count FROM request_stats WHERE scan_id=?), 0)", scan_id),
                tasks_done=q("SELECT COUNT(*) FROM tasks WHERE scan_id=? AND status='completed'", scan_id),
                tasks_failed=q("SELECT COUNT(*) FROM tasks WHERE scan_id=? AND status='failed'", scan_id),
                tasks_total=q("SELECT COUNT(*) FROM tasks WHERE scan_id=?", scan_id),
            )
        return stats

    def integrity_check(self) -> bool:
        with self._lock:
            try:
                result = self._conn.execute("PRAGMA integrity_check").fetchone()
                return result[0] == "ok"
            except sqlite3.Error:
                return False


def _sev_rank(sev: Severity) -> int:
    from zeroxdate.models import SEVERITY_ORDER

    return SEVERITY_ORDER.get(sev, 0)


def _endpoint_from_row(r: sqlite3.Row) -> Endpoint:
    from zeroxdate.models import EndpointClass, SourceTool

    sources = []
    try:
        sources = [SourceTool(s) for s in json.loads(r["sources_json"] or "[]")]
    except ValueError:
        sources = []
    params = {}
    try:
        params = json.loads(r["params_json"] or "{}")
    except ValueError:
        params = {}
    try:
        classification = EndpointClass(r["classification"])
    except ValueError:
        classification = EndpointClass.UNKNOWN
    from zeroxdate.models import Confidence

    try:
        confidence = Confidence(r["confidence"])
    except ValueError:
        confidence = Confidence.MEDIUM
    return Endpoint(
        url=r["url"], host=r["host"], path=r["path"], method=r["method"],
        params=params, status=r["status"], content_type=r["content_type"],
        content_length=r["content_length"], redirect=r["redirect"],
        classification=classification, sources=sources or [SourceTool.BUILT_IN],
        discovery_notes=r["discovery_notes"], confidence=confidence,
        priority=r["priority"], is_api=bool(r["is_api"]),
    )