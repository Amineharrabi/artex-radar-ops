"""SQLite-backed pending queue and poll-state. Single-writer, stdlib only."""
from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable, Optional


def to_epoch(v: Any) -> float:
    """Coerce a timestamp to an epoch float.

    Radar's REST /hits returns ISO-8601 strings (e.g. 2026-12-02T02:15:02+00:00),
    while its webhook/Kafka payloads use epoch floats. Accept either.
    """
    if v is None:
        return 0.0
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip()
    if not s:
        return 0.0
    try:
        return float(s)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0

# Lifecycle of a pending item:
#   pending  -> approved -> dispatched            (happy path)
#   pending  -> rejected                          (operator declines)
#   approved -> failed                            (ARTEX dispatch errored)
STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_REJECTED = "rejected"
STATUS_DISPATCHED = "dispatched"
STATUS_FAILED = "failed"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS pending (
    hit_id        TEXT PRIMARY KEY,
    host          TEXT NOT NULL,
    hit_type      TEXT,
    program_id    TEXT,
    program_name  TEXT,
    program_url   TEXT,
    platform      TEXT,
    score         INTEGER,
    novelty       TEXT,
    detected_at   REAL,
    cert_domains  TEXT,
    status        TEXT NOT NULL DEFAULT 'pending',
    artex_task_id TEXT,
    note          TEXT,
    decided_by    TEXT,
    created_at    REAL NOT NULL,
    decided_at    REAL,
    dispatched_at REAL,
    raw           TEXT,
    resolve_status     TEXT,
    resolve_ips        TEXT,
    resolve_checked_at REAL,
    resolve_attempts   INTEGER DEFAULT 0,
    ev_score           INTEGER,
    ev_signals         TEXT,
    ev_reasons         TEXT,
    ev_checked_at      REAL,
    ev_attempts        INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_pending_status ON pending(status);
CREATE INDEX IF NOT EXISTS idx_pending_score ON pending(score DESC);

CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


@dataclass
class PendingItem:
    hit_id: str
    host: str
    hit_type: str
    program_id: str
    program_name: str
    program_url: str
    platform: str
    score: int
    novelty: str
    detected_at: float
    cert_domains: list[str]
    status: str
    artex_task_id: Optional[str]
    note: Optional[str]
    decided_by: Optional[str]
    created_at: float
    decided_at: Optional[float]
    dispatched_at: Optional[float]
    resolve_status: Optional[str] = None
    resolve_ips: Optional[list] = None
    resolve_checked_at: Optional[float] = None
    resolve_attempts: int = 0
    ev_score: Optional[int] = None
    ev_reasons: Optional[list] = None
    ev_signals: Optional[dict] = None
    ev_checked_at: Optional[float] = None
    ev_attempts: int = 0

    @classmethod
    def from_row(cls, r: sqlite3.Row) -> "PendingItem":
        keys = r.keys()
        return cls(
            hit_id=r["hit_id"], host=r["host"], hit_type=r["hit_type"] or "",
            program_id=r["program_id"] or "", program_name=r["program_name"] or "",
            program_url=r["program_url"] or "", platform=r["platform"] or "",
            score=r["score"] or 0, novelty=r["novelty"] or "",
            detected_at=r["detected_at"] or 0.0,
            cert_domains=json.loads(r["cert_domains"] or "[]"),
            status=r["status"], artex_task_id=r["artex_task_id"],
            note=r["note"], decided_by=r["decided_by"],
            created_at=r["created_at"], decided_at=r["decided_at"],
            dispatched_at=r["dispatched_at"],
            resolve_status=r["resolve_status"],
            resolve_ips=json.loads(r["resolve_ips"] or "[]"),
            resolve_checked_at=r["resolve_checked_at"],
            resolve_attempts=r["resolve_attempts"] or 0,
            ev_score=(r["ev_score"] if "ev_score" in keys else None),
            ev_reasons=json.loads(r["ev_reasons"] or "[]") if "ev_reasons" in keys else [],
            ev_signals=json.loads(r["ev_signals"] or "{}") if "ev_signals" in keys else {},
            ev_checked_at=(r["ev_checked_at"] if "ev_checked_at" in keys else None),
            ev_attempts=(r["ev_attempts"] or 0) if "ev_attempts" in keys else 0,
        )


class Store:
    def __init__(self, path: str):
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(_SCHEMA)
        self._migrate()
        self.conn.commit()

    def _migrate(self) -> None:
        """Add columns introduced after a DB was first created, in place."""
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(pending)")}
        adds = {
            "resolve_status": "TEXT",
            "resolve_ips": "TEXT",
            "resolve_checked_at": "REAL",
            "resolve_attempts": "INTEGER DEFAULT 0",
            "ev_score": "INTEGER",
            "ev_signals": "TEXT",
            "ev_reasons": "TEXT",
            "ev_checked_at": "REAL",
            "ev_attempts": "INTEGER DEFAULT 0",
        }
        for name, decl in adds.items():
            if name not in cols:
                self.conn.execute(f"ALTER TABLE pending ADD COLUMN {name} {decl}")

    def close(self) -> None:
        self.conn.close()

    # --- poll state ---
    def get_state(self, key: str) -> Optional[str]:
        row = self.conn.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def set_state(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO state(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
        self.conn.commit()

    # --- pending queue ---
    def upsert_hit(self, hit: dict[str, Any]) -> bool:
        """Insert a radar hit as a pending row. Returns True if newly inserted.

        Existing rows are left untouched (an operator decision is never clobbered
        by a later poll that re-sees the same hit id).
        """
        hit_id = str(hit.get("id") or "")
        if not hit_id:
            return False
        exists = self.conn.execute(
            "SELECT 1 FROM pending WHERE hit_id=?", (hit_id,)
        ).fetchone()
        if exists:
            return False
        self.conn.execute(
            """INSERT INTO pending(
                 hit_id, host, hit_type, program_id, program_name, program_url,
                 platform, score, novelty, detected_at, cert_domains, status,
                 created_at, raw)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                hit_id, hit.get("host", ""), hit.get("type", ""),
                hit.get("program_id", ""), hit.get("program_name") or "",
                hit.get("program_url") or "", hit.get("platform", ""),
                int(hit.get("score") or 0), hit.get("novelty", ""),
                to_epoch(hit.get("detected_at")),
                json.dumps(hit.get("cert_domains") or []),
                STATUS_PENDING, time.time(), json.dumps(hit),
            ),
        )
        self.conn.commit()
        return True

    def get(self, hit_id: str) -> Optional[PendingItem]:
        row = self.conn.execute(
            "SELECT * FROM pending WHERE hit_id=?", (hit_id,)
        ).fetchone()
        return PendingItem.from_row(row) if row else None

    def find(self, prefix_or_id: str) -> Optional[PendingItem]:
        """Resolve an exact id or a unique short prefix (uuid4 hex is long)."""
        item = self.get(prefix_or_id)
        if item:
            return item
        rows = self.conn.execute(
            "SELECT * FROM pending WHERE hit_id LIKE ? LIMIT 2",
            (prefix_or_id + "%",),
        ).fetchall()
        if len(rows) == 1:
            return PendingItem.from_row(rows[0])
        return None

    def list(self, status: Optional[str] = None, limit: int = 100,
             sort: str = "date") -> list[PendingItem]:
        # sort is a fixed enum (not user text), so interpolating it is safe.
        order = ("detected_at DESC, score DESC" if sort == "date"
                 else "score DESC, detected_at DESC")
        if status:
            rows = self.conn.execute(
                f"SELECT * FROM pending WHERE status=? ORDER BY {order} LIMIT ?",
                (status, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                f"SELECT * FROM pending ORDER BY {order} LIMIT ?",
                (limit,),
            ).fetchall()
        return [PendingItem.from_row(r) for r in rows]

    def counts(self) -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT status, COUNT(*) AS n FROM pending GROUP BY status"
        ).fetchall()
        return {r["status"]: r["n"] for r in rows}

    def set_status(self, hit_id: str, status: str, *, note: str | None = None,
                   decided_by: str | None = None, task_id: str | None = None) -> None:
        now = time.time()
        fields = ["status=?"]
        vals: list[Any] = [status]
        if note is not None:
            fields.append("note=?"); vals.append(note)
        if decided_by is not None:
            fields.append("decided_by=?"); vals.append(decided_by)
        if task_id is not None:
            fields.append("artex_task_id=?"); vals.append(task_id)
        if status in (STATUS_APPROVED, STATUS_REJECTED):
            fields.append("decided_at=?"); vals.append(now)
        if status == STATUS_DISPATCHED:
            fields.append("dispatched_at=?"); vals.append(now)
        vals.append(hit_id)
        self.conn.execute(
            f"UPDATE pending SET {', '.join(fields)} WHERE hit_id=?", vals
        )
        self.conn.commit()

    # --- DNS resolution tracking ---
    def set_resolution(self, hit_id: str, status: str, ips: list[str]) -> None:
        self.conn.execute(
            "UPDATE pending SET resolve_status=?, resolve_ips=?, resolve_checked_at=?, "
            "resolve_attempts=COALESCE(resolve_attempts,0)+1 WHERE hit_id=?",
            (status, json.dumps(ips), time.time(), hit_id),
        )
        self.conn.commit()

    def items_needing_resolution(self, recheck_cutoff: float,
                                 limit: int = 300) -> list[tuple[str, str, str]]:
        """Pending items to (re)resolve: never-checked ones, plus not-yet-public
        ones still inside the re-check window (created_at >= recheck_cutoff).
        Settled 'public' items are left alone. Returns (hit_id, host, hit_type).
        """
        rows = self.conn.execute(
            "SELECT hit_id, host, hit_type FROM pending "
            "WHERE status='pending' AND ("
            "  resolve_checked_at IS NULL OR "
            "  (resolve_status != 'public' AND created_at >= ?)) "
            "ORDER BY score DESC LIMIT ?",
            (recheck_cutoff, limit),
        ).fetchall()
        return [(r["hit_id"], r["host"], r["hit_type"] or "") for r in rows]

    # --- expected-value probe tracking ---
    def set_ev(self, hit_id: str, score: int, reasons: list[str],
               signals: dict[str, Any]) -> None:
        self.conn.execute(
            "UPDATE pending SET ev_score=?, ev_reasons=?, ev_signals=?, "
            "ev_checked_at=?, ev_attempts=COALESCE(ev_attempts,0)+1 WHERE hit_id=?",
            (int(score), json.dumps(reasons), json.dumps(signals), time.time(), hit_id),
        )
        self.conn.commit()

    def bump_ev_attempt(self, hit_id: str) -> None:
        """Record a probe attempt that produced no score (skipped/no identity)."""
        self.conn.execute(
            "UPDATE pending SET ev_checked_at=?, ev_attempts=COALESCE(ev_attempts,0)+1 "
            "WHERE hit_id=?",
            (time.time(), hit_id),
        )
        self.conn.commit()

    def items_needing_ev(self, max_attempts: int = 2,
                         limit: int = 50) -> list[tuple[str, str, str]]:
        """Pending, publicly-resolvable items not yet EV-scored (within attempt
        budget). Only probe hosts that actually resolve public — no point touching
        a host that isn't reachable. Returns (hit_id, host, platform)."""
        rows = self.conn.execute(
            "SELECT hit_id, host, platform FROM pending "
            "WHERE status='pending' AND resolve_status='public' "
            "AND ev_score IS NULL AND COALESCE(ev_attempts,0) < ? "
            "ORDER BY score DESC LIMIT ?",
            (max_attempts, limit),
        ).fetchall()
        return [(r["hit_id"], r["host"], r["platform"] or "") for r in rows]

    # --- removal ---
    def delete(self, hit_id: str) -> bool:
        cur = self.conn.execute("DELETE FROM pending WHERE hit_id=?", (hit_id,))
        self.conn.commit()
        return cur.rowcount > 0

    def delete_by_status(self, statuses: list[str]) -> int:
        """Delete all items whose status is in `statuses`. Returns rows removed.

        The poll watermark means a removed (old) hit is not re-queued on the next
        poll, so this is permanent — but it only clears the glue queue, never the
        ARTEX task a dispatched item created.
        """
        if not statuses:
            return 0
        q = ",".join("?" * len(statuses))
        cur = self.conn.execute(
            f"DELETE FROM pending WHERE status IN ({q})", statuses)
        self.conn.commit()
        return cur.rowcount
