"""SQLite: history, audit, feedback for Cortex."""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Iterator, Optional

from core.config import DB_PATH


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


@contextmanager
def cursor() -> Iterator[sqlite3.Cursor]:
    conn = _connect()
    try:
        cur = conn.cursor()
        yield cur
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with cursor() as cur:
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                kind TEXT NOT NULL,
                input_summary TEXT,
                label TEXT,
                score REAL,
                payload TEXT,
                pushed_sahel INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                actor TEXT,
                action TEXT,
                detail TEXT
            );
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                kind TEXT,
                analysis_id INTEGER,
                correct INTEGER,
                note TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_analyses_kind ON analyses(kind);
            CREATE INDEX IF NOT EXISTS idx_analyses_ts ON analyses(ts);
            """
        )


def save_analysis(
    kind: str,
    input_summary: str,
    label: str | None,
    score: float | None,
    payload: dict,
) -> int:
    with cursor() as cur:
        cur.execute(
            "INSERT INTO analyses (ts, kind, input_summary, label, score, payload) VALUES (?,?,?,?,?,?)",
            (
                time.time(),
                kind,
                (input_summary or "")[:500],
                label or "",
                float(score) if score is not None else None,
                json.dumps(payload, default=str, ensure_ascii=False),
            ),
        )
        return int(cur.lastrowid)


def list_analyses(kind: str | None = None, limit: int = 50) -> list[dict]:
    with cursor() as cur:
        if kind:
            cur.execute(
                "SELECT id, ts, kind, input_summary, label, score, pushed_sahel "
                "FROM analyses WHERE kind=? ORDER BY id DESC LIMIT ?",
                (kind, limit),
            )
        else:
            cur.execute(
                "SELECT id, ts, kind, input_summary, label, score, pushed_sahel "
                "FROM analyses ORDER BY id DESC LIMIT ?",
                (limit,),
            )
        return [dict(r) for r in cur.fetchall()]


def get_analysis(aid: int) -> Optional[dict]:
    with cursor() as cur:
        cur.execute("SELECT * FROM analyses WHERE id=?", (aid,))
        row = cur.fetchone()
        if not row:
            return None
        d = dict(row)
        try:
            d["payload"] = json.loads(d.get("payload") or "{}")
        except json.JSONDecodeError:
            d["payload"] = {}
        return d


def mark_pushed(aid: int) -> None:
    with cursor() as cur:
        cur.execute("UPDATE analyses SET pushed_sahel=1 WHERE id=?", (aid,))


def audit(actor: str, action: str, detail: str = "") -> None:
    with cursor() as cur:
        cur.execute(
            "INSERT INTO audit (ts, actor, action, detail) VALUES (?,?,?,?)",
            (time.time(), actor or "system", action, (detail or "")[:1000]),
        )


def list_audit(limit: int = 50) -> list[dict]:
    with cursor() as cur:
        cur.execute(
            "SELECT id, ts, actor, action, detail FROM audit ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [dict(r) for r in cur.fetchall()]


def add_feedback(kind: str, analysis_id: int | None, correct: bool, note: str = "") -> None:
    with cursor() as cur:
        cur.execute(
            "INSERT INTO feedback (ts, kind, analysis_id, correct, note) VALUES (?,?,?,?,?)",
            (time.time(), kind, analysis_id, 1 if correct else 0, note[:500]),
        )


def stats() -> dict[str, Any]:
    with cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM analyses")
        total = cur.fetchone()["n"]
        cur.execute(
            "SELECT kind, COUNT(*) AS n FROM analyses GROUP BY kind"
        )
        by_kind = {r["kind"]: r["n"] for r in cur.fetchall()}
        cur.execute("SELECT COUNT(*) AS n FROM feedback")
        fb = cur.fetchone()["n"]
    return {"analyses": total, "by_kind": by_kind, "feedback": fb}
