"""Scan history in SQLite."""
import json
import os
import sqlite3
import threading
from pathlib import Path

DB_PATH = Path(os.environ.get("PACKSENTRY_DB", Path(__file__).parent.parent / "packsentry.db"))
_lock = threading.Lock()
_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
_conn.row_factory = sqlite3.Row
_conn.execute(
    """CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ecosystem TEXT NOT NULL,
        name TEXT NOT NULL,
        version TEXT NOT NULL,
        score INTEGER NOT NULL,
        verdict TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        result TEXT NOT NULL
    )"""
)
_conn.commit()

SUMMARY = "id, ecosystem, name, version, score, verdict, created_at"


def save(result: dict) -> int:
    with _lock:
        cur = _conn.execute(
            "INSERT INTO scans (ecosystem, name, version, score, verdict, result) VALUES (?, ?, ?, ?, ?, ?)",
            (result["ecosystem"], result["name"], result["version"], result["score"],
             result["verdict"], json.dumps(result)),
        )
        _conn.commit()
        return cur.lastrowid


def get(scan_id: int) -> dict | None:
    with _lock:
        row = _conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    return {**json.loads(row["result"]), "id": row["id"], "created_at": row["created_at"]}


def find(ecosystem: str, name: str, version: str, need_ai: bool = False) -> dict | None:
    """The newest scan of this exact version from the last day, if there is one."""
    with _lock:
        rows = _conn.execute(
            "SELECT id FROM scans WHERE ecosystem = ? AND lower(name) = lower(?) AND version = ? "
            "AND created_at > datetime('now', '-1 day') ORDER BY id DESC",
            (ecosystem, name, version),
        ).fetchall()
    for row in rows:
        scan = get(row["id"])
        if scan and (not need_ai or (scan.get("ai_review") or {}).get("status") == "done"):
            return scan
    return None


def recent(limit: int = 50) -> list[dict]:
    with _lock:
        rows = _conn.execute(f"SELECT {SUMMARY} FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]


def delete(scan_id: int) -> None:
    with _lock:
        _conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        _conn.commit()
