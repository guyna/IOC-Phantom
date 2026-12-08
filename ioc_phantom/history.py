"""Persistent hunt history across runs."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

_lock = threading.Lock()
HISTORY_CAP = 30


def _con(db_path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(db_path), timeout=5, check_same_thread=False)
    con.execute(
        "CREATE TABLE IF NOT EXISTS history ("
        "indicator TEXT PRIMARY KEY, kind TEXT, last_seen REAL)"
    )
    return con


def history_add(db_path: Path, indicator: str, kind: str) -> None:
    ind = (indicator or "").strip()
    if not ind:
        return
    with _lock:
        con = _con(db_path)
        try:
            con.execute(
                "INSERT INTO history(indicator, kind, last_seen) VALUES(?,?,?) "
                "ON CONFLICT(indicator) DO UPDATE SET kind=excluded.kind, last_seen=excluded.last_seen",
                (ind, kind, time.time()),
            )
            # prune
            rows = con.execute(
                "SELECT indicator FROM history ORDER BY last_seen DESC"
            ).fetchall()
            if len(rows) > HISTORY_CAP:
                drop = [r[0] for r in rows[HISTORY_CAP:]]
                con.executemany("DELETE FROM history WHERE indicator=?", [(d,) for d in drop])
            con.commit()
        finally:
            con.close()


def history_list(db_path: Path, limit: int = 15) -> list[tuple[str, str]]:
    with _lock:
        con = _con(db_path)
        try:
            rows = con.execute(
                "SELECT indicator, kind FROM history ORDER BY last_seen DESC LIMIT ?",
                (limit,),
            ).fetchall()
        finally:
            con.close()
    return [(str(r[0]), str(r[1] or "")) for r in rows]
