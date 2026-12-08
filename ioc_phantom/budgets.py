"""Per-source daily request budgets (SQLite, next to cache.db)."""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

_lock = threading.Lock()

# Soft daily caps for free-tier friendliness. VT also has its own 4/min limiter.
DAILY_LIMITS = {
    "VirusTotal": 500,
    "AbuseIPDB": 1000,
    "Shodan": 100,
    "Pulsedive": 50,
    "URLScan": 200,
    "GreyNoise": 100,
    "OTX": 500,
    "Hybrid Analysis": 200,
    "MalwareBazaar": 500,
    "ThreatFox": 500,
    "URLhaus": 500,
    "IPinfo": 5000,
}


def _day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _con(db_path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(db_path), timeout=5, check_same_thread=False)
    con.execute(
        "CREATE TABLE IF NOT EXISTS budgets ("
        "source TEXT, day TEXT, count INTEGER, PRIMARY KEY (source, day))"
    )
    return con


def budget_allow(db_path: Path, source: str) -> tuple[bool, str]:
    """True if under the daily cap (or source has no cap)."""
    limit = DAILY_LIMITS.get(source)
    if not limit:
        return True, ""
    with _lock:
        con = _con(db_path)
        try:
            row = con.execute(
                "SELECT count FROM budgets WHERE source=? AND day=?",
                (source, _day()),
            ).fetchone()
        finally:
            con.close()
    used = int(row[0]) if row else 0
    if used >= limit:
        return False, f"daily budget exhausted ({used}/{limit})"
    return True, f"{used}/{limit}"


def budget_record(db_path: Path, source: str) -> None:
    if source not in DAILY_LIMITS:
        return
    with _lock:
        con = _con(db_path)
        try:
            con.execute(
                "INSERT INTO budgets(source, day, count) VALUES(?,?,1) "
                "ON CONFLICT(source, day) DO UPDATE SET count = count + 1",
                (source, _day()),
            )
            con.commit()
        finally:
            con.close()


def budget_status(db_path: Path) -> dict[str, str]:
    day = _day()
    out: dict[str, str] = {}
    with _lock:
        con = _con(db_path)
        try:
            rows = {r[0]: r[1] for r in con.execute(
                "SELECT source, count FROM budgets WHERE day=?", (day,)
            )}
        finally:
            con.close()
    for source, limit in DAILY_LIMITS.items():
        used = int(rows.get(source, 0))
        out[source] = f"{used}/{limit}"
    return out
