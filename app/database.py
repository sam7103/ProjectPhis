"""Local SQLite storage for scan history and reports.

Only URL hashes are stored; full URLs are never written to the database.
"""

import hashlib
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from typing import List, Dict


DEFAULT_DATABASE = "phishing_detector.sqlite3"


def url_hash(url: str) -> str:
    return hashlib.sha256(url.strip().encode("utf-8")).hexdigest()


def connect(database_path: str = DEFAULT_DATABASE) -> sqlite3.Connection:
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database(database_path: str = DEFAULT_DATABASE) -> None:
    with closing(connect(database_path)) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url_hash TEXT NOT NULL,
                score INTEGER NOT NULL,
                label TEXT NOT NULL,
                reasons TEXT NOT NULL,
                api_status TEXT NOT NULL,
                scanned_at TEXT NOT NULL
            )
            """
        )
        connection.commit()
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url_hash TEXT NOT NULL,
                reported_at TEXT NOT NULL
            )
            """
        )
        connection.commit()


def save_scan(
    url: str,
    score: int,
    label: str,
    reasons: List[str],
    api_status: str,
    database_path: str = DEFAULT_DATABASE,
) -> None:
    initialize_database(database_path)
    with closing(connect(database_path)) as connection:
        connection.execute(
            """
            INSERT INTO scans (url_hash, score, label, reasons, api_status, scanned_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                url_hash(url),
                score,
                label,
                " | ".join(reasons),
                api_status,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        connection.commit()


def get_history(database_path: str = DEFAULT_DATABASE) -> List[Dict[str, object]]:
    initialize_database(database_path)
    with closing(connect(database_path)) as connection:
        rows = connection.execute(
            "SELECT * FROM scans ORDER BY id DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def clear_history(database_path: str = DEFAULT_DATABASE) -> None:
    initialize_database(database_path)
    with closing(connect(database_path)) as connection:
        connection.execute("DELETE FROM scans")
        connection.commit()


def report_url(url: str, database_path: str = DEFAULT_DATABASE) -> None:
    initialize_database(database_path)
    with closing(connect(database_path)) as connection:
        connection.execute(
            "INSERT INTO reports (url_hash, reported_at) VALUES (?, ?)",
            (url_hash(url), datetime.now(timezone.utc).isoformat()),
        )
        connection.commit()
