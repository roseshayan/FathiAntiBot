"""Forensic logging and SQLite storage for incidents and bot settings."""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path


@dataclass(slots=True)
class JoinIncident:
    """Record of a join evaluation or an impersonation incident."""

    timestamp_utc: str
    chat_id: int
    chat_title: str
    user_id: int
    username: str | None
    first_name: str
    last_name: str
    full_name: str
    normalized_name: str
    bio: str | None
    name_score: float
    name_matched: bool
    matched_target_name: str | None
    photo_distance: int | None
    photo_matched: bool
    matched_photo_name: str | None
    is_impersonator: bool
    action_taken: str
    saved_photo_path: str | None = None
    source: str = "join"


def setup_logging(log_file: Path, level: str = "INFO") -> None:
    """Configure console + rotating file logging."""
    log_file.parent.mkdir(parents=True, exist_ok=True)
    numeric_level = getattr(logging, level.upper(), logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)
    # Clear existing handlers if re-initialized in tests
    root_logger.handlers.clear()

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    root_logger.addHandler(stream_handler)

    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    root_logger.addHandler(file_handler)

    # Silence noisy httpx/httpcore info logs so token URLs never clutter logs
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


class IncidentStore:
    """SQLite + JSONL forensic storage for join checks and impersonation incidents."""

    def __init__(self, db_path: Path, jsonl_path: Path, scammer_photos_dir: Path) -> None:
        self.db_path = db_path
        self.jsonl_path = jsonl_path
        self.scammer_photos_dir = scammer_photos_dir
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self.scammer_photos_dir.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.row_factory = sqlite3.Row
            yield conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS join_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    chat_id INTEGER NOT NULL,
                    chat_title TEXT NOT NULL,
                    user_id INTEGER NOT NULL,
                    username TEXT,
                    first_name TEXT NOT NULL,
                    last_name TEXT NOT NULL,
                    full_name TEXT NOT NULL,
                    normalized_name TEXT NOT NULL,
                    bio TEXT,
                    name_score REAL NOT NULL,
                    name_matched INTEGER NOT NULL,
                    matched_target_name TEXT,
                    photo_distance INTEGER,
                    photo_matched INTEGER NOT NULL,
                    matched_photo_name TEXT,
                    is_impersonator INTEGER NOT NULL,
                    action_taken TEXT NOT NULL,
                    saved_photo_path TEXT,
                    source TEXT NOT NULL DEFAULT 'join'
                )
                """
            )
            columns = conn.execute("PRAGMA table_info(join_events)").fetchall()
            if not any(column["name"] == "source" for column in columns):
                conn.execute(
                    "ALTER TABLE join_events ADD COLUMN source TEXT NOT NULL DEFAULT 'join'"
                )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_join_events_impersonator
                ON join_events (is_impersonator, id DESC)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS whitelist (
                    user_id INTEGER PRIMARY KEY,
                    added_at_utc TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS group_settings (
                    chat_id INTEGER NOT NULL,
                    setting TEXT NOT NULL,
                    value TEXT NOT NULL,
                    PRIMARY KEY (chat_id, setting)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS protected_names (
                    chat_id INTEGER NOT NULL,
                    normalized_name TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    PRIMARY KEY (chat_id, normalized_name)
                )
                """
            )

    def save_scammer_photo(self, user_id: int, photo_bytes: bytes) -> Path:
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        dest = self.scammer_photos_dir / f"scammer_{user_id}_{stamp}.jpg"
        dest.write_bytes(photo_bytes)
        return dest

    def record_event(self, incident: JoinIncident) -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO join_events (
                    timestamp_utc, chat_id, chat_title, user_id, username,
                    first_name, last_name, full_name, normalized_name, bio,
                    name_score, name_matched, matched_target_name,
                    photo_distance, photo_matched, matched_photo_name,
                    is_impersonator, action_taken, saved_photo_path, source
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident.timestamp_utc,
                    incident.chat_id,
                    incident.chat_title,
                    incident.user_id,
                    incident.username,
                    incident.first_name,
                    incident.last_name,
                    incident.full_name,
                    incident.normalized_name,
                    incident.bio,
                    incident.name_score,
                    int(incident.name_matched),
                    incident.matched_target_name,
                    incident.photo_distance,
                    int(incident.photo_matched),
                    incident.matched_photo_name,
                    int(incident.is_impersonator),
                    incident.action_taken,
                    incident.saved_photo_path,
                    incident.source,
                ),
            )
            row_id = int(cursor.lastrowid or 0)

        if incident.is_impersonator:
            with self.jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(incident), ensure_ascii=False) + "\n")

        return row_id

    def get_recent_incidents(self, limit: int = 10, only_impersonators: bool = True) -> list[dict]:
        query = "SELECT * FROM join_events"
        params: list[object] = []
        if only_impersonators:
            query += " WHERE is_impersonator = 1"
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def get_stats(self, chat_id: int | None = None) -> dict[str, int]:
        query = """
            SELECT COUNT(*) AS total_checks,
                COUNT(CASE WHEN is_impersonator = 1 THEN 1 END) AS total_impersonators
            FROM join_events
        """
        params = ()
        if chat_id is not None:
            query += " WHERE chat_id = ?"
            params = (chat_id,)
        with self._connect() as conn:
            row = conn.execute(query, params).fetchone()
        return dict(row)

    def add_whitelist(self, user_id: int) -> None:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO whitelist (user_id, added_at_utc) VALUES (?, ?)",
                (user_id, now),
            )

    def remove_whitelist(self, user_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM whitelist WHERE user_id = ?", (user_id,))

    def get_whitelist(self) -> set[int]:
        with self._connect() as conn:
            rows = conn.execute("SELECT user_id FROM whitelist").fetchall()
        return {int(row["user_id"]) for row in rows}

    def get_group_ids(self) -> set[int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT chat_id FROM group_settings "
                "UNION SELECT chat_id FROM protected_names WHERE chat_id != 0"
            ).fetchall()
        return {row["chat_id"] for row in rows}

    def get_group_overrides(self, chat_id: int) -> dict[str, str | int | float | bool]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT setting, value FROM group_settings WHERE chat_id = ?", (chat_id,)
            ).fetchall()
        return {row["setting"]: json.loads(row["value"]) for row in rows}

    def set_group_override(
        self, chat_id: int, setting: str, value: str | int | float | bool
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO group_settings (chat_id, setting, value) VALUES (?, ?, ?)
                ON CONFLICT (chat_id, setting) DO UPDATE SET value = excluded.value
                """,
                (chat_id, setting, json.dumps(value, ensure_ascii=False)),
            )

    def reset_group_override(self, chat_id: int, setting: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM group_settings WHERE chat_id = ? AND setting = ?", (chat_id, setting)
            )

    def get_protected_names(self, chat_id: int = 0) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT display_name FROM protected_names
                WHERE chat_id = ? ORDER BY normalized_name
                """,
                (chat_id,),
            ).fetchall()
        return [row["display_name"] for row in rows]

    def add_protected_name(self, chat_id: int, normalized_name: str, display_name: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO protected_names VALUES (?, ?, ?)",
                (chat_id, normalized_name, display_name),
            )
            return cursor.rowcount > 0

    def remove_protected_name(self, chat_id: int, normalized_name: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM protected_names WHERE chat_id = ? AND normalized_name = ?",
                (chat_id, normalized_name),
            )
            return cursor.rowcount > 0
