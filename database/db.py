"""Minimal SQLite transaction log with unique successful transaction IDs."""

from __future__ import annotations

from pathlib import Path
import sqlite3


class TransactionStore:
    """Store processed IDs and low-sensitivity attempt metadata only."""

    def __init__(self, path: str | Path = "data/reliefshield.sqlite3") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("""
                CREATE TABLE IF NOT EXISTS processed_transactions (
                    transaction_id TEXT PRIMARY KEY,
                    processed_at TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status = 'approved')
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS transaction_attempts (
                    attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    transaction_id TEXT,
                    attempted_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL
                )
            """)
            connection.execute("CREATE INDEX IF NOT EXISTS idx_attempts_time ON transaction_attempts(attempted_at DESC)")

    def has_processed(self, transaction_id: str) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM processed_transactions WHERE transaction_id = ?", (transaction_id,)
            ).fetchone()
            return row is not None

    def record_attempt(self, transaction_id: str | None, attempted_at: str, status: str, detail: str) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO transaction_attempts(transaction_id, attempted_at, status, detail) VALUES (?, ?, ?, ?)",
                (transaction_id, attempted_at, status, detail[:500]),
            )

    def approve_once(self, transaction_id: str, attempted_at: str) -> bool:
        """Atomically approve an ID once and record duplicate replays as attempts."""
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "INSERT INTO processed_transactions(transaction_id, processed_at, status) VALUES (?, ?, 'approved')",
                    (transaction_id, attempted_at),
                )
                status, detail, approved = "approved", "Payment approved in simulation", True
            except sqlite3.IntegrityError:
                status, detail, approved = "duplicate", "Transaction ID was already approved", False
            connection.execute(
                "INSERT INTO transaction_attempts(transaction_id, attempted_at, status, detail) VALUES (?, ?, ?, ?)",
                (transaction_id, attempted_at, status, detail),
            )
            connection.commit()
            return approved
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def history(self, limit: int = 500) -> list[dict]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT attempt_id, transaction_id, attempted_at, status, detail "
                "FROM transaction_attempts ORDER BY attempt_id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(row) for row in rows]

    def processed(self, limit: int = 500) -> list[dict]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT transaction_id, processed_at, status FROM processed_transactions "
                "ORDER BY processed_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(row) for row in rows]

