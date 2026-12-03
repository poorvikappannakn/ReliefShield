"""Minimal SQLite transaction log with unique successful transaction IDs."""

from __future__ import annotations

from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4
import sqlite3

NORMAL_DATABASE = Path(__file__).resolve().parents[1] / "data" / "reliefshield.sqlite3"

class TransactionStore:
    """Store processed IDs and low-sensitivity attempt metadata only."""

    def __init__(self, path: str | Path = NORMAL_DATABASE) -> None:
        self.path = str(path)
        self._memory_uri = None
        self._keeper = None
        if self.path == ":memory:":
            self._memory_uri = f"file:reliefshield-{uuid4().hex}?mode=memory&cache=shared"
            self._keeper = self._connect()
        else:
            try:
                Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise sqlite3.OperationalError("Could not prepare the transaction database directory") from exc
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._memory_uri or self.path, timeout=10, uri=self._memory_uri is not None)
        connection.row_factory = sqlite3.Row
        return connection

    def close(self):
        if self._keeper is not None:
            self._keeper.close()
            self._keeper = None

    @contextmanager
    def _session(self):
        with closing(self._connect()) as connection, connection:
            yield connection

    def _initialize(self) -> None:
        with self._session() as connection:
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
        with self._session() as connection:
            row = connection.execute(
                "SELECT 1 FROM processed_transactions WHERE transaction_id = ?", (transaction_id,)
            ).fetchone()
            return row is not None

    def record_attempt(self, transaction_id: str | None, attempted_at: str, status: str, detail: str) -> None:
        with self._session() as connection:
            connection.execute(
                "INSERT INTO transaction_attempts(transaction_id, attempted_at, status, detail) VALUES (?, ?, ?, ?)",
                (transaction_id, attempted_at, status, detail[:500]),
            )

    def approve_once(self, transaction_id: str, attempted_at: str) -> bool:
        """Atomically approve an ID once and record duplicate replays as attempts."""
        with self._session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            inserted = connection.execute(
                "INSERT INTO processed_transactions(transaction_id, processed_at, status) "
                "VALUES (?, ?, 'approved') ON CONFLICT(transaction_id) DO NOTHING",
                (transaction_id, attempted_at),
            )
            approved = inserted.rowcount == 1
            status = "approved" if approved else "duplicate"
            detail = "Payment approved in simulation" if approved else "Transaction ID was already approved"
            connection.execute(
                "INSERT INTO transaction_attempts(transaction_id, attempted_at, status, detail) VALUES (?, ?, ?, ?)",
                (transaction_id, attempted_at, status, detail),
            )
            return approved

    def history(self, limit: int = 500) -> list[dict]:
        with self._session() as connection:
            rows = connection.execute(
                "SELECT attempt_id, transaction_id, attempted_at, status, detail "
                "FROM transaction_attempts ORDER BY attempt_id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(row) for row in rows]

    def processed(self, limit: int = 500) -> list[dict]:
        with self._session() as connection:
            rows = connection.execute(
                "SELECT transaction_id, processed_at, status FROM processed_transactions "
                "ORDER BY processed_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(row) for row in rows]

