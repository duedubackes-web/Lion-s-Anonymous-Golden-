"""Durable, fail-closed SQLite state for the AURION admission gateway."""
from __future__ import annotations

import os
import sqlite3
import stat
import threading
from pathlib import Path
from typing import Any, Callable

class PersistentSecurityLedger:
    """Atomically persists replay protection, rate windows and autonomy budgets."""
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise ValueError("state_db_symlink_refused")
        old_umask = os.umask(0o077)
        try:
            self._initialize()
        finally:
            os.umask(old_umask)

    def _connect(self):
        if self.path.is_symlink():
            raise ValueError("state_db_symlink_refused")
        connection = sqlite3.connect(str(self.path), timeout=5.0, isolation_level=None)
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize(self):
        db = self._connect()
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS replay (
                agent_id TEXT NOT NULL, request_id TEXT NOT NULL, expires REAL NOT NULL,
                PRIMARY KEY(agent_id, request_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS budgets (
                agent_id TEXT PRIMARY KEY, used INTEGER NOT NULL CHECK(used >= 0))""")
            db.execute("""CREATE TABLE IF NOT EXISTS rate_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL,
                occurred REAL NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS rate_events_agent_time ON rate_events(agent_id, occurred)")
        finally:
            db.close()
        try:
            os.chmod(self.path, stat.S_IRUSR | stat.S_IWUSR, follow_symlinks=False)
        except (NotImplementedError, OSError):
            raise ValueError("state_db_permissions_could_not_be_hardened")

    def admit(self, agent: str, request_id: str, now: float, replay_ttl: int,
              rate_limit: int, rate_window: int,
              evaluate: Callable[[int], dict[str, Any]]) -> tuple[str, dict[str, Any] | None]:
        """Return ('ok', decision), ('replay', None), ('rate_limit', None)."""
        with self.lock:
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM replay WHERE expires <= ?", (now,))
                db.execute("DELETE FROM rate_events WHERE occurred <= ?", (now - rate_window,))
                exists = db.execute(
                    "SELECT 1 FROM replay WHERE agent_id=? AND request_id=?",
                    (agent, request_id)).fetchone()
                if exists:
                    db.execute("ROLLBACK")
                    return "replay", None
                count = db.execute(
                    "SELECT COUNT(*) FROM rate_events WHERE agent_id=?", (agent,)).fetchone()[0]
                if count >= rate_limit:
                    db.execute("ROLLBACK")
                    return "rate_limit", None
                row = db.execute("SELECT used FROM budgets WHERE agent_id=?", (agent,)).fetchone()
                used = int(row[0]) if row else 0
                decision = evaluate(used)
                db.execute("INSERT INTO replay(agent_id, request_id, expires) VALUES(?,?,?)",
                           (agent, request_id, now + replay_ttl))
                db.execute("INSERT INTO rate_events(agent_id, occurred) VALUES(?,?)", (agent, now))
                if decision.get("decision") == "eligible_for_separate_executor":
                    new_used = used + int(decision.get("risk_cost", 0))
                    db.execute("""INSERT INTO budgets(agent_id, used) VALUES(?,?)
                        ON CONFLICT(agent_id) DO UPDATE SET used=excluded.used""", (agent, new_used))
                db.execute("COMMIT")
                return "ok", decision
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
            finally:
                db.close()
