"""SQLite access: one connection per thread, explicit transactions, and the schema.

Writes use BEGIN IMMEDIATE so two writers (threads or processes) serialise instead of racing on the hash-chain head.
Ledger-like tables are append-only: triggers abort UPDATE and DELETE, so even application bugs cannot rewrite history.
"""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS identities (
  pid        TEXT PRIMARY KEY,
  age_class  TEXT NOT NULL CHECK (age_class IN ('adult','child','guardian-managed')),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS aliases (alias_tag TEXT PRIMARY KEY, pid TEXT NOT NULL REFERENCES identities(pid) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS ix_alias_pid ON aliases (pid);
CREATE TABLE IF NOT EXISTS unlinked (pid TEXT PRIMARY KEY, unlinked_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS consent_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, pid TEXT NOT NULL, purpose TEXT NOT NULL, purpose_version INTEGER NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('grant','withdraw')),
  channel TEXT NOT NULL, evidence TEXT NOT NULL, expires_at TEXT,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS ix_consent_pid ON consent_events (pid, purpose, seq);
CREATE TRIGGER IF NOT EXISTS consent_no_update BEFORE UPDATE ON consent_events BEGIN SELECT RAISE(ABORT, 'consent_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS consent_no_delete BEFORE DELETE ON consent_events BEGIN SELECT RAISE(ABORT, 'consent_events is append-only'); END;

CREATE TABLE IF NOT EXISTS access_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, pid TEXT NOT NULL, purpose TEXT NOT NULL, actor TEXT NOT NULL,
  fields TEXT NOT NULL, allowed INTEGER NOT NULL, reason TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS ix_access_pid ON access_log (pid, seq);
CREATE TRIGGER IF NOT EXISTS access_no_update BEFORE UPDATE ON access_log BEGIN SELECT RAISE(ABORT, 'access_log is append-only'); END;

CREATE TABLE IF NOT EXISTS rights_requests (
  id TEXT PRIMARY KEY, pid TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
  received_at TEXT NOT NULL, due_at TEXT NOT NULL, closed_at TEXT, detail TEXT NOT NULL, history TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_rights_status ON rights_requests (status, due_at);

CREATE TABLE IF NOT EXISTS erasure_jobs (
  job_id TEXT PRIMARY KEY, pid TEXT NOT NULL, subject_tags TEXT NOT NULL, trigger TEXT NOT NULL, status TEXT NOT NULL,
  created_at TEXT NOT NULL, not_before TEXT NOT NULL, notice_sent_at TEXT, finished_at TEXT,
  purposes TEXT NOT NULL, identifiers TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS erasure_steps (
  job_id TEXT NOT NULL, idx INTEGER NOT NULL, store TEXT NOT NULL, target TEXT NOT NULL, action TEXT NOT NULL,
  fields TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TEXT,
  detail TEXT NOT NULL DEFAULT '', retain_until TEXT, PRIMARY KEY (job_id, idx)
);
CREATE TABLE IF NOT EXISTS erasure_receipts (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, job_id TEXT NOT NULL, store TEXT NOT NULL, target TEXT NOT NULL, action TEXT NOT NULL,
  rows_affected INTEGER NOT NULL, verified INTEGER NOT NULL, note TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL UNIQUE
);
CREATE TRIGGER IF NOT EXISTS receipt_no_update BEFORE UPDATE ON erasure_receipts BEGIN SELECT RAISE(ABORT, 'erasure_receipts is append-only'); END;
CREATE TRIGGER IF NOT EXISTS receipt_no_delete BEFORE DELETE ON erasure_receipts BEGIN SELECT RAISE(ABORT, 'erasure_receipts is append-only'); END;

CREATE TABLE IF NOT EXISTS tombstones (
  lookup_tag TEXT NOT NULL, job_id TEXT NOT NULL, erased_at TEXT NOT NULL, expires_at TEXT NOT NULL, PRIMARY KEY (lookup_tag, job_id)
);
CREATE TABLE IF NOT EXISTS breaches (id TEXT PRIMARY KEY, record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS webhook_seen (event_id TEXT PRIMARY KEY, seen_at TEXT NOT NULL);
"""


class Database:
    def __init__(self, path: str) -> None:
        self.path = path
        self._local = threading.local()
        self._lock = threading.Lock()
        self._conns: list[tuple[threading.Thread, sqlite3.Connection]] = []     # every open connection, so close() can close them all
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        # Each thread uses only its own connection; check_same_thread is off so close() and the reaper may close another thread's.
        c = sqlite3.connect(self.path, timeout=30, isolation_level=None, check_same_thread=False)
        with self._lock:
            alive = []
            for t, old in self._conns:
                if t.is_alive():
                    alive.append((t, old))
                else:
                    old.close()                          # its thread ended without closing it
            alive.append((threading.current_thread(), c))
            self._conns = alive
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=FULL")
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA busy_timeout=30000")
        return c

    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = self._local.conn = self._connect()
            self._local.depth = 0
        return c

    def _init_schema(self) -> None:
        c = self.conn()
        for stmt in _split(SCHEMA):
            c.execute(stmt)

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """A write transaction. Nested use joins the outer transaction."""
        c = self.conn()
        if self._local.depth > 0:
            self._local.depth += 1
            try:
                yield c
            finally:
                self._local.depth -= 1
            return
        c.execute("BEGIN IMMEDIATE")
        self._local.depth = 1
        try:
            yield c
        except BaseException:
            c.execute("ROLLBACK")
            raise
        else:
            c.execute("COMMIT")
        finally:
            self._local.depth = 0

    def close(self) -> None:
        """Close every connection this object opened, in any thread. Call it when no other thread is still using the database."""
        with self._lock:
            conns, self._conns = self._conns, []
        for _, c in conns:
            try:
                c.close()
            except sqlite3.Error:
                pass
        self._local.conn = None


def _split(script: str) -> list[str]:
    """Split the schema into statements, keeping trigger bodies (which contain semicolons) intact."""
    out, buf, in_trigger = [], [], False
    for line in script.splitlines():
        if not line.strip():
            continue
        buf.append(line)
        if line.lstrip().upper().startswith("CREATE TRIGGER"):
            in_trigger = True
        if line.rstrip().endswith(";") and (not in_trigger or line.rstrip().upper().endswith("END;")):
            out.append("\n".join(buf))
            buf, in_trigger = [], False
    if buf:
        out.append("\n".join(buf))
    return out
