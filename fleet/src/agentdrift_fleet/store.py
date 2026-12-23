"""Hub storage: PostgreSQL in production, SQLite for trials and tests.

Audit tables (events, decisions, denials, ingests) are append-only: triggers reject UPDATE and
DELETE (and TRUNCATE on PostgreSQL), and every event row carries a hash chained to the previous
one, so `agentdrift-fleet hub verify` can prove nothing was edited or removed after the fact.

SQL is written once with %s placeholders (psycopg / psycopg2 style) and translated for SQLite.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

GENESIS = "0" * 64

_COMMON = """
CREATE TABLE IF NOT EXISTS tokens (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL, revoked_at TEXT, machine_id TEXT);
CREATE TABLE IF NOT EXISTS org (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL, created_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL, created_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (
  username TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT, grp TEXT NOT NULL, pass_hash TEXT NOT NULL,
  must_change INTEGER NOT NULL DEFAULT 1, failed INTEGER NOT NULL DEFAULT 0, locked_until TEXT,
  created_at TEXT NOT NULL, disabled_at TEXT, last_login TEXT, password_changed_at TEXT);
CREATE TABLE IF NOT EXISTS machines (
  id TEXT PRIMARY KEY, hostname TEXT, os TEXT, identity TEXT, version TEXT,
  first_seen TEXT, last_seen TEXT, last_collected TEXT);
CREATE TABLE IF NOT EXISTS versions (
  fingerprint TEXT PRIMARY KEY, kind TEXT, label TEXT, fields TEXT NOT NULL, first_seen TEXT);
CREATE TABLE IF NOT EXISTS current_state (
  machine_id TEXT NOT NULL, scope TEXT NOT NULL, surface_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
  kind TEXT, label TEXT, source TEXT, ecosystem TEXT, repo TEXT, approved TEXT, risk TEXT,
  updated_at TEXT, PRIMARY KEY (machine_id, scope, surface_id));
CREATE TABLE IF NOT EXISTS chain_head (id INTEGER PRIMARY KEY, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decisions (
  hash TEXT PRIMARY KEY, machine_id TEXT, scope TEXT, repo TEXT, at TEXT, decision TEXT, by_name TEXT,
  note TEXT, changes TEXT, signed INTEGER, received_at TEXT);
CREATE TABLE IF NOT EXISTS denials (
  key TEXT PRIMARY KEY, machine_id TEXT, source TEXT, at TEXT, tool TEXT, preview TEXT, reason TEXT,
  reason_code TEXT, project TEXT, session TEXT, by_person INTEGER, received_at TEXT);
CREATE INDEX IF NOT EXISTS denials_at ON denials (at);
CREATE INDEX IF NOT EXISTS denials_machine ON denials (machine_id, at);
CREATE INDEX IF NOT EXISTS decisions_at ON decisions (at);
"""

_EVENTS = """
CREATE TABLE IF NOT EXISTS events (
  id {serial}, at TEXT NOT NULL, window_from TEXT, received_at TEXT NOT NULL, machine_id TEXT NOT NULL,
  scope TEXT NOT NULL, surface_id TEXT NOT NULL, kind TEXT, ecosystem TEXT, label TEXT, source TEXT, repo TEXT,
  change TEXT NOT NULL, from_fp TEXT, to_fp TEXT, severity TEXT NOT NULL, severity_rank INTEGER NOT NULL,
  summary TEXT, findings TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_at ON events (at);
CREATE INDEX IF NOT EXISTS events_machine ON events (machine_id, at);
CREATE INDEX IF NOT EXISTS events_rank ON events (severity_rank, at);
CREATE TABLE IF NOT EXISTS ingests (
  id {serial}, machine_id TEXT, received_at TEXT, collected_at TEXT, scopes INTEGER, surfaces INTEGER,
  events INTEGER, bytes INTEGER);
CREATE TABLE IF NOT EXISTS admin_log (
  id {serial}, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT, detail TEXT);
"""

APPEND_ONLY = ("events", "decisions", "denials", "ingests", "admin_log")
# Columns added after the first release: (table, column, type). init() adds any that are missing.
MIGRATIONS = (("tokens", "owner_email", "TEXT"), ("machines", "owner_email", "TEXT"),
              # many organisations per hub: people, tokens, machines and admin actions belong to one
              ("accounts", "org_id", "TEXT"), ("tokens", "org_id", "TEXT"), ("machines", "org_id", "TEXT"), ("admin_log", "org_id", "TEXT"))

_PG_GUARD = """
CREATE OR REPLACE FUNCTION agentdrift_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'agentdrift: % is append-only', TG_TABLE_NAME; END $$;
"""


class StoreError(Exception):
    pass


class Cx:
    """A transaction: query helpers that return dict rows."""

    def __init__(self, conn: Any, cursor: Any, dialect: str):
        self.conn, self.cur, self.dialect = conn, cursor, dialect

    def _sql(self, sql: str) -> str:
        return sql.replace("%s", "?") if self.dialect == "sqlite" else sql

    def _run(self, sql: str, params: tuple | list) -> None:
        if self.dialect == "sqlite":
            self.cur.execute(self._sql(sql), tuple(params))
        else:
            # No parameters -> no %-interpolation, so a literal % (e.g. in a PL/pgSQL body) is left alone.
            self.cur.execute(sql, tuple(params) if params else None)

    def exec(self, sql: str, params: tuple | list = ()) -> None:
        self._run(sql, params)

    def q(self, sql: str, params: tuple | list = ()) -> list[dict[str, Any]]:
        self._run(sql, params)
        return [dict(r) for r in self.cur.fetchall()]

    def one(self, sql: str, params: tuple | list = ()) -> dict[str, Any] | None:
        rows = self.q(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql: str, params: tuple | list = ()) -> Any:
        row = self.one(sql, params)
        return next(iter(row.values())) if row else None


class Store:
    def __init__(self, url: str):
        self.url = url
        if url.startswith(("postgres://", "postgresql://")):
            self.dialect = "postgres"
            self._driver = _pg_driver()
        else:
            self.dialect = "sqlite"
            path = url.removeprefix("sqlite:///").removeprefix("sqlite://")
            self._path = path
            if path != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._lock = threading.Lock()  # SQLite: one writer at a time

    # -- connections ------------------------------------------------------------------------
    def _connect(self) -> Any:
        if self.dialect == "sqlite":
            conn = sqlite3.connect(self._path, timeout=30, isolation_level=None, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            return conn
        name, module = self._driver
        if name == "psycopg":
            from psycopg.rows import dict_row

            return module.connect(self.url, row_factory=dict_row)
        import psycopg2.extras

        return module.connect(self.url, cursor_factory=psycopg2.extras.RealDictCursor)

    @contextmanager
    def tx(self, write: bool = False) -> Iterator[Cx]:
        if self.dialect == "sqlite":
            with self._lock if write else _nullcontext():
                conn = self._connect()
                try:
                    cur = conn.cursor()
                    cur.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    cx = Cx(conn, cur, "sqlite")
                    yield cx
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                finally:
                    conn.close()
            return
        conn = self._connect()
        try:
            cur = conn.cursor()
            yield Cx(conn, cur, "postgres")
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    # -- schema -----------------------------------------------------------------------------
    def init(self) -> None:
        serial = "BIGSERIAL PRIMARY KEY" if self.dialect == "postgres" else "INTEGER PRIMARY KEY AUTOINCREMENT"
        script = _COMMON + _EVENTS.format(serial=serial)
        with self.tx(write=True) as cx:
            for statement in [s.strip() for s in script.split(";") if s.strip()]:
                cx.exec(statement)
            if cx.one("SELECT hash FROM chain_head WHERE id = 1") is None:
                cx.exec("INSERT INTO chain_head (id, hash) VALUES (1, %s)", (GENESIS,))
            for table, column, kind in MIGRATIONS:
                if column not in self._columns(cx, table):
                    cx.exec(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
            cx.exec("UPDATE tokens SET role = 'auditor' WHERE role = 'viewer'")  # 0.1 "viewer" = read everything
            # A hub from the one-organisation release: its organisation becomes the first of many.
            old = cx.one("SELECT name, created_at, created_by FROM org WHERE id = 1")
            if old and not cx.one("SELECT id FROM orgs LIMIT 1"):
                cx.exec("INSERT INTO orgs (id, name, created_at, created_by) VALUES ('o-first', %s, %s, %s)", (old["name"], old["created_at"], old["created_by"]))
                for table in ("accounts", "tokens", "machines"):
                    cx.exec(f"UPDATE {table} SET org_id = 'o-first' WHERE org_id IS NULL")
            if self.dialect == "postgres":
                cx.exec(_PG_GUARD)
                for table in APPEND_ONLY:
                    cx.exec(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}")
                    cx.exec(f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
                            "FOR EACH ROW EXECUTE FUNCTION agentdrift_append_only()")
                    cx.exec(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
                    cx.exec(f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
                            "FOR EACH STATEMENT EXECUTE FUNCTION agentdrift_append_only()")
            else:
                for table in APPEND_ONLY:
                    for op in ("UPDATE", "DELETE"):
                        cx.exec(f"CREATE TRIGGER IF NOT EXISTS {table}_no_{op.lower()} BEFORE {op} ON {table} "
                                f"BEGIN SELECT RAISE(ABORT, 'agentdrift: {table} is append-only'); END")

    def _columns(self, cx: Cx, table: str) -> set[str]:
        if self.dialect == "sqlite":
            return {r["name"] for r in cx.q(f"PRAGMA table_info({table})")}
        return {r["column_name"] for r in cx.q(
            "SELECT column_name FROM information_schema.columns WHERE table_name = %s AND table_schema = current_schema()", (table,))}

    # -- hash chain -------------------------------------------------------------------------
    @staticmethod
    def event_payload(row: dict[str, Any]) -> str:
        keys = ("at", "window_from", "received_at", "machine_id", "scope", "surface_id", "change", "from_fp",
                "to_fp", "severity", "summary")
        return json.dumps({k: row.get(k) for k in keys}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    @staticmethod
    def chain(prev: str, payload: str) -> str:
        return hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()

    def append_event(self, cx: Cx, row: dict[str, Any]) -> int:
        """Insert one event, linked to the previous event's hash. Call inside a write transaction."""
        lock = " FOR UPDATE" if self.dialect == "postgres" else ""
        prev = cx.scalar(f"SELECT hash FROM chain_head WHERE id = 1{lock}") or GENESIS
        row = {**row, "prev_hash": prev}
        row["hash"] = self.chain(prev, self.event_payload(row))
        cols = ("at", "window_from", "received_at", "machine_id", "scope", "surface_id", "kind", "ecosystem", "label",
                "source", "repo", "change", "from_fp", "to_fp", "severity", "severity_rank", "summary", "findings",
                "prev_hash", "hash")
        new_id = cx.scalar(
            f"INSERT INTO events ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))}) RETURNING id",
            [row.get(c) for c in cols],
        )
        cx.exec("UPDATE chain_head SET hash = %s WHERE id = 1", (row["hash"],))
        return int(new_id)

    def verify(self) -> dict[str, Any]:
        """Recompute the event hash chain. Any edited, inserted or removed row breaks it."""
        with self.tx() as cx:
            rows = cx.q("SELECT * FROM events ORDER BY id")
            head = cx.scalar("SELECT hash FROM chain_head WHERE id = 1")
        prev = GENESIS
        for row in rows:
            if row["prev_hash"] != prev:
                return {"ok": False, "events": len(rows), "broken_at": row["id"], "reason": "link to the previous event does not match"}
            if self.chain(prev, self.event_payload(row)) != row["hash"]:
                return {"ok": False, "events": len(rows), "broken_at": row["id"], "reason": "event content was changed"}
            prev = row["hash"]
        if head != prev:
            return {"ok": False, "events": len(rows), "broken_at": None, "reason": "events were removed from the end of the chain"}
        return {"ok": True, "events": len(rows), "head": prev}


class _nullcontext:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *exc: Any) -> None:
        return None


def _pg_driver() -> tuple[str, Any]:
    try:
        import psycopg

        return "psycopg", psycopg
    except ImportError:
        pass
    try:
        import psycopg2

        return "psycopg2", psycopg2
    except ImportError as exc:
        raise StoreError("PostgreSQL needs a driver: pip install 'psycopg[binary]' (or psycopg2-binary)") from exc
