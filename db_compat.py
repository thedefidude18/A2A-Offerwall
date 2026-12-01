"""Database compatibility layer for SQLite (local) and Supabase Postgres."""
from __future__ import annotations

import os
import re
import sqlite3
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

try:
    import psycopg
except ImportError:  # pragma: no cover - optional until requirements are installed
    psycopg = None


DB_INTEGRITY_ERROR = (sqlite3.IntegrityError, psycopg.IntegrityError) if psycopg else (sqlite3.IntegrityError,)
_ENV_LOADED = False


def _load_dotenv():
    global _ENV_LOADED
    if _ENV_LOADED:
        return
    _ENV_LOADED = True
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def database_url() -> str:
    _load_dotenv()
    for key in ("DATABASE_URL", "POSTGRES_URL", "SUPABASE_DB_URL"):
        value = os.environ.get(key, "").strip()
        if value:
            return value
    return ""


def is_postgres() -> bool:
    url = database_url().lower()
    return url.startswith("postgres://") or url.startswith("postgresql://")


def _normalize_postgres_url(url: str) -> str:
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    host = (parsed.hostname or "").lower()
    if "sslmode" not in query and host not in ("localhost", "127.0.0.1", "::1"):
        query["sslmode"] = "require"
    return urlunparse(parsed._replace(query=urlencode(query)))


class CompatRow(dict):
    """Row supporting both mapping ('col') and positional (0) access."""

    def __init__(self, columns: list[str], values: tuple):
        super().__init__(zip(columns, values))
        self._values = tuple(values)

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


def _compat_row_factory(cursor):
    columns = [desc[0] for desc in (cursor.description or ())]

    def make_row(values):
        return CompatRow(columns, values)

    return make_row


def _replace_qmarks(sql: str) -> str:
    out: list[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == "?" and not in_single:
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _split_sql_statements(script: str) -> list[str]:
    statements: list[str] = []
    buf: list[str] = []
    in_single = False
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if ch == "'":
            buf.append(ch)
            if in_single and i + 1 < n and script[i + 1] == "'":
                buf.append("'")
                i += 2
                continue
            in_single = not in_single
        elif ch == ";" and not in_single:
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf.clear()
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


def _translate_sql(sql: str) -> str:
    stripped = sql.strip()
    upper = stripped.upper()
    if upper == "BEGIN IMMEDIATE":
        return "BEGIN"
    translated = _replace_qmarks(sql)
    if re.match(r"^\s*INSERT\s+OR\s+IGNORE\s+INTO\b", translated, re.IGNORECASE):
        translated = re.sub(
            r"^\s*INSERT\s+OR\s+IGNORE\s+INTO\b",
            "INSERT INTO",
            translated,
            count=1,
            flags=re.IGNORECASE,
        )
        translated = translated.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
    return translated


class PostgresCompatConnection:
    """Thin wrapper around psycopg.Connection matching sqlite3 usage in this app."""

    is_postgres = True

    def __init__(self, conn):
        self._conn = conn
        self._in_tx = False

    @property
    def in_transaction(self) -> bool:
        return self._in_tx

    def execute(self, sql: str, params=()):
        upper = sql.strip().upper()
        if upper in ("BEGIN", "BEGIN IMMEDIATE"):
            self._conn.autocommit = False
            self._in_tx = True
            return self._conn.cursor()
        if upper == "COMMIT":
            if self._in_tx:
                self._conn.commit()
                self._in_tx = False
            self._conn.autocommit = True
            return self._conn.cursor()
        if upper == "ROLLBACK":
            if self._in_tx:
                self._conn.rollback()
                self._in_tx = False
            self._conn.autocommit = True
            return self._conn.cursor()
        pg_sql = _translate_sql(sql)
        return self._conn.execute(pg_sql, tuple(params) if params is not None else ())

    def executescript(self, script: str):
        for stmt in _split_sql_statements(script):
            pg_stmt = re.sub(r"\bBLOB\b", "BYTEA", stmt)
            self._conn.execute(pg_stmt)

    def close(self):
        self._conn.close()


def connect_db(sqlite_path: Path):
    url = database_url()
    if url:
        if psycopg is None:
            raise RuntimeError("psycopg[binary] is required when DATABASE_URL or POSTGRES_URL is set")
        conn = psycopg.connect(
            _normalize_postgres_url(url),
            autocommit=True,
            row_factory=_compat_row_factory,
            prepare_threshold=None,  # Safe for Supabase Transaction Pooler (PgBouncer)
        )
        return PostgresCompatConnection(conn)

    sqlite_path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(sqlite_path, timeout=15, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA journal_mode=WAL")
    return db


def table_columns(db, table: str) -> set[str]:
    if getattr(db, "is_postgres", False):
        rows = db.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = ?",
            (table,),
        ).fetchall()
        return {row[0] for row in rows}
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})")}


def enable_rls_on_public_tables(db):
    """Ensure all tables in public have RLS enabled when running on Supabase Postgres."""
    if not getattr(db, "is_postgres", False):
        return
    rows = db.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
    ).fetchall()
    for row in rows:
        table = row[0]
        if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", table):
            db.execute(f'ALTER TABLE public."{table}" ENABLE ROW LEVEL SECURITY')
