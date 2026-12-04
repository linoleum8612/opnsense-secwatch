"""SQLite schema (ARCHITECTURE §7) and generic helpers — no business logic.

stdlib ``sqlite3`` only. Every call opens a short-lived connection (WAL +
busy_timeout) and closes it; async wrappers run the blocking work via
``asyncio.to_thread`` so no connection is ever shared across threads.

Timestamps (``created_at``, ``ts``, ``*_at``) are unix epoch seconds (REAL).
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from pathlib import Path

from app.config import get_settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at REAL NOT NULL,
    ended_at   REAL
);

CREATE TABLE IF NOT EXISTS windows (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    start       TEXT,
    end         TEXT,
    mode        TEXT,
    digest_json TEXT,
    flags_json  TEXT,
    status      TEXT CHECK (status IN ('quiet', 'evaluated', 'skipped_budget')),
    session_id  INTEGER
);

CREATE TABLE IF NOT EXISTS incidents (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    window_id       INTEGER,
    signature       TEXT,
    src_ip          TEXT,
    severity        TEXT,
    category        TEXT,
    confidence      REAL,
    title           TEXT,
    summary         TEXT,
    fast_json       TEXT,
    deep_json       TEXT,
    deep_at         REAL,
    discord_sent_at REAL,
    created_at      REAL NOT NULL DEFAULT (unixepoch()),
    hit_count       INTEGER NOT NULL DEFAULT 1,
    last_seen       REAL,
    session_id      INTEGER
);
CREATE TABLE IF NOT EXISTS benign_suppression (
    signature    TEXT PRIMARY KEY,
    last_eval_at REAL,
    last_count   INTEGER
);

CREATE TABLE IF NOT EXISTS notif_cooldown (
    signature     TEXT PRIMARY KEY,
    last_sent_at  REAL,
    last_severity TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT
);

CREATE TABLE IF NOT EXISTS audits (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at    REAL NOT NULL DEFAULT (unixepoch()),
    snapshot_json TEXT,
    findings_json TEXT,
    review_json   TEXT,
    firmware_json TEXT,
    diff_from_id  INTEGER,
    diff_text     TEXT,
    flat_json     TEXT,
    kind          TEXT NOT NULL DEFAULT 'full'
);

CREATE TABLE IF NOT EXISTS llm_usage (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                REAL NOT NULL,
    model             TEXT,
    prompt_tokens     INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    latency_ms        REAL NOT NULL DEFAULT 0,
    cached            INTEGER NOT NULL DEFAULT 0,
    ok                INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS rule_hits (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    window_id  INTEGER,
    ts         REAL NOT NULL,
    rid        TEXT NOT NULL,
    action     TEXT NOT NULL,
    interface  TEXT NOT NULL,
    label      TEXT NOT NULL DEFAULT '',
    count      INTEGER NOT NULL DEFAULT 0,
    src_json   TEXT NOT NULL DEFAULT '{}',
    ports_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS rule_sources (
    rid        TEXT NOT NULL,
    src        TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    hits       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (rid, src)
);

CREATE TABLE IF NOT EXISTS hosts (
    ip                TEXT PRIMARY KEY,
    mac               TEXT NOT NULL DEFAULT '',
    vendor            TEXT NOT NULL DEFAULT '',
    hostname          TEXT NOT NULL DEFAULT '',
    zone              TEXT NOT NULL DEFAULT '',
    first_seen        REAL NOT NULL,
    last_seen         REAL NOT NULL,
    first_source      TEXT NOT NULL,
    seen_windows      INTEGER NOT NULL DEFAULT 1,
    learning_until    REAL NOT NULL,
    seeded            INTEGER NOT NULL DEFAULT 0,
    announced         INTEGER NOT NULL DEFAULT 0,
    mac_history       TEXT NOT NULL DEFAULT '[]',
    announce_attempts INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS host_profile (
    ip         TEXT NOT NULL,
    kind       TEXT NOT NULL,
    key        TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    hits       INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (ip, kind, key)
);

CREATE TABLE IF NOT EXISTS host_samples (
    ip           TEXT PRIMARY KEY,
    samples_json TEXT NOT NULL DEFAULT '[]'
);
"""


def _resolve(db_path: str | None) -> str:
    return db_path if db_path is not None else get_settings().db_path


def _connect(db_path: str | None) -> sqlite3.Connection:
    path = Path(_resolve(db_path))
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db(path: str) -> None:
    """Create ALL tables/indexes (idempotent) and migrate existing DBs."""
    conn = _connect(path)
    try:
        conn.executescript(SCHEMA)
        # CREATE TABLE IF NOT EXISTS leaves an old incidents table untouched;
        # add columns introduced after the first schema (dedup, ARCHITECTURE §7).
        columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(incidents)")
        }
        if "hit_count" not in columns:
            conn.execute(
                "ALTER TABLE incidents ADD COLUMN hit_count INTEGER NOT NULL DEFAULT 1"
            )
        if "last_seen" not in columns:
            conn.execute("ALTER TABLE incidents ADD COLUMN last_seen REAL")
            conn.execute(
                "UPDATE incidents SET last_seen = created_at WHERE last_seen IS NULL"
            )
        # Sessions: additive column on both event tables. Existing rows
        # keep NULL and are shown as "earlier data" — never back-stamped.
        for table in ("incidents", "windows"):
            cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            if "session_id" not in cols:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN session_id INTEGER")
        # Audits: additive columns. Old audits keep flat_json NULL
        # ("no baseline" for change audits) and kind defaults to 'full'.
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(audits)")}
        if "flat_json" not in cols:
            conn.execute("ALTER TABLE audits ADD COLUMN flat_json TEXT")
        if "kind" not in cols:
            conn.execute(
                "ALTER TABLE audits ADD COLUMN kind TEXT NOT NULL DEFAULT 'full'"
            )
        # Hosts: additive columns if an older hosts table existed.
        host_cols = {row["name"] for row in conn.execute("PRAGMA table_info(hosts)")}
        if "mac_history" not in host_cols:
            conn.execute(
                "ALTER TABLE hosts ADD COLUMN mac_history TEXT NOT NULL DEFAULT '[]'"
            )
        if "announce_attempts" not in host_cols:
            conn.execute(
                "ALTER TABLE hosts ADD COLUMN announce_attempts INTEGER NOT NULL DEFAULT 0"
            )
        # Incidents indexes AFTER the migration: on a legacy DB the columns
        # only exist once the ALTERs above have run.
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_incidents_src_created"
            " ON incidents (src_ip, created_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_incidents_session"
            " ON incidents (session_id, created_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rule_hits_rid_ts"
            " ON rule_hits (rid, ts)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rule_sources_rid_last"
            " ON rule_sources (rid, last_seen)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_hosts_last_seen"
            " ON hosts (last_seen)"
        )
        conn.commit()
    finally:
        conn.close()


# ---- sync internals (one short-lived connection per call) ----

def _execute(sql: str, params=(), db_path: str | None = None) -> int:
    conn = _connect(db_path)
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def _execute_rowcount(sql: str, params=(), db_path: str | None = None) -> int:
    conn = _connect(db_path)
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def _fetchall(sql: str, params=(), db_path: str | None = None) -> list[dict]:
    conn = _connect(db_path)
    try:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def _fetchone(sql: str, params=(), db_path: str | None = None) -> dict | None:
    conn = _connect(db_path)
    try:
        row = conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


# ---- public async helpers ----

async def execute(sql: str, params=(), *, db_path: str | None = None) -> int:
    return await asyncio.to_thread(_execute, sql, params, db_path)


async def execute_rowcount(sql: str, params=(), *, db_path: str | None = None) -> int:
    return await asyncio.to_thread(_execute_rowcount, sql, params, db_path)


async def fetchall(sql: str, params=(), *, db_path: str | None = None) -> list[dict]:
    return await asyncio.to_thread(_fetchall, sql, params, db_path)


async def fetchone(sql: str, params=(), *, db_path: str | None = None) -> dict | None:
    return await asyncio.to_thread(_fetchone, sql, params, db_path)


async def get_setting(key: str, default=None, *, db_path: str | None = None):
    row = await fetchone(
        "SELECT value_json FROM settings WHERE key = ?", (key,), db_path=db_path
    )
    if row is None:
        return default
    return json.loads(row["value_json"])


async def set_setting(key: str, value, *, db_path: str | None = None) -> None:
    await execute(
        "INSERT INTO settings (key, value_json) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
        (key, json.dumps(value)),
        db_path=db_path,
    )


# ---- monitoring sessions (one monitor run = one session row) ----

async def create_session(started_at: float | None = None, *, db_path: str | None = None) -> int:
    return await execute(
        "INSERT INTO sessions (started_at) VALUES (?)",
        (started_at if started_at is not None else time.time(),),
        db_path=db_path,
    )


async def close_session(session_id: int, ended_at: float | None = None,
                        *, db_path: str | None = None) -> None:
    await execute(
        "UPDATE sessions SET ended_at = ? WHERE id = ? AND ended_at IS NULL",
        (ended_at if ended_at is not None else time.time(), session_id),
        db_path=db_path,
    )


def _close_open_sessions(db_path: str, ended_at: float) -> int:
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            "UPDATE sessions SET ended_at = ? WHERE ended_at IS NULL", (ended_at,)
        )
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


async def close_open_sessions(ended_at: float, *, db_path: str | None = None) -> int:
    """A container restart must not leave an open session dangling; close any
    orphan at startup (ended_at = last known activity or startup time)."""
    return await asyncio.to_thread(_close_open_sessions, _resolve(db_path), ended_at)


async def latest_session(*, db_path: str | None = None) -> dict | None:
    """The most recent session row (the current one while running)."""
    return await fetchone(
        "SELECT * FROM sessions ORDER BY id DESC LIMIT 1", db_path=db_path
    )


async def record_llm_usage(
    model: str,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    latency_ms: float = 0.0,
    cached: bool = False,
    ok: bool = True,
    ts: float | None = None,
    *,
    db_path: str | None = None,
) -> int:
    return await execute(
        "INSERT INTO llm_usage (ts, model, prompt_tokens, completion_tokens,"
        " latency_ms, cached, ok) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            ts if ts is not None else time.time(),
            model,
            prompt_tokens,
            completion_tokens,
            latency_ms,
            int(cached),
            int(ok),
        ),
        db_path=db_path,
    )


DAY_SEC = 86400.0

# Windows referenced by a retained incident are never pruned: a deep dive
# re-reads that window's digest (§14).
_REFERENCED_WINDOWS = "SELECT window_id FROM incidents WHERE window_id IS NOT NULL"
# `end`/`start` are ISO strings; julianday() parses them (NULL for junk, and a
# NULL comparison never deletes — an unparseable row is kept, not guessed at).
_WINDOW_AGE = "COALESCE(julianday(end), julianday(start)) < julianday(?, 'unixepoch')"


def _prune(
    db_path: str,
    now: float,
    *,
    quiet_windows_days: int = 1,
    windows_days: int = 7,
    llm_usage_days: int = 30,
    incidents_days: int = 90,
    hosts_days: int = 90,
    keep_audits: int = 50,
) -> dict[str, int]:
    """Retention (§14). One transaction, idempotent, returns rows deleted per
    rule. A limit of 0 or less disables that rule."""
    counts = {
        "incidents": 0, "quiet_windows": 0, "windows": 0, "llm_usage": 0,
        "audits": 0, "benign_suppression": 0, "notif_cooldown": 0, "sessions": 0,
        "rule_hits": 0, "rule_sources": 0, "hosts": 0,
    }
    conn = _connect(db_path)
    try:
        with conn:
            if incidents_days > 0:
                incidents_cutoff = now - incidents_days * DAY_SEC
                counts["incidents"] = conn.execute(
                    "DELETE FROM incidents WHERE created_at < ?",
                    (incidents_cutoff,),
                ).rowcount
                counts["rule_sources"] = conn.execute(
                    "DELETE FROM rule_sources WHERE last_seen < ?",
                    (incidents_cutoff,),
                ).rowcount
            if quiet_windows_days > 0:
                counts["quiet_windows"] = conn.execute(
                    f"DELETE FROM windows WHERE status = 'quiet' AND {_WINDOW_AGE}"
                    f" AND id NOT IN ({_REFERENCED_WINDOWS})",
                    (now - quiet_windows_days * DAY_SEC,),
                ).rowcount
            if windows_days > 0:
                cutoff = now - windows_days * DAY_SEC
                # AFTER the incident rule: windows freed by an expired incident
                # are collected in the same pass.
                counts["windows"] = conn.execute(
                    f"DELETE FROM windows WHERE {_WINDOW_AGE}"
                    f" AND id NOT IN ({_REFERENCED_WINDOWS})",
                    (cutoff,),
                ).rowcount
                counts["benign_suppression"] = conn.execute(
                    "DELETE FROM benign_suppression WHERE last_eval_at < ?", (cutoff,)
                ).rowcount
                counts["notif_cooldown"] = conn.execute(
                    "DELETE FROM notif_cooldown WHERE last_sent_at < ?", (cutoff,)
                ).rowcount
                counts["rule_hits"] = conn.execute(
                    "DELETE FROM rule_hits WHERE ts < ?", (cutoff,)
                ).rowcount
            if llm_usage_days > 0:
                counts["llm_usage"] = conn.execute(
                    "DELETE FROM llm_usage WHERE ts < ?",
                    (now - llm_usage_days * DAY_SEC,),
                ).rowcount
            if hosts_days > 0:
                counts["hosts"] = conn.execute(
                    "DELETE FROM hosts WHERE last_seen < ?",
                    (now - hosts_days * DAY_SEC,),
                ).rowcount
                # Behaviour profile/samples of pruned (or cap-evicted) hosts.
                conn.execute(
                    "DELETE FROM host_profile WHERE ip NOT IN (SELECT ip FROM hosts)"
                )
                conn.execute(
                    "DELETE FROM host_samples WHERE ip NOT IN (SELECT ip FROM hosts)"
                )
            if keep_audits > 0:
                counts["audits"] = conn.execute(
                    "DELETE FROM audits WHERE id NOT IN ("
                    " SELECT id FROM audits ORDER BY created_at DESC, id DESC LIMIT ?)",
                    (keep_audits,),
                ).rowcount
            # AFTER the incident/window rules: closed sessions that no longer
            # own any incident or window are collected in the same pass.
            counts["sessions"] = conn.execute(
                "DELETE FROM sessions WHERE ended_at IS NOT NULL"
                " AND id NOT IN (SELECT session_id FROM incidents"
                "                WHERE session_id IS NOT NULL)"
                " AND id NOT IN (SELECT session_id FROM windows"
                "                WHERE session_id IS NOT NULL)"
                " AND id NOT IN (SELECT session_id FROM rule_hits"
                "                WHERE session_id IS NOT NULL)"
            ).rowcount
    finally:
        conn.close()
    return counts


async def prune(db_path: str, now: float | None = None, **limits) -> dict[str, int]:
    return await asyncio.to_thread(
        _prune, db_path, time.time() if now is None else now, **limits
    )


async def llm_usage_rollup(since_ts: float, *, db_path: str | None = None) -> dict:
    """Per-model {calls, prompt_tokens, completion_tokens, avg_latency_ms,
    avg_tokens_per_sec}. Tokens/sec is measured locally per live call
    (completion_tokens / latency); cached calls (latency ~0) are excluded."""
    rows = await fetchall(
        "SELECT model,"
        " COUNT(*) AS calls,"
        " SUM(prompt_tokens) AS prompt_tokens,"
        " SUM(completion_tokens) AS completion_tokens,"
        " AVG(latency_ms) AS avg_latency_ms,"
        " AVG(CASE WHEN cached = 0 AND latency_ms > 0"
        "     THEN completion_tokens * 1000.0 / latency_ms END) AS avg_tokens_per_sec"
        " FROM llm_usage WHERE ts >= ? GROUP BY model",
        (since_ts,),
        db_path=db_path,
    )
    return {row["model"]: {k: v for k, v in row.items() if k != "model"} for row in rows}