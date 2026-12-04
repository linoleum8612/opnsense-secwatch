"""Schema creation, PRAGMAs, generic helpers, settings KV, llm_usage rollup."""

import time

import pytest

from app import db

ALL_TABLES = {
    "windows", "incidents", "benign_suppression", "notif_cooldown",
    "settings", "audits", "llm_usage", "sessions",
}


def test_init_db_creates_all_tables(db_path):
    rows = db._fetchall(
        "SELECT name FROM sqlite_master WHERE type='table'", db_path=db_path
    )
    names = {r["name"] for r in rows}
    assert ALL_TABLES <= names


def test_init_db_idempotent(db_path):
    db.init_db(db_path)  # second time must not raise
    assert db._fetchall("SELECT * FROM incidents", db_path=db_path) == []


def test_incidents_src_ip_index(db_path):
    rows = db._fetchall(
        "SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name='incidents'",
        db_path=db_path,
    )
    idx = [r for r in rows if r["sql"] and "src_ip" in r["sql"]]
    assert idx, "expected an index on incidents(src_ip, created_at)"
    assert "created_at" in idx[0]["sql"]


def test_connection_pragmas(db_path):
    conn = db._connect(db_path)
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
    finally:
        conn.close()


def test_notif_cooldown_has_last_severity(db_path):
    db._execute(
        "INSERT INTO notif_cooldown (signature, last_sent_at, last_severity)"
        " VALUES (?, ?, ?)",
        ("sig", 1.0, "high"),
        db_path=db_path,
    )
    row = db._fetchone(
        "SELECT * FROM notif_cooldown WHERE signature=?", ("sig",), db_path=db_path
    )
    assert row["last_severity"] == "high"


async def test_execute_fetchall_fetchone(db_path):
    await db.execute(
        "INSERT INTO incidents (signature, src_ip, severity) VALUES (?, ?, ?)",
        ("sig1", "192.168.1.196", "high"),
        db_path=db_path,
    )
    rows = await db.fetchall(
        "SELECT * FROM incidents WHERE src_ip = ?", ("192.168.1.196",), db_path=db_path
    )
    assert isinstance(rows, list) and isinstance(rows[0], dict)
    assert rows[0]["severity"] == "high"
    assert rows[0]["created_at"] > 0
    row = await db.fetchone(
        "SELECT * FROM incidents WHERE signature = ?", ("sig1",), db_path=db_path
    )
    assert row["src_ip"] == "192.168.1.196"
    assert await db.fetchone(
        "SELECT * FROM incidents WHERE signature = ?", ("nope",), db_path=db_path
    ) is None


async def test_settings_roundtrip(db_path):
    assert await db.get_setting("missing", "fallback", db_path=db_path) == "fallback"
    await db.set_setting("thresholds", {"port_scan": 15, "flags": ["a", "b"]}, db_path=db_path)
    assert await db.get_setting("thresholds", db_path=db_path) == {
        "port_scan": 15, "flags": ["a", "b"],
    }
    # overwrite works (JSON-encoded)
    await db.set_setting("thresholds", 42, db_path=db_path)
    assert await db.get_setting("thresholds", db_path=db_path) == 42
    raw = await db.fetchone(
        "SELECT value_json FROM settings WHERE key='thresholds'", db_path=db_path
    )
    assert raw["value_json"] == "42"


async def test_llm_usage_record_and_rollup(db_path):
    now = time.time()
    # model A: two live calls
    await db.record_llm_usage("opnsense-fast", 100, 50, 1000.0, ts=now, db_path=db_path)
    await db.record_llm_usage("opnsense-fast", 200, 150, 3000.0, ts=now, db_path=db_path)
    # model A: one cache hit (excluded from tokens/sec average)
    await db.record_llm_usage("opnsense-fast", 0, 0, 0.0, cached=True, ts=now, db_path=db_path)
    # model B: one live call, before since_ts (excluded entirely)
    await db.record_llm_usage("opnsense-deep", 999, 999, 500.0, ts=now - 100, db_path=db_path)
    # model B: one live call in range
    await db.record_llm_usage("opnsense-deep", 10, 20, 2000.0, ts=now, db_path=db_path)

    rollup = await db.llm_usage_rollup(now - 10, db_path=db_path)
    fast = rollup["opnsense-fast"]
    assert fast["calls"] == 3
    assert fast["prompt_tokens"] == 300
    assert fast["completion_tokens"] == 200
    assert fast["avg_latency_ms"] == pytest.approx(4000.0 / 3)
    # per-call rates: 50/1s and 150/3s -> avg 50
    assert fast["avg_tokens_per_sec"] == pytest.approx(50.0)
    deep = rollup["opnsense-deep"]
    assert deep["calls"] == 1
    assert deep["completion_tokens"] == 20
    assert deep["avg_tokens_per_sec"] == pytest.approx(10.0)


async def test_llm_usage_rollup_empty(db_path):
    assert await db.llm_usage_rollup(0, db_path=db_path) == {}


def test_incidents_dedup_columns_defaults(db_path):
    db._execute(
        "INSERT INTO incidents (signature, severity, created_at)"
        " VALUES ('sig', 'high', 123.0)",
        db_path=db_path,
    )
    row = db._fetchone("SELECT hit_count, last_seen FROM incidents", db_path=db_path)
    assert row["hit_count"] == 1


def test_init_db_migrates_existing_incidents_table(tmp_path):
    """A pre-hit-count DB (no hit_count/last_seen) must be migrated by init_db."""
    path = str(tmp_path / "old.db")
    conn = db._connect(path)
    try:
        # exact original incidents table
        conn.execute(
            "CREATE TABLE incidents ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, window_id INTEGER,"
            " signature TEXT, src_ip TEXT, severity TEXT, category TEXT,"
            " confidence REAL, title TEXT, summary TEXT, fast_json TEXT,"
            " deep_json TEXT, deep_at REAL, discord_sent_at REAL,"
            " created_at REAL NOT NULL DEFAULT (unixepoch()))"
        )
        conn.execute(
            "INSERT INTO incidents (signature, severity, created_at)"
            " VALUES ('old-sig', 'high', 42.0)"
        )
        conn.commit()
    finally:
        conn.close()
    db.init_db(path)  # CREATE IF NOT EXISTS keeps the old table → ALTER path
    db.init_db(path)  # idempotent: second migration must not raise
    row = db._fetchone(
        "SELECT hit_count, last_seen FROM incidents WHERE signature='old-sig'",
        db_path=path,
    )
    assert row["hit_count"] == 1
    assert row["last_seen"] == 42.0  # backfilled from created_at


def test_init_db_migrates_pre_t10_session_columns(tmp_path):
    """Older windows/incidents tables gain a nullable session_id; the old
    rows keep NULL ("earlier data") and stay readable."""
    path = str(tmp_path / "old.db")
    conn = db._connect(path)
    try:
        conn.execute(
            "CREATE TABLE incidents ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, window_id INTEGER, signature TEXT,"
            " src_ip TEXT, severity TEXT, category TEXT, confidence REAL, title TEXT,"
            " summary TEXT, fast_json TEXT, deep_json TEXT, deep_at REAL,"
            " discord_sent_at REAL, created_at REAL NOT NULL DEFAULT (unixepoch()),"
            " hit_count INTEGER NOT NULL DEFAULT 1, last_seen REAL)"
        )
        conn.execute(
            "CREATE TABLE windows ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, start TEXT, end TEXT, mode TEXT,"
            " digest_json TEXT, flags_json TEXT, status TEXT)"
        )
        conn.execute("INSERT INTO incidents (signature, severity) VALUES ('old', 'high')")
        conn.execute("INSERT INTO windows (mode, status) VALUES ('window', 'quiet')")
        conn.commit()
    finally:
        conn.close()
    db.init_db(path)
    db.init_db(path)  # additive migration must be idempotent
    incident = db._fetchone("SELECT session_id FROM incidents", db_path=path)
    window = db._fetchone("SELECT session_id FROM windows", db_path=path)
    assert incident["session_id"] is None and window["session_id"] is None
    assert db._fetchall("SELECT * FROM sessions", db_path=path) == []


async def test_session_helpers_round_trip(db_path):
    first = await db.create_session(100.0, db_path=db_path)
    second = await db.create_session(200.0, db_path=db_path)
    assert second == first + 1
    latest = await db.latest_session(db_path=db_path)
    assert latest["id"] == second and latest["ended_at"] is None
    await db.close_session(first, 150.0, db_path=db_path)
    await db.close_session(first, 999.0, db_path=db_path)  # already closed: no-op
    row = db._fetchone("SELECT * FROM sessions WHERE id = ?", (first,), db_path=db_path)
    assert row["ended_at"] == 150.0
    closed = await db.close_open_sessions(300.0, db_path=db_path)
    assert closed == 1
    assert await db.close_open_sessions(400.0, db_path=db_path) == 0
    row = db._fetchone("SELECT * FROM sessions WHERE id = ?", (second,), db_path=db_path)
    assert row["ended_at"] == 300.0


def test_short_lived_connections(db_path):
    # helpers must not leak connections: many sequential calls stay writable
    for _ in range(20):
        db._execute(
            "INSERT INTO windows (mode, status) VALUES (?, ?)",
            ("window", "quiet"),
            db_path=db_path,
        )
    assert len(db._fetchall("SELECT * FROM windows", db_path=db_path)) == 20