"""A4 (§14 bounded storage): every prune rule, referenced-window protection,
idempotence, disabled rules and the 6-hourly background task."""

import logging
import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app import db
from app.config import Settings
from app.main import RETENTION_INTERVAL_SEC, create_app

NOW = time.time()
DAY = 86400.0


def iso(days_ago: float) -> str:
    return (datetime.fromtimestamp(NOW, UTC) - timedelta(days=days_ago)).isoformat()


async def add_window(db_path, days_ago, status="evaluated"):
    return await db.execute(
        "INSERT INTO windows (start, end, mode, digest_json, flags_json, status)"
        " VALUES (?, ?, 'window', '{}', '[]', ?)",
        (iso(days_ago), iso(days_ago - 0.001), status), db_path=db_path,
    )


async def add_incident(db_path, days_ago, window_id=None):
    return await db.execute(
        "INSERT INTO incidents (window_id, signature, src_ip, severity, title, summary,"
        " created_at, last_seen) VALUES (?, 'sig', '10.0.0.1', 'high', 't', 's', ?, ?)",
        (window_id, NOW - days_ago * DAY, NOW - days_ago * DAY), db_path=db_path,
    )


async def add_audit(db_path, days_ago):
    return await db.execute(
        "INSERT INTO audits (created_at, snapshot_json, findings_json, review_json)"
        " VALUES (?, '{}', '[]', '{}')",
        (NOW - days_ago * DAY,), db_path=db_path,
    )


async def ids(db_path, table):
    rows = await db.fetchall(f"SELECT id FROM {table} ORDER BY id", db_path=db_path)
    return [r["id"] for r in rows]


# ---- defaults ----

def test_retention_defaults():
    fields = Settings.model_fields
    assert fields["retention_quiet_windows_days"].default == 1
    assert fields["retention_windows_days"].default == 7
    assert fields["retention_llm_usage_days"].default == 30
    assert fields["retention_incidents_days"].default == 90
    assert fields["keep_audits"].default == 50
    assert RETENTION_INTERVAL_SEC == 6 * 3600


# ---- rules ----

async def test_quiet_windows_older_than_a_day(db_path):
    old_quiet = await add_window(db_path, 2, "quiet")
    fresh_quiet = await add_window(db_path, 0.5, "quiet")
    old_evaluated = await add_window(db_path, 2, "evaluated")  # 7-day rule, not 1-day
    counts = await db.prune(db_path, NOW)
    assert counts["quiet_windows"] == 1
    assert await ids(db_path, "windows") == [fresh_quiet, old_evaluated]
    assert old_quiet not in await ids(db_path, "windows")


async def test_unreferenced_windows_older_than_seven_days(db_path):
    old = await add_window(db_path, 8)
    fresh = await add_window(db_path, 6)
    counts = await db.prune(db_path, NOW)
    assert counts["windows"] == 1
    assert await ids(db_path, "windows") == [fresh]
    assert old not in await ids(db_path, "windows")


async def test_window_referenced_by_retained_incident_is_kept(db_path):
    kept_window = await add_window(db_path, 30)
    await add_incident(db_path, 30, kept_window)
    loose_window = await add_window(db_path, 30)
    counts = await db.prune(db_path, NOW)
    assert counts["windows"] == 1 and counts["incidents"] == 0
    assert await ids(db_path, "windows") == [kept_window]
    assert loose_window not in await ids(db_path, "windows")


async def test_referenced_quiet_window_is_kept_too(db_path):
    """A quiet window can be referenced when ALWAYS_EVALUATE produced an
    incident; its digest is still needed by deep dives."""
    window_id = await add_window(db_path, 3, "quiet")
    await add_incident(db_path, 3, window_id)
    counts = await db.prune(db_path, NOW)
    assert counts["quiet_windows"] == 0
    assert await ids(db_path, "windows") == [window_id]


async def test_expired_incident_frees_its_old_window_in_the_same_pass(db_path):
    window_id = await add_window(db_path, 120)
    incident_id = await add_incident(db_path, 120, window_id)
    recent_window = await add_window(db_path, 1)
    recent_incident = await add_incident(db_path, 1, recent_window)
    counts = await db.prune(db_path, NOW)
    assert counts["incidents"] == 1 and counts["windows"] == 1
    assert await ids(db_path, "incidents") == [recent_incident]
    assert await ids(db_path, "windows") == [recent_window]
    assert incident_id not in await ids(db_path, "incidents")


async def test_llm_usage_older_than_thirty_days(db_path):
    await db.record_llm_usage("opnsense-fast", 10, 5, 1.0, ts=NOW - 31 * DAY, db_path=db_path)
    keep = await db.record_llm_usage(
        "opnsense-fast", 10, 5, 1.0, ts=NOW - 29 * DAY, db_path=db_path
    )
    counts = await db.prune(db_path, NOW)
    assert counts["llm_usage"] == 1
    assert await ids(db_path, "llm_usage") == [keep]


async def test_audits_beyond_the_newest_fifty(db_path):
    audit_ids = [await add_audit(db_path, 60 - i) for i in range(55)]
    counts = await db.prune(db_path, NOW)
    assert counts["audits"] == 5
    assert await ids(db_path, "audits") == audit_ids[5:]   # newest 50 kept


async def test_keep_audits_is_configurable(db_path):
    audit_ids = [await add_audit(db_path, 10 - i) for i in range(5)]
    counts = await db.prune(db_path, NOW, keep_audits=2)
    assert counts["audits"] == 3
    assert await ids(db_path, "audits") == audit_ids[3:]


async def test_suppression_and_cooldown_rows_older_than_seven_days(db_path):
    for signature, age in (("old", 8), ("fresh", 6)):
        await db.execute(
            "INSERT INTO benign_suppression (signature, last_eval_at, last_count)"
            " VALUES (?, ?, 5)", (signature, NOW - age * DAY), db_path=db_path,
        )
        await db.execute(
            "INSERT INTO notif_cooldown (signature, last_sent_at, last_severity)"
            " VALUES (?, ?, 'high')", (signature, NOW - age * DAY), db_path=db_path,
        )
    counts = await db.prune(db_path, NOW)
    assert counts["benign_suppression"] == 1 and counts["notif_cooldown"] == 1
    rows = await db.fetchall("SELECT signature FROM benign_suppression", db_path=db_path)
    assert [r["signature"] for r in rows] == ["fresh"]
    rows = await db.fetchall("SELECT signature FROM notif_cooldown", db_path=db_path)
    assert [r["signature"] for r in rows] == ["fresh"]


async def test_unparseable_window_timestamps_are_never_deleted(db_path):
    junk = await db.execute(
        "INSERT INTO windows (start, end, mode, digest_json, flags_json, status)"
        " VALUES ('not-a-date', NULL, 'window', '{}', '[]', 'quiet')", db_path=db_path,
    )
    await db.prune(db_path, NOW)
    assert junk in await ids(db_path, "windows")


# ---- idempotence & disabled rules ----

async def test_prune_is_idempotent(db_path):
    await add_window(db_path, 30, "quiet")
    await add_window(db_path, 30)
    await add_incident(db_path, 200)
    await add_audit(db_path, 1)
    await db.record_llm_usage("m", 1, 1, 1.0, ts=NOW - 100 * DAY, db_path=db_path)
    first = await db.prune(db_path, NOW)
    assert sum(first.values()) > 0
    second = await db.prune(db_path, NOW)
    assert all(value == 0 for value in second.values()), second


@pytest.mark.parametrize("disabled", [0, -1])
async def test_disabled_rules_delete_nothing(db_path, disabled):
    window_id = await add_window(db_path, 400, "quiet")
    incident_id = await add_incident(db_path, 400)
    audit_id = await add_audit(db_path, 400)
    usage_id = await db.record_llm_usage(
        "m", 1, 1, 1.0, ts=NOW - 400 * DAY, db_path=db_path
    )
    await db.execute(
        "INSERT INTO benign_suppression (signature, last_eval_at, last_count)"
        " VALUES ('s', ?, 1)", (NOW - 400 * DAY,), db_path=db_path,
    )
    counts = await db.prune(
        db_path, NOW,
        quiet_windows_days=disabled, windows_days=disabled,
        llm_usage_days=disabled, incidents_days=disabled, keep_audits=disabled,
    )
    assert all(value == 0 for value in counts.values())
    assert await ids(db_path, "windows") == [window_id]
    assert await ids(db_path, "incidents") == [incident_id]
    assert await ids(db_path, "audits") == [audit_id]
    assert await ids(db_path, "llm_usage") == [usage_id]
    rows = await db.fetchall("SELECT signature FROM benign_suppression", db_path=db_path)
    assert len(rows) == 1


async def test_prune_defaults_to_now(db_path):
    await db.record_llm_usage(
        "m", 1, 1, 1.0, ts=time.time() - 40 * DAY, db_path=db_path
    )
    counts = await db.prune(db_path)
    assert counts["llm_usage"] == 1


# ---- background task wiring ----

@pytest.fixture
def make_app(make_settings, db_path):
    def _make(start_background=True, **settings_kw):
        return create_app(
            make_settings(db_path=db_path, **settings_kw),
            start_background=start_background,
        )

    return _make


def test_retention_runs_at_startup_and_stops_on_shutdown(make_app, db_path, caplog):
    import asyncio

    async def seed():
        await add_window(db_path, 30, "quiet")

    asyncio.run(seed())
    app = make_app(start_background=True, opnsense_api_key="", opnsense_api_secret="")
    ctx = app.state.ctx
    with TestClient(app) as client, caplog.at_level(logging.INFO):
        assert ctx.retention_task is not None and not ctx.retention_task.done()
        deadline = time.time() + 5
        while time.time() < deadline:
            if not asyncio.run(db.fetchall("SELECT id FROM windows", db_path=db_path)):
                break
            time.sleep(0.05)
        assert asyncio.run(db.fetchall("SELECT id FROM windows", db_path=db_path)) == []
        assert client.get("/healthz").status_code == 200
    assert ctx.retention_task is None                 # cancelled on shutdown
    assert "retention pruned" in caplog.text
    assert "quiet_windows=1" in caplog.text


def test_retention_not_started_without_background(make_app, db_path):
    app = make_app(start_background=False)
    with TestClient(app):
        assert app.state.ctx.retention_task is None
    assert app.state.ctx.retention_task is None


def test_retention_failure_does_not_kill_the_loop(make_app, monkeypatch, caplog):
    app = make_app(start_background=True, opnsense_api_key="", opnsense_api_secret="")
    ctx = app.state.ctx
    calls = []

    async def broken_prune(*args, **kwargs):
        calls.append(1)
        raise RuntimeError("database is locked")

    monkeypatch.setattr(db, "prune", broken_prune)
    with TestClient(app), caplog.at_level(logging.ERROR):
        deadline = time.time() + 5
        while time.time() < deadline and not calls:
            time.sleep(0.05)
        assert calls
        assert ctx.retention_task is not None and not ctx.retention_task.done()
    assert "retention failed (RuntimeError)" in caplog.text
    assert "database is locked" not in caplog.text