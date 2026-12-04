"""Manual monitoring sessions. Fully offline: TestClient +
temp DB + injected monitor sources / MockRegistry. Covers autostart-off boot,
start/stop routes and idempotency, 409 blockers, settings-change semantics,
session lifecycle rows, cursor re-priming, stamping, session-scoped dedup,
listing defaults/overrides and session retention."""

import asyncio
import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app import db
from app.condenser import Condenser, RollingBaseline, gatekeeper
from app.lemonade import LemonadeClient, MockRegistry
from app.main import create_app
from app.pipeline import Pipeline

LAN_SRC = "192.168.1.50"
FAST = {
    "severity": "medium", "category": "port_scan", "confidence": 0.9,
    "escalate_to_deep": False, "title": "LAN port scan", "summary": "scan",
}


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(start_background=False, **settings_kw):
        return create_app(
            make_settings(db_path=db_path, **settings_kw),
            start_background=start_background,
        )

    return _make


def attach_sources(ctx, zone_map, make_event):
    async def source():
        return [make_event(src=LAN_SRC)]  # single quiet LAN block per poll

    async def context():
        return zone_map

    ctx.monitor_source = source
    ctx.monitor_context_source = context


def wait_for(predicate, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def fetch(db_path, sql, params=()):
    return asyncio.run(db.fetchall(sql, params, db_path=db_path))


def run(coro):
    return asyncio.run(coro)


class FakeOpn:
    def __init__(self, batches):
        self.batches = list(batches)
        self.cursors = []
        self.last_fetch_gap = False

    async def firewall_log_since(self, last_digest, limit=None):
        self.cursors.append(last_digest)
        return self.batches.pop(0) if self.batches else []

    async def aclose(self):
        pass


def scan_digest(settings, zone_map, make_event, src=LAN_SRC, n_ports=20):
    condenser = Condenser(settings, zone_map)
    condenser.ingest([
        make_event(src=src, dst="10.10.50.10", proto="tcp", dport=1000 + i)
        for i in range(n_ports)
    ])
    baseline = RollingBaseline(30, 10)
    start = datetime(2026, 12, 1, 9, 0, 0)
    digest = condenser.close_window(start, start + timedelta(seconds=60), baseline, "window")
    return digest, gatekeeper(digest, settings, zone_map, baseline)


# ---- boot stopped / autostart ----

def test_boot_stopped_by_default(make_app, db_path):
    app = make_app()  # credentials present, autostart unset
    with TestClient(app) as client:
        body = client.get("/healthz").json()
        assert body["status"] == "ok"          # stopped is healthy
        monitor = body["monitor"]
        assert monitor["running"] is False
        assert monitor["state"] == "stopped"
        assert monitor["disabled_reason"] is None  # stopped ≠ cannot start
        assert monitor["session_id"] is None
    assert app.state.ctx.monitor_task is None
    assert fetch(db_path, "SELECT * FROM sessions") == []


def test_autostart_true_creates_and_closes_session(make_app, db_path, zone_map, make_event):
    app = make_app(start_background=True, autostart=True,
                   poll_sec=3600, window_sec=3600)
    attach_sources(app.state.ctx, zone_map, make_event)
    with TestClient(app) as client:
        assert wait_for(lambda: app.state.ctx.source_state["primed"])
        status = client.get("/api/monitor").json()
        assert status["state"] == "running" and status["session_id"] is not None
        rows = fetch(db_path, "SELECT * FROM sessions")
        assert len(rows) == 1 and rows[0]["ended_at"] is None
        assert status["session_id"] == rows[0]["id"]
    # lifespan shutdown closes the session
    rows = fetch(db_path, "SELECT * FROM sessions")
    assert rows[0]["ended_at"] is not None


# ---- start/stop routes ----

def test_start_stop_routes_idempotent(make_app, db_path, zone_map, make_event):
    app = make_app(poll_sec=3600, window_sec=3600)  # start_background=False
    ctx = app.state.ctx
    attach_sources(ctx, zone_map, make_event)
    with TestClient(app) as client:
        first = client.post("/api/monitor/start")
        assert first.status_code == 200
        assert first.json()["state"] == "running"
        assert wait_for(lambda: ctx.source_state["primed"])
        task = ctx.monitor_task
        second = client.post("/api/monitor/start")
        assert second.status_code == 200          # idempotent
        assert ctx.monitor_task is task           # no second task
        assert second.json()["session_id"] == first.json()["session_id"]

        stop = client.post("/api/monitor/stop")
        assert stop.status_code == 200
        assert stop.json()["state"] == "stopped"
        assert stop.json()["session_id"] is None
        again = client.post("/api/monitor/stop")
        assert again.status_code == 200           # stop when stopped
        assert client.get("/healthz").json()["status"] == "ok"
    rows = fetch(db_path, "SELECT * FROM sessions")
    assert len(rows) == 1 and rows[0]["ended_at"] is not None
    assert rows[0]["ended_at"] >= rows[0]["started_at"]


def test_start_409_without_credentials(make_app):
    app = make_app(opnsense_api_key="", opnsense_api_secret="")
    with TestClient(app) as client:
        response = client.post("/api/monitor/start")
        assert response.status_code == 409
        assert "not configured" in response.json()["detail"]
        partial = client.post("/partials/monitor/start")
        assert partial.status_code == 200          # HTMX swap-in card
        assert "Cannot start" in partial.text and "not configured" in partial.text


def test_monitor_partials_start_and_stop(make_app, zone_map, make_event):
    app = make_app(poll_sec=3600, window_sec=3600)
    attach_sources(app.state.ctx, zone_map, make_event)
    with TestClient(app) as client:
        card = client.post("/partials/monitor/start")
        assert card.status_code == 200
        assert "Running" in card.text and "Stop monitoring" in card.text
        assert wait_for(lambda: app.state.ctx.source_state["primed"])
        card = client.post("/partials/monitor/stop")
        assert card.status_code == 200
        assert "Stopped" in card.text and "Start monitoring" in card.text
        assert "Last session:" in card.text        # previous session shown


@pytest.mark.parametrize("path", [
    "/api/monitor/start", "/api/monitor/stop",
    "/partials/monitor/start", "/partials/monitor/stop",
])
def test_monitor_posts_enforce_same_origin(make_app, path):
    app = make_app()
    with TestClient(app) as client:
        response = client.post(path, headers={"Origin": "https://evil.test"})
        assert response.status_code == 403
        response = client.post(path, headers={"Sec-Fetch-Site": "cross-site"})
        assert response.status_code == 403


def test_api_monitor_and_status_fields(make_app, zone_map, make_event):
    app = make_app(poll_sec=3600, window_sec=3600)
    attach_sources(app.state.ctx, zone_map, make_event)
    with TestClient(app) as client:
        client.post("/api/monitor/start")
        assert wait_for(lambda: app.state.ctx.source_state["primed"])
        body = client.get("/api/monitor").json()
        for key in ("state", "session_id", "started_at", "uptime_sec", "last_poll_at",
                    "last_error_class", "windows_processed", "disabled_reason"):
            assert key in body, key
        assert body["uptime_sec"] >= 0
        assert body["last_poll_at"] is not None
        alias = client.get("/api/status")
        assert alias.status_code == 200
        assert alias.json()["session_id"] == body["session_id"]


# ---- settings-change semantics ----

def test_settings_change_does_not_start_stopped_monitor(make_app, db_path):
    app = make_app()
    with TestClient(app) as client:
        response = client.post("/api/settings", json={"window_sec": 120})
        assert response.status_code == 200
        assert app.state.ctx.monitor_task is None
        assert client.get("/api/monitor").json()["state"] == "stopped"
    assert fetch(db_path, "SELECT * FROM sessions") == []


def test_settings_restart_keeps_session_and_cursor(make_app, db_path, zone_map, make_event):
    app = make_app(poll_sec=3600, window_sec=3600)
    ctx = app.state.ctx
    attach_sources(ctx, zone_map, make_event)
    with TestClient(app) as client:
        client.post("/api/monitor/start")
        assert wait_for(lambda: ctx.source_state["primed"])
        session_id = ctx.session_id
        first = ctx.monitor
        response = client.post("/api/settings", json={"window_sec": 120})
        assert response.status_code == 200
        assert ctx.monitor is not first                # restarted
        assert ctx.session_id == session_id            # same session
        assert ctx.monitor.prime_source is None        # no re-prime
        assert ctx.monitor_task is not None
    rows = fetch(db_path, "SELECT * FROM sessions")
    assert len(rows) == 1 and rows[0]["ended_at"] is not None


def test_new_session_regrimes_cursor(make_app, zone_map, make_event):
    old = [make_event(digest=f"old-{i:03d}") for i in range(10)]
    app = make_app(poll_sec=3600, window_sec=3600)
    ctx = app.state.ctx
    ctx.opn = FakeOpn([old, [make_event(digest="mid-1", src=LAN_SRC)],
                       [make_event(digest=f"gap-{i}") for i in range(5)]])

    async def context():
        return zone_map

    ctx.monitor_context_source = context
    with TestClient(app) as client:
        client.post("/api/monitor/start")
        assert wait_for(lambda: len(ctx.opn.cursors) >= 2)
        first_session = ctx.session_id
        client.post("/api/monitor/stop")
        client.post("/api/monitor/start")
        assert wait_for(lambda: len(ctx.opn.cursors) >= 4)
        # session 2 primed from None again — the stopped period is discarded
        assert ctx.opn.cursors[0] is None
        assert ctx.opn.cursors[2] is None
        assert ctx.session_id != first_session
        assert ctx.source_state["primed"] is True


def test_orphan_session_closed_at_startup(make_app, db_path):
    started = time.time() - 3600
    activity = time.time() - 1800
    session_id = run(db.create_session(started, db_path=db_path))
    run(db.execute(
        "INSERT INTO incidents (signature, severity, created_at, last_seen, session_id)"
        " VALUES ('sig', 'high', ?, ?, ?)",
        (activity, activity, session_id), db_path=db_path,
    ))
    app = make_app()
    with TestClient(app):
        pass
    row = fetch(db_path, "SELECT * FROM sessions WHERE id = ?", (session_id,))[0]
    assert row["ended_at"] == pytest.approx(activity)  # last known activity


def test_orphan_session_closed_with_startup_time_when_no_activity(make_app, db_path):
    session_id = run(db.create_session(time.time() - 10, db_path=db_path))
    before = time.time()
    app = make_app()
    with TestClient(app):
        pass
    row = fetch(db_path, "SELECT * FROM sessions WHERE id = ?", (session_id,))[0]
    assert row["ended_at"] is not None and row["ended_at"] >= before


# ---- stamping and session-scoped dedup ----

def test_windows_and_incidents_stamped_with_session(make_app, db_path, zone_map, make_event):
    app = make_app(poll_sec=3600, window_sec=3600)
    ctx = app.state.ctx
    MockRegistry.register("opnsense-fast", FAST)

    async def source():
        return [
            make_event(src=LAN_SRC, dst="10.10.50.10", proto="tcp", dport=1000 + i)
            for i in range(20)
        ]

    async def context():
        return zone_map

    ctx.monitor_source = source
    ctx.monitor_context_source = context
    with TestClient(app) as client:
        client.post("/api/monitor/start")
        assert wait_for(lambda: ctx.source_state["primed"])
        client.portal.call(ctx.monitor.tick)
        client.portal.call(ctx.monitor.close_and_process)
        session_id = ctx.session_id
        windows = fetch(db_path, "SELECT * FROM windows")
        incidents = fetch(db_path, "SELECT * FROM incidents")
        assert windows and incidents
        assert all(w["session_id"] == session_id for w in windows)
        assert all(i["session_id"] == session_id for i in incidents)


@pytest.fixture
def pipeline_for(make_settings, db_path):
    class _Notifier:
        async def maybe_send(self, incident):
            return False

    settings = make_settings(db_path=db_path)
    return settings, Pipeline(settings, db_path, LemonadeClient(settings, db_path),
                              _Notifier())


async def test_dedup_scoped_to_session(pipeline_for, db_path, zone_map, make_event):
    settings, pipeline = pipeline_for
    MockRegistry.register("opnsense-fast", FAST)
    digest, candidates = scan_digest(settings, zone_map, make_event)
    assert candidates
    ids1 = await pipeline.process_window(digest, candidates, {}, session_id=1)
    await pipeline.process_window(digest, candidates, {}, session_id=1)  # bump
    ids2 = await pipeline.process_window(digest, candidates, {}, session_id=2)
    rows = await db.fetchall(
        "SELECT id, session_id, hit_count FROM incidents ORDER BY id", db_path=db_path
    )
    assert len(rows) == 2
    assert rows[0]["id"] == ids1[0] and rows[0]["hit_count"] == 2
    assert rows[1]["id"] == ids2[0] and rows[1]["hit_count"] == 1
    assert rows[0]["session_id"] == 1 and rows[1]["session_id"] == 2


async def test_dedup_never_matches_legacy_null_rows(pipeline_for, db_path, zone_map, make_event):
    settings, pipeline = pipeline_for
    MockRegistry.register("opnsense-fast", FAST)
    digest, candidates = scan_digest(settings, zone_map, make_event)
    legacy = await pipeline.process_window(digest, candidates, {}, session_id=None)
    fresh = await pipeline.process_window(digest, candidates, {}, session_id=7)
    assert fresh and fresh[0] != legacy[0]  # NULL row not bumped
    row = await db.fetchone(
        "SELECT hit_count FROM incidents WHERE id = ?", (legacy[0],), db_path=db_path
    )
    assert row["hit_count"] == 1
    windows = await db.fetchall("SELECT session_id FROM windows ORDER BY id", db_path=db_path)
    assert [w["session_id"] for w in windows] == [None, 7]


# ---- listing defaults / overrides ----

def seed_sessions_and_incidents(db_path):
    now = time.time()
    s1 = run(db.create_session(now - 7200, db_path=db_path))
    run(db.close_session(s1, now - 3600, db_path=db_path))
    s2 = run(db.create_session(now - 1800, db_path=db_path))
    run(db.close_session(s2, now - 600, db_path=db_path))
    ids = {}
    for label, session in (("old", s1), ("new", s2), ("legacy", None)):
        ids[label] = run(db.execute(
            "INSERT INTO incidents (signature, src_ip, severity, title, created_at,"
            " last_seen, session_id) VALUES (?, '1.2.3.4', 'high', ?, ?, ?, ?)",
            (f"sig-{label}", f"{label} incident", now, now, session), db_path=db_path,
        ))
    return s1, s2, ids


def test_incident_listing_session_defaults_and_overrides(make_app, db_path):
    s1, s2, ids = seed_sessions_and_incidents(db_path)
    app = make_app()
    with TestClient(app) as client:
        rows = client.get("/api/incidents").json()          # most recent session
        assert [r["id"] for r in rows] == [ids["new"]]
        rows = client.get("/api/incidents", params={"session": "all"}).json()
        assert {r["id"] for r in rows} == set(ids.values())
        rows = client.get("/api/incidents", params={"session": str(s1)}).json()
        assert [r["id"] for r in rows] == [ids["old"]]
        assert client.get("/api/incidents", params={"session": "9999"}).json() == []
        assert client.get(
            "/api/incidents", params={"session": "abc"}
        ).status_code == 422
        assert client.get(
            "/api/incidents", params={"session": "0"}
        ).status_code == 422

        # partial defaults to the same scope; earlier toggle shows legacy rows
        partial = client.get("/partials/incidents").text
        assert "new incident" in partial and "old incident" not in partial
        partial = client.get("/partials/incidents", params={"session": "all"}).text
        assert "legacy incident" in partial and "earlier data" in partial
        assert "new incident" in partial

        page = client.get("/incidents").text
        assert "Show earlier sessions" in page
        assert 'name="session" value="all"' in page


def test_listing_unscoped_when_no_sessions_exist(make_app, db_path):
    run(db.execute(
        "INSERT INTO incidents (signature, severity, title, created_at, last_seen)"
        " VALUES ('sig', 'high', 'legacy incident', ?, ?)",
        (time.time(), time.time()), db_path=db_path,
    ))
    app = make_app()
    with TestClient(app) as client:
        rows = client.get("/api/incidents").json()
        assert len(rows) == 1 and rows[0]["session_id"] is None


def test_running_session_wins_over_more_recent_closed_row(make_app, db_path, zone_map, make_event):
    s1, s2, ids = seed_sessions_and_incidents(db_path)
    app = make_app(poll_sec=3600, window_sec=3600)
    attach_sources(app.state.ctx, zone_map, make_event)
    with TestClient(app) as client:
        client.post("/api/monitor/start")
        assert wait_for(lambda: app.state.ctx.source_state["primed"])
        current = app.state.ctx.session_id
        assert current > s2
        # scope = current (empty), not the most recent closed session
        assert client.get("/api/incidents").json() == []
        rows = client.get("/api/incidents", params={"session": "all"}).json()
        assert {r["id"] for r in rows} == set(ids.values())


# ---- retention ----

def test_retention_removes_sessions_without_rows(db_path):
    now = time.time()
    kept = run(db.create_session(now - 100, db_path=db_path))
    run(db.close_session(kept, now - 50, db_path=db_path))
    empty = run(db.create_session(now - 100, db_path=db_path))
    run(db.close_session(empty, now - 50, db_path=db_path))
    open_session = run(db.create_session(now - 10, db_path=db_path))
    stamp = datetime.now(UTC).isoformat()
    run(db.execute(
        "INSERT INTO windows (start, end, mode, status, session_id)"
        " VALUES (?, ?, 'window', 'evaluated', ?)",
        (stamp, stamp, kept), db_path=db_path,
    ))
    counts = run(db.prune(db_path, now))
    assert counts["sessions"] == 1
    remaining = {r["id"] for r in fetch(db_path, "SELECT id FROM sessions")}
    assert remaining == {kept, open_session}


def test_retention_keeps_session_owning_only_an_incident(db_path):
    now = time.time()
    session_id = run(db.create_session(now - 100, db_path=db_path))
    run(db.close_session(session_id, now - 50, db_path=db_path))
    run(db.execute(
        "INSERT INTO incidents (signature, severity, created_at, session_id)"
        " VALUES ('sig', 'high', ?, ?)", (now, session_id), db_path=db_path,
    ))
    counts = run(db.prune(db_path, now))
    assert counts["sessions"] == 0
    assert fetch(db_path, "SELECT id FROM sessions")[0]["id"] == session_id