"""A1 (§14 "start from now"): the first firewall-log fetch only primes the
cursor — historical entries are never evaluated. Same at every sample start.
INGEST_BACKLOG=true restores the old behaviour. Fully offline."""

import json
import time
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app import db
from app.main import create_app
from app.pipeline import Monitor

START = datetime(2026, 12, 1, 9, 0, 0)
END = START + timedelta(seconds=60)
LAN_SRC = "192.168.1.50"


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class FakeOpn:
    """OPNsense stand-in: pre-canned batches, records the cursors it was asked
    for (None = historical fetch)."""

    def __init__(self, batches):
        self.batches = list(batches)
        self.cursors = []
        self.last_fetch_gap = False

    async def firewall_log_since(self, last_digest, limit=None):
        self.cursors.append(last_digest)
        return self.batches.pop(0) if self.batches else []

    async def aclose(self):
        pass


def _wait_for(predicate, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(**settings_kw):
        settings_kw.setdefault("autostart", True)
        return create_app(
            make_settings(db_path=db_path, **settings_kw), start_background=True
        )

    return _make


async def _windows(db_path):
    return await db.fetchall("SELECT * FROM windows ORDER BY id", db_path=db_path)


# ---- Monitor.prime mechanics (no app) ----

class _Notifier:
    async def maybe_send(self, incident):
        return False


@pytest.fixture
def pipeline_for(make_settings, db_path):
    from app.lemonade import LemonadeClient
    from app.pipeline import Pipeline

    def _make(**settings_kw):
        settings = make_settings(**settings_kw)
        lem = LemonadeClient(settings, db_path)
        return settings, Pipeline(settings, db_path, lem, _Notifier())

    return _make


async def test_prime_discards_backlog_then_ingests_new_events(
    pipeline_for, db_path, zone_map, make_event
):
    settings, pipeline = pipeline_for()
    batches = [
        [make_event(digest=f"old-{i:03d}") for i in range(100)],
        [make_event(digest=f"new-{i}", src=LAN_SRC) for i in range(3)],
    ]
    fetched = []

    async def source():
        batch = batches.pop(0) if batches else []
        fetched.append(len(batch))
        return batch

    async def context_source():
        return zone_map

    monitor = Monitor(settings, db_path, source, context_source, pipeline, prime=source)
    await monitor.prime()
    assert fetched == [100]                      # fetched …
    assert monitor.condenser is None or monitor.condenser._events == []
    await monitor.tick()                         # … and NOT ingested
    assert fetched == [100, 3]
    assert len(monitor.condenser._events) == 3
    await monitor.close_and_process()
    windows = await _windows(db_path)
    assert json.loads(windows[0]["digest_json"])["totals"]["block"] == 3


async def test_monitor_without_prime_callback_ingests_everything(
    pipeline_for, db_path, zone_map, make_event
):
    """Replay / injected sources are unaffected: no callback → no priming."""
    settings, pipeline = pipeline_for()

    async def source():
        return [make_event()]

    async def context_source():
        return zone_map

    monitor = Monitor(settings, db_path, source, context_source, pipeline)
    await monitor.prime()
    await monitor.tick()
    assert len(monitor.condenser._events) == 1


async def test_prime_failure_counts_toward_backoff(
    pipeline_for, db_path, zone_map, make_event
):
    from app.opnsense import AuthError

    settings, pipeline = pipeline_for()

    async def broken():
        raise AuthError("secret-bearing message")

    async def context_source():
        return zone_map

    monitor = Monitor(settings, db_path, broken, context_source, pipeline, prime=broken)
    await monitor.prime()  # must not raise
    assert monitor._failures == 1


async def test_sample_mode_primes_at_every_sample_start(
    pipeline_for, db_path, zone_map, make_event
):
    settings, pipeline = pipeline_for(
        condense_mode="sample", sample_interval_sec=100,
        sample_duration_sec=20, poll_sec=10,
    )
    primes = []
    polls = []

    async def prime():
        primes.append(clock.t)
        return [make_event(digest=f"backlog-{len(primes)}")]

    async def source():
        polls.append(clock.t)
        return [make_event(src=LAN_SRC)]

    async def context_source():
        return zone_map

    clock = FakeClock()
    monitor = Monitor(settings, db_path, source, context_source, pipeline,
                      clock=clock, sleep=None, prime=prime)

    async def fake_sleep(seconds):
        clock.t += seconds
        if clock.t >= 250:
            monitor.stop()

    monitor.sleep = fake_sleep
    await monitor.run()
    # one prime on start + one at the start of each of the two samples
    assert primes == [0.0, 100.0, 220.0]
    assert polls == [100.0, 110.0, 120.0, 220.0, 230.0, 240.0]
    windows = await _windows(db_path)
    assert len(windows) == 2
    # the backlog events returned by prime() never reached a window
    assert [json.loads(w["digest_json"])["totals"]["block"] for w in windows] == [3, 3]


# ---- real source wrapper through the app ----

def test_first_fetch_primes_cursor_only(make_app, make_event, zone_map, db_path):
    old = [make_event(digest=f"old-{i:03d}") for i in range(100)]
    new = [
        make_event(digest=f"new-{i}", src=LAN_SRC, dst="10.10.50.10", dport=1000 + i)
        for i in range(3)
    ]
    app = make_app(poll_sec=3600, window_sec=3600)
    ctx = app.state.ctx
    ctx.opn = FakeOpn([old, new])

    async def fake_context():
        return zone_map

    ctx.monitor_context_source = fake_context
    with TestClient(app) as client:
        assert _wait_for(lambda: ctx.source_state["primed"]), "cursor never primed"
        assert _wait_for(lambda: len(ctx.opn.cursors) >= 2)
        assert ctx.opn.cursors[:2] == [None, "old-099"]  # historical, then cursor fetch
        assert ctx.source_state["last_digest"] == "new-2"
        client.portal.call(ctx.monitor.close_and_process)
        windows = client.portal.call(_windows, db_path)
        assert len(windows) == 1
        digest = json.loads(windows[0]["digest_json"])
        assert digest["totals"]["block"] == 3        # the 100 old ones discarded


def test_ingest_backlog_true_keeps_historical_events(
    make_app, make_event, zone_map, db_path
):
    old = [make_event(digest=f"old-{i:03d}") for i in range(100)]
    app = make_app(poll_sec=3600, window_sec=3600, ingest_backlog=True)
    ctx = app.state.ctx
    ctx.opn = FakeOpn([old])

    async def fake_context():
        return zone_map

    ctx.monitor_context_source = fake_context
    with TestClient(app) as client:
        assert _wait_for(lambda: len(ctx.opn.cursors) >= 1)
        assert ctx.monitor.prime_source is None      # no priming step wired
        assert ctx.source_state["primed"] is False
        client.portal.call(ctx.monitor.close_and_process)
        windows = client.portal.call(_windows, db_path)
        assert json.loads(windows[0]["digest_json"])["totals"]["block"] == 100


def test_restart_keeps_cursor_and_does_not_reprime(
    make_app, make_event, zone_map, db_path
):
    batches = [
        [make_event(digest=f"old-{i:03d}") for i in range(100)],
        [make_event(digest="new-1", src=LAN_SRC)],
        [make_event(digest="new-2", src=LAN_SRC)],
    ]
    app = make_app(poll_sec=3600, window_sec=3600)
    ctx = app.state.ctx
    ctx.opn = FakeOpn(batches)

    async def fake_context():
        return zone_map

    ctx.monitor_context_source = fake_context
    with TestClient(app) as client:
        assert _wait_for(lambda: len(ctx.opn.cursors) >= 2)
        first = ctx.monitor
        response = client.post("/api/settings", json={"window_sec": 120})
        assert response.status_code == 200
        assert ctx.monitor is not first
        assert ctx.monitor.prime_source is None      # already primed → no re-prime
        # the restarted monitor polls with the SAME cursor and picks up new-2
        assert _wait_for(lambda: len(ctx.opn.cursors) >= 3)
        assert ctx.opn.cursors[:3] == [None, "old-099", "new-1"]
        assert ctx.source_state["last_digest"] == "new-2"
        client.portal.call(ctx.monitor.close_and_process)
        windows = client.portal.call(_windows, db_path)
        # window 1 = flushed in-flight window (new-1), window 2 = new-2
        counts = [json.loads(w["digest_json"])["totals"]["block"] for w in windows]
        assert counts == [1, 1]                      # nothing lost, nothing duplicated