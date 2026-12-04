"""Rule hits capture, aggregation, DB migration, retention, query, UI & audit."""

import asyncio
import json
import sqlite3
import time
from datetime import UTC, datetime, timedelta

import pytest

from app import db
from app.condenser import Condenser, RollingBaseline
from app.opnsense import FwEvent
from app.pipeline import Monitor, Pipeline
from app.rulehits import (
    MAX_PORTS_PER_WINDOW,
    MAX_SOURCES_PER_RULE,
    MAX_SOURCES_PER_WINDOW,
    RuleHitAggregator,
    flush_rule_hits,
)


def run(coro):
    return asyncio.run(coro)


# ---- FwEvent.rid, RuleHitAggregator, flush, migration, retention ----

def test_fwevent_parses_rid_present_absent_and_none(make_event):
    ev_with = make_event(rid="8c8b6082-abe2-466a-9559-f9e2e6d9105d", extra_field="ignored")
    assert ev_with.rid == "8c8b6082-abe2-466a-9559-f9e2e6d9105d"

    ev_without = make_event()
    assert ev_without.rid == ""

    ev_none = FwEvent.model_validate({
        "__digest__": "d1",
        "__timestamp__": "2026-12-01T09:05:38",
        "interface": "em0",
        "action": "pass",
        "dir": "in",
        "protoname": "tcp",
        "src": "1.2.3.4",
        "dst": "10.0.0.1",
        "rid": None,
    })
    assert ev_none.rid == ""


def test_aggregator_tallies_caps_and_reset(make_event):
    agg = RuleHitAggregator()
    rid = "8c8b6082-abe2-466a-9559-f9e2e6d9105d"

    # Empty-rid events are skipped
    agg.add([make_event(rid="", action="pass", iface="em0", src="9.9.9.9", dport=443)])
    assert agg.snapshot() == []

    # Build 60 distinct sources (10 of them hit twice -> guaranteed in top 50)
    # and 25 distinct dstports (5 of them hit twice -> guaranteed in top 20)
    events = []
    for i in range(60):
        src = f"198.51.100.{i + 1}"
        dport = 8000 + (i % 25)
        events.append(make_event(
            rid=rid, action="pass", iface="em0", src=src, dport=dport,
            label="First label" if i == 0 else "Allow Web",
            timestamp=f"2026-12-01T09:00:{i:02d}",
        ))
        if i < 10:
            events.append(make_event(
                rid=rid, action="pass", iface="em0", src=src, dport=dport,
                label="Latest label",
                timestamp=f"2026-12-01T09:01:{i:02d}",
            ))
    # ICMP event with dstport=None
    events.append(make_event(
        rid=rid, action="pass", iface="em0", proto="icmp",
        src="198.51.100.1", dport=None, label="Latest label",
        timestamp="2026-12-01T09:02:00",
    ))

    agg.add(events)
    snap = agg.snapshot()
    assert len(snap) == 1
    bucket = snap[0]
    assert bucket["rid"] == rid
    assert bucket["action"] == "pass"
    assert bucket["interface"] == "em0"
    assert bucket["label"] == "Latest label"
    assert bucket["count"] == 71
    assert len(bucket["srcs"]) == MAX_SOURCES_PER_WINDOW
    for i in range(10):
        assert f"198.51.100.{i + 1}" in bucket["srcs"]
    assert len(bucket["ports"]) == MAX_PORTS_PER_WINDOW
    assert bucket["first_ts"] == "2026-12-01T09:00:00"
    assert bucket["last_ts"] == "2026-12-01T09:02:00"

    drained = agg.drain()
    assert drained == snap
    assert agg.snapshot() == []


def test_digest_identical_with_and_without_aggregator(make_settings, zone_map, make_event):
    settings = make_settings()
    events = [
        make_event(
            rid="93a77aea-45f8-46a5-a3e0-4ad7710432b1",
            action="pass", iface="em1", src="192.168.1.50", dport=443,
            label="Default allow LAN to any rule",
        ),
        make_event(
            rid="ecd3a310894625657c6591b80daa956a",
            action="block", iface="em0", src="203.0.113.10", dport=22,
            label="Default deny / state violation rule",
        ),
    ]
    start = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    end = start + timedelta(seconds=60)

    c1 = Condenser(settings, zone_map)
    c1.ingest(events)
    d1 = c1.close_window(start, end, RollingBaseline(30, 10), "window")

    c2 = Condenser(settings, zone_map)
    agg = RuleHitAggregator()
    c2.ingest(events)
    agg.add(events)
    d2 = c2.close_window(start, end, RollingBaseline(30, 10), "window")

    assert d1.model_dump(by_alias=True) == d2.model_dump(by_alias=True)


def test_monitor_tick_survives_aggregator_error_and_flushes_at_close(
    make_settings, db_path, zone_map, make_event, monkeypatch
):
    settings = make_settings(db_path=db_path)
    rid = "8c8b6082-abe2-466a-9559-f9e2e6d9105d"
    batch = [
        make_event(rid=rid, action="pass", iface="em0", src="203.0.113.9", dport=8443,
                   label="Allow HTTPS"),
    ]

    class _FakeLem:
        pass

    class _FakeNotifier:
        async def maybe_send(self, incident):
            return False

    pipeline = Pipeline(settings, db_path, _FakeLem(), _FakeNotifier())

    async def source():
        return batch

    async def context():
        return zone_map

    session_id = run(db.create_session(time.time(), db_path=db_path))
    mon = Monitor(settings, db_path, source, context, pipeline, session_id=session_id)

    # 1. Aggregator exception in tick must never fail polling or set poll_gap
    def broken_add(_events):
        raise RuntimeError("boom with secret 10.0.0.1")

    monkeypatch.setattr(mon.rule_hits, "add", broken_add)
    run(mon.tick())
    assert mon._failures == 0
    assert mon._poll_gap is False

    # 2. Restore aggregator, tick, then close_and_process flushes to DB and resets
    monkeypatch.undo()
    run(mon.tick())
    assert len(mon.rule_hits.snapshot()) == 1
    run(mon.close_and_process())
    assert mon.rule_hits.snapshot() == []

    rows = run(db.fetchall("SELECT * FROM rule_hits", db_path=db_path))
    assert len(rows) == 1
    assert rows[0]["rid"] == rid
    assert rows[0]["session_id"] == session_id
    assert rows[0]["window_id"] == pipeline.last_window_id
    assert rows[0]["count"] == 1
    assert json.loads(rows[0]["src_json"]) == {"203.0.113.9": 1}
    assert json.loads(rows[0]["ports_json"]) == {"8443": 1}

    src_rows = run(db.fetchall("SELECT * FROM rule_sources WHERE rid = ?", (rid,), db_path=db_path))
    assert len(src_rows) == 1
    assert src_rows[0]["src"] == "203.0.113.9"
    assert src_rows[0]["hits"] == 1


def test_flush_caps_rule_sources_at_500_evicting_oldest(db_path):
    rid = "8c8b6082-abe2-466a-9559-f9e2e6d9105d"
    now = 1_700_000_000.0
    # Seed 500 sources across 10 batches with ascending timestamps
    for batch_idx in range(11):
        srcs = {f"198.51.{batch_idx}.{i}": 1 for i in range(50)}
        bucket = [{
            "rid": rid, "action": "pass", "interface": "em0", "label": "R1",
            "count": 50, "srcs": srcs, "ports": {443: 50},
        }]
        run(flush_rule_hits(db_path, bucket, ts=now + batch_idx * 10))

    rows = run(db.fetchall(
        "SELECT src, last_seen FROM rule_sources WHERE rid = ? ORDER BY last_seen ASC",
        (rid,), db_path=db_path,
    ))
    assert len(rows) == MAX_SOURCES_PER_RULE
    # Batch 0 (oldest last_seen = now) was evicted completely
    assert all(r["last_seen"] > now for r in rows)


def test_init_db_migrates_old_db_idempotently(tmp_path):
    path = str(tmp_path / "legacy.db")
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE sessions (id INTEGER PRIMARY KEY, started_at REAL NOT NULL, ended_at REAL);
        CREATE TABLE windows (id INTEGER PRIMARY KEY, start TEXT, end TEXT, mode TEXT,
                              digest_json TEXT, flags_json TEXT, status TEXT);
        CREATE TABLE incidents (id INTEGER PRIMARY KEY, window_id INTEGER, signature TEXT,
                                src_ip TEXT, severity TEXT, category TEXT, confidence REAL,
                                title TEXT, summary TEXT, fast_json TEXT, deep_json TEXT,
                                deep_at REAL, discord_sent_at REAL, created_at REAL);
        CREATE TABLE audits (id INTEGER PRIMARY KEY, created_at REAL, snapshot_json TEXT,
                             findings_json TEXT, review_json TEXT, firmware_json TEXT,
                             diff_from_id INTEGER, diff_text TEXT);
        """
    )
    conn.commit()
    conn.close()

    db.init_db(path)
    db.init_db(path)  # idempotent second call

    tables = {
        r["name"]
        for r in run(db.fetchall(
            "SELECT name FROM sqlite_master WHERE type='table'", db_path=path
        ))
    }
    assert {"rule_hits", "rule_sources"} <= tables
    indexes = {
        r["name"]
        for r in run(db.fetchall(
            "SELECT name FROM sqlite_master WHERE type='index'", db_path=path
        ))
    }
    assert "idx_rule_hits_rid_ts" in indexes


def test_retention_prunes_rule_hits_and_rule_sources(db_path):
    now = 1_700_000_000.0
    old_hit_ts = now - 8 * db.DAY_SEC      # older than windows_days=7
    fresh_hit_ts = now - 2 * db.DAY_SEC
    old_src_ts = now - 91 * db.DAY_SEC     # older than incidents_days=90
    fresh_src_ts = now - 10 * db.DAY_SEC

    run(db.execute(
        "INSERT INTO rule_hits (ts, rid, action, interface, count)"
        " VALUES (?, 'r1', 'pass', 'em0', 5)",
        (old_hit_ts,), db_path=db_path,
    ))
    run(db.execute(
        "INSERT INTO rule_hits (ts, rid, action, interface, count)"
        " VALUES (?, 'r1', 'pass', 'em0', 3)",
        (fresh_hit_ts,), db_path=db_path,
    ))
    run(db.execute(
        "INSERT INTO rule_sources (rid, src, first_seen, last_seen, hits)"
        " VALUES ('r1', '1.1.1.1', ?, ?, 1)",
        (old_src_ts, old_src_ts), db_path=db_path,
    ))
    run(db.execute(
        "INSERT INTO rule_sources (rid, src, first_seen, last_seen, hits)"
        " VALUES ('r1', '2.2.2.2', ?, ?, 2)",
        (old_src_ts, fresh_src_ts), db_path=db_path,
    ))

    counts = run(db.prune(db_path, now, windows_days=7, incidents_days=90))
    assert counts["rule_hits"] == 1
    assert counts["rule_sources"] == 1

    hits = run(db.fetchall("SELECT ts FROM rule_hits", db_path=db_path))
    assert [h["ts"] for h in hits] == [fresh_hit_ts]
    srcs = run(db.fetchall("SELECT src FROM rule_sources", db_path=db_path))
    assert [s["src"] for s in srcs] == ["2.2.2.2"]


# ---- rule_hit_summary, snapshot join, coverage, lists, API ----

def _seed_flat_audit(db_path, flat: dict, created_at: float | None = None):
    return run(db.execute(
        "INSERT INTO audits (created_at, snapshot_json, findings_json, review_json,"
        " flat_json, kind) VALUES (?, '{}', '[]', '{}', ?, 'full')",
        (created_at or time.time(), json.dumps(flat)),
        db_path=db_path,
    ))


def test_rule_hit_summary_math_across_sessions_and_new_sources(db_path):
    from app.rulehits import rule_hit_summary

    rid = "8c8b6082-abe2-466a-9559-f9e2e6d9105d"
    now = time.time()
    # Earlier session before since_ts: 1.1.1.1 was first seen 3 days ago
    run(flush_rule_hits(
        db_path,
        [{"rid": rid, "action": "pass", "interface": "em0", "label": "Old",
          "count": 10, "srcs": {"1.1.1.1": 10}, "ports": {443: 10}}],
        session_id=1, window_id=1, ts=now - 3 * 86400,
    ))
    # Current range (last 24h): 1.1.1.1 returns + 12 brand-new sources
    since_ts = now - 86400
    run(flush_rule_hits(
        db_path,
        [{"rid": rid, "action": "pass", "interface": "em0", "label": "Allow Web",
          "count": 7, "srcs": {"1.1.1.1": 2, "2.2.2.1": 5}, "ports": {443: 5, 80: 2}}],
        session_id=2, window_id=2, ts=now - 3600,
    ))
    new_srcs = {f"2.2.2.{i}": 1 for i in range(2, 13)}
    run(flush_rule_hits(
        db_path,
        [{"rid": rid, "action": "pass", "interface": "em1", "label": "Allow Web v2",
          "count": 14, "srcs": {"2.2.2.1": 3, **new_srcs}, "ports": {443: 10, 8443: 4}}],
        session_id=3, window_id=3, ts=now - 600,
    ))

    # No audit yet -> config fields omitted gracefully
    rows = run(rule_hit_summary(since_ts, db_path=db_path))
    assert len(rows) == 1
    row = rows[0]
    assert row["rid"] == rid
    assert row["label"] == "Allow Web v2"
    assert row["action"] == "pass"
    assert row["interfaces"] == ["em0", "em1"]
    assert row["hits"] == 21
    # Distinct sources union across windows: 1.1.1.1 + 2.2.2.1..12 = 13
    assert row["distinct_sources"] == 13
    assert row["top_ports"] == [
        {"port": 443, "hits": 15}, {"port": 8443, "hits": 4}, {"port": 80, "hits": 2},
    ]
    assert row["first_seen"] == pytest.approx(now - 3600)
    assert row["last_seen"] == pytest.approx(now - 600)
    # 1.1.1.1 had first_seen 3d ago, so only the 12 new ones count
    assert row["new_sources"]["count"] == 12
    assert len(row["new_sources"]["examples"]) == 10
    assert "1.1.1.1" not in row["new_sources"]["examples"]
    assert "description" not in row
    assert "source" not in row

    # Filtered by rid
    assert run(rule_hit_summary(since_ts, rid="nonexistent", db_path=db_path)) == []


def test_rule_hit_summary_joins_latest_snapshot_and_handles_unmatched(db_path):
    from app.rulehits import rule_hit_summary

    rid_cfg = "8c8b6082-abe2-466a-9559-f9e2e6d9105d"
    rid_sys = "ecd3a310894625657c6591b80daa956a"
    now = time.time()

    flat = {
        "interfaces/wan/if": "em0",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/enabled": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/action": "pass",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/interface": "wan",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/source_net": "trusted_nets",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/destination_net": "wanip",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/destination_port": "443",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/log": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/description": "Allow HTTPS",
    }
    _seed_flat_audit(db_path, flat, created_at=now - 60)

    run(flush_rule_hits(
        db_path,
        [
            {"rid": rid_cfg, "action": "pass", "interface": "em0", "label": "Allow HTTPS",
             "count": 5, "srcs": {"1.2.3.4": 5}, "ports": {443: 5}},
            {"rid": rid_sys, "action": "block", "interface": "em0",
             "label": "Default deny / state violation rule",
             "count": 2, "srcs": {"5.6.7.8": 2}, "ports": {22: 2}},
        ],
        ts=now - 10,
    ))

    rows = {r["rid"]: r for r in run(rule_hit_summary(now - 3600, db_path=db_path))}
    matched = rows[rid_cfg]
    assert matched["description"] == "Allow HTTPS"
    assert matched["interface"] == "wan"
    assert matched["action"] == "pass"
    assert matched["source"] == "trusted_nets"
    assert matched["destination"] == "wanip"
    assert matched["ports"] == "443"
    assert matched["enabled"] is True
    assert matched["log"] is True

    unmatched = rows[rid_sys]
    assert unmatched["label"] == "Default deny / state violation rule"
    assert "description" not in unmatched
    assert "enabled" not in unmatched


def test_monitored_coverage_and_config_lists(db_path):
    from app.rulehits import monitored_coverage, rules_hits_payload

    now = 1_700_000_000.0
    since = now - 7200
    # Two sessions: one partially before `since`, one open
    s1 = run(db.create_session(since - 1000, db_path=db_path))
    run(db.close_session(s1, since + 1800, db_path=db_path))  # 1800s inside range
    run(db.create_session(now - 900, db_path=db_path))        # 900s open
    assert run(monitored_coverage(since, now, db_path=db_path)) == 2700.0

    rid_active = "11111111-1111-1111-1111-111111111111"
    rid_idle = "22222222-2222-2222-2222-222222222222"
    rid_nolog = "33333333-3333-3333-3333-333333333333"
    rid_disabled = "44444444-4444-4444-4444-444444444444"
    flat = {
        "interfaces/wan/if": "em0",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_active}]/enabled": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_active}]/action": "pass",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_active}]/interface": "wan",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_active}]/log": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_active}]/description": "Active rule",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_idle}]/enabled": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_idle}]/action": "pass",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_idle}]/interface": "wan",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_idle}]/log": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_idle}]/description": "Idle rule",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_nolog}]/enabled": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_nolog}]/action": "pass",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_nolog}]/interface": "wan",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_nolog}]/log": "0",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_nolog}]/description": "Unlogged rule",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_disabled}]/enabled": "0",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_disabled}]/action": "pass",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_disabled}]/interface": "wan",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_disabled}]/log": "0",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_disabled}]/description": "Disabled rule",
    }
    _seed_flat_audit(db_path, flat, created_at=now - 100)
    run(flush_rule_hits(
        db_path,
        [{"rid": rid_active, "action": "pass", "interface": "em0", "label": "Active rule",
          "count": 3, "srcs": {"9.9.9.9": 3}, "ports": {443: 3}}],
        ts=now - 100,
    ))

    # Coverage < 3600s -> no_traffic list is empty; logging_off still populated
    short_payload = run(rules_hits_payload(db_path, hours=2, now=now))
    assert short_payload["coverage"]["monitored_sec"] == 2700.0
    assert [r["rid"] for r in short_payload["logging_off"]] == [rid_nolog]
    assert short_payload["no_traffic"] == []

    # Coverage >= 3600s -> idle rule appears in no_traffic (disabled/unlogged excluded)
    s3 = run(db.create_session(now - 3600, db_path=db_path))
    run(db.close_session(s3, now - 1000, db_path=db_path))
    long_payload = run(rules_hits_payload(db_path, hours=2, now=now))
    assert long_payload["coverage"]["monitored_sec"] >= 3600.0
    assert [r["rid"] for r in long_payload["no_traffic"]] == [rid_idle]


def test_api_rules_hits_validation_and_response(make_settings, db_path):
    from fastapi.testclient import TestClient

    from app.main import create_app

    app = create_app(make_settings(db_path=db_path), start_background=False)
    now = time.time()
    rid = "8c8b6082-abe2-466a-9559-f9e2e6d9105d"
    s1 = run(db.create_session(now - 1800, db_path=db_path))
    run(db.close_session(s1, now - 600, db_path=db_path))
    run(flush_rule_hits(
        db_path,
        [{"rid": rid, "action": "pass", "interface": "em0", "label": "Allow Web",
          "count": 4, "srcs": {"203.0.113.5": 4}, "ports": {443: 4}}],
        session_id=s1, ts=now - 900,
    ))

    with TestClient(app) as client:
        ok = client.get("/api/rules/hits")
        assert ok.status_code == 200
        body = ok.json()
        assert body["coverage"]["monitored_sec"] == pytest.approx(1200.0, abs=1.0)
        assert len(body["rules"]) == 1
        assert body["rules"][0]["rid"] == rid
        assert body["rules"][0]["hits"] == 4

        assert client.get("/api/rules/hits", params={"hours": 1}).status_code == 200
        assert client.get("/api/rules/hits", params={"hours": 168}).status_code == 200
        assert client.get("/api/rules/hits", params={"hours": 0}).status_code == 422
        assert client.get("/api/rules/hits", params={"hours": 169}).status_code == 422
        assert client.get("/api/rules/hits", params={"hours": "bad"}).status_code == 422
        assert client.get("/api/rules/hits", headers={"Host": "evil.test"}).status_code == 400


# ---- Exposure page & partial ----

def test_exposure_page_empty_states_nav_and_layout(make_settings, db_path):
    from fastapi.testclient import TestClient

    from app.main import create_app

    app = create_app(make_settings(db_path=db_path), start_background=False)
    with TestClient(app) as client:
        page = client.get("/exposure")
        assert page.status_code == 200
        html = page.text
        # Nav item between Audit and Settings
        assert '<a href="/exposure"' in html
        audit_idx = html.index('href="/audit"')
        exp_idx = html.index('href="/exposure"')
        set_idx = html.index('href="/settings"')
        assert audit_idx < exp_idx < set_idx
        assert "Exposure" in html
        assert "Monitoring has not run yet" in html
        assert "Run an audit to see rule details" in html
        # Closed chevron sections by default, no horizontal-scroll classes, no "demo"
        assert "<details" in html and "chevron" in html
        assert '<details data-id="exp-logging-off"' in html
        assert '<details data-id="exp-logging-off"' in html and "open>" not in html
        assert "min-w-[" not in html
        assert "overflow-x-auto" not in html
        assert "demo" not in html.lower()
        # Stopped monitor -> no 15s polling trigger
        assert 'hx-trigger="every 15s"' not in html


def test_exposure_renders_rules_attention_lists_and_polling(make_settings, db_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import create_app

    app = create_app(make_settings(db_path=db_path), start_background=False)
    now = time.time()
    s1 = run(db.create_session(now - 7200, db_path=db_path))
    run(db.close_session(s1, now - 100, db_path=db_path))

    rid_cfg = "8c8b6082-abe2-466a-9559-f9e2e6d9105d"
    rid_idle = "11111111-1111-1111-1111-111111111111"
    rid_nolog = "22222222-2222-2222-2222-222222222222"
    rid_sys = "ecd3a310894625657c6591b80daa956a"

    flat = {
        "interfaces/wan/if": "em0",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/enabled": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/action": "pass",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/interface": "wan",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/source_net": "any",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/destination_net": "wanip",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/destination_port": "443",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/log": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_cfg}]/description": "Allow WAN HTTPS",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_idle}]/enabled": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_idle}]/action": "pass",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_idle}]/interface": "wan",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_idle}]/log": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_idle}]/description": "Unused SSH",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_nolog}]/enabled": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_nolog}]/action": "pass",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_nolog}]/interface": "wan",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_nolog}]/log": "0",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_nolog}]/description": "Silent Pass",
    }
    _seed_flat_audit(db_path, flat, created_at=now - 60)

    run(flush_rule_hits(
        db_path,
        [
            {"rid": rid_cfg, "action": "pass", "interface": "em0", "label": "Allow WAN HTTPS",
             "count": 12, "srcs": {"203.0.113.10": 10, "203.0.113.11": 2}, "ports": {443: 12}},
            {"rid": rid_sys, "action": "pass", "interface": "em0", "label": "Auto pass rule",
             "count": 3, "srcs": {"198.51.100.7": 3}, "ports": {500: 3}},
        ],
        session_id=s1, ts=now - 200,
    ))

    with TestClient(app) as client:
        partial_168 = client.get("/partials/exposure", params={"hours": 168})
        assert partial_168.status_code == 200
        html = partial_168.text
        assert "Allow WAN HTTPS" in html
        assert "any → wanip:443" in html
        assert "2 new sources" in html
        assert "Auto pass rule" in html
        assert "system or legacy rule" in html
        assert "Enabled pass rules with logging off" in html and "Silent Pass" in html
        assert "Setup §5" in html
        assert "Enabled pass rules with no observed traffic" in html and "Unused SSH" in html
        assert "Rules with traffic from new sources" in html
        assert "min-w-[" not in html and "overflow-x-auto" not in html
        assert "demo" not in html.lower()

        # When monitoring runs, 15s auto-refresh activates with the selected hours
        monkeypatch.setattr(app.state.ctx, "monitor_status", lambda: {
            "running": True, "state": "running", "session_id": s1,
            "disabled_reason": None, "last_error": None,
        })
        running_html = client.get("/partials/exposure", params={"hours": 1}).text
        assert 'hx-get="/partials/exposure?hours=1"' in running_html
        assert 'hx-trigger="every 15s"' in running_html
        assert client.get("/partials/exposure", params={"hours": 999}).status_code == 422


def test_exposure_windows_without_rids_shows_plain_notice(make_settings, db_path):
    from fastapi.testclient import TestClient

    from app.main import create_app

    app = create_app(make_settings(db_path=db_path), start_background=False)
    run(db.execute(
        "INSERT INTO windows (start, end, mode, digest_json, flags_json, status)"
        " VALUES ('2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z', 'window', '{}', '[]', 'quiet')",
        db_path=db_path,
    ))
    with TestClient(app) as client:
        html = client.get("/partials/exposure").text
        assert "without rule IDs" in html
        assert "demo" not in html.lower()


# ---- Audit integration (render-time only, never stored or sent to LLM) ----

def test_audit_renders_observed_line_24h_and_7d_and_dash_card(make_settings, db_path):
    from fastapi.testclient import TestClient

    from app.main import create_app

    rid_24h = "8c8b6082-abe2-466a-9559-f9e2e6d9105d"
    rid_7d = "93a77aea-45f8-46a5-a3e0-4ad7710432b1"
    rid_none = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    now = time.time()

    run(flush_rule_hits(
        db_path,
        [{"rid": rid_24h, "action": "pass", "interface": "em0", "label": "Allow Web",
          "count": 15, "srcs": {"1.1.1.1": 10, "2.2.2.2": 5}, "ports": {443: 15}}],
        ts=now - 120,
    ))
    run(flush_rule_hits(
        db_path,
        [{"rid": rid_7d, "action": "pass", "interface": "em0", "label": "Legacy Port",
          "count": 4, "srcs": {"3.3.3.3": 4}, "ports": {22: 4}}],
        ts=now - 3 * 86400,
    ))

    findings = [
        {"id": "WAN_MGMT-8c8b6082", "severity": "high",
         "title": "Management port 443 reachable from WAN",
         "detail": "Rule exposes 443.", "rule_ref": rid_24h},
        {"id": "WAN_MGMT-93a77aea", "severity": "medium",
         "title": "Management port 22 reachable from WAN",
         "detail": "Rule exposes 22.", "rule_ref": rid_7d},
        {"id": "HTTP_WEBGUI-webgui", "severity": "low",
         "title": "No hits rule", "detail": "No hits.", "rule_ref": rid_none},
    ]
    audit_id = run(db.execute(
        "INSERT INTO audits (created_at, snapshot_json, findings_json, review_json, kind)"
        " VALUES (?, '{}', ?, '{}', 'change')",
        (now, json.dumps(findings)), db_path=db_path,
    ))

    app = create_app(make_settings(db_path=db_path), start_background=False)
    with TestClient(app) as client:
        # Full audit view & change audit partial both show Observed lines for matching findings
        html = client.get(f"/partials/audit/{audit_id}").text
        assert "Observed: 15 connections from 2 sources in the last 24 h (last:" in html
        assert "Observed: 4 connections from 1 source in the last 7 d (last:" in html
        # Stored JSON / API audit payload has no observed field injected
        api_audit = client.get(f"/api/audit/{audit_id}").json()
        assert all("observed" not in f for f in api_audit["findings_json"])
        assert "Observed:" not in json.dumps(api_audit)

        # Dashboard audit card shows Observed under top findings
        dash_html = client.get("/partials/dashboard/audit").text
        assert "Observed: 15 connections from 2 sources in the last 24 h" in dash_html


def test_audit_without_monitoring_and_model_payload_unchanged(
    make_settings, db_path, fixture_text
):
    from fastapi.testclient import TestClient

    from app.auditor import AuditService, build_summary, run_checks, scrub_config
    from app.lemonade import LemonadeClient, MockRegistry
    from app.main import create_app
    from app.prompts import build_audit_user, build_section_user

    xml = fixture_text("config_scrubbed.xml")
    scrubbed, _ = scrub_config(xml)
    summary = build_summary(scrubbed, None)
    findings = run_checks(summary)
    prompt_before = build_audit_user(summary, findings)
    section_before = build_section_user("firewall_rules", [{"path": "x", "value": "1"}], [])

    # Register mock responses for section + review calls
    MockRegistry.register("opnsense-deep", {
        "overall_risk": "medium",
        "narrative": "Summary.",
        "prioritized_fixes": [],
        "observations": [],
    })
    lem = LemonadeClient(make_settings(db_path=db_path), db_path)
    svc = AuditService(make_settings(db_path=db_path), db_path, lem)
    audit_id = run(svc.run_audit(xml, None, mode="full"))

    # Even after running audit, model payload builders are byte-identical
    assert build_audit_user(summary, findings) == prompt_before
    assert build_section_user("firewall_rules", [{"path": "x", "value": "1"}], []) == section_before

    # Render audit when monitoring never ran -> no Observed line, no error
    app = create_app(make_settings(db_path=db_path), start_background=False)
    with TestClient(app) as client:
        resp = client.get(f"/partials/audit/{audit_id}")
        assert resp.status_code == 200
        assert "Observed:" not in resp.text
        dash = client.get("/partials/dashboard/audit")
        assert dash.status_code == 200
        assert "Observed:" not in dash.text





def test_stale_snapshot_rule_with_hits_not_listed_as_logging_off(make_settings, db_path):
    """A rule that already logged passes has logging on, whatever an older audit
    snapshot says; an unmatched UUID rule asks for an audit, not 'system or legacy'."""
    from fastapi.testclient import TestClient

    from app.main import create_app
    from app.rulehits import rules_hits_payload

    app = create_app(make_settings(db_path=db_path), start_background=False)
    now = time.time()
    s1 = run(db.create_session(now - 7200, db_path=db_path))
    run(db.close_session(s1, now - 100, db_path=db_path))
    rid_stale = "33333333-3333-3333-3333-333333333333"
    rid_new = "44444444-4444-4444-4444-444444444444"
    flat = {
        "interfaces/wan/if": "em0",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_stale}]/enabled": "1",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_stale}]/action": "pass",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_stale}]/interface": "wan",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_stale}]/log": "0",
        f"OPNsense/Firewall/Filter/rules/rule[{rid_stale}]/description": "Was silent",
    }
    _seed_flat_audit(db_path, flat, created_at=now - 60)
    run(flush_rule_hits(
        db_path,
        [
            {"rid": rid_stale, "action": "pass", "interface": "em0", "label": "Was silent",
             "count": 4, "srcs": {"203.0.113.9": 4}, "ports": {22: 4}},
            {"rid": rid_new, "action": "pass", "interface": "em0", "label": "Added later",
             "count": 2, "srcs": {"203.0.113.9": 2}, "ports": {80: 2}},
        ],
        session_id=s1, ts=now - 200,
    ))
    payload = run(rules_hits_payload(db_path, hours=24, now=now))
    assert payload["logging_off"] == []
    with TestClient(app) as client:
        html = client.get("/partials/exposure", params={"hours": 24}).text
    assert "not in your latest audit" in html
