"""Passive host inventory, seeding, MAC history, alerts, API & UI."""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app import db
from app.condenser import Condenser, RollingBaseline
from app.hosts import HostInventory, host_state
from app.notifier import DiscordNotifier
from app.opnsense import ArpEntry, InterfaceInfo, build_zone_map
from app.pipeline import Monitor, Pipeline

WEBHOOK = "https://discord.test/api/webhooks/999/TOPSECRET-HOST-HOOK"


def run(coro):
    return asyncio.run(coro)


def _make_zone_map(arp_entries=()):
    interfaces = [
        InterfaceInfo(
            device="em0",
            identifier="wan",
            description="WAN",
            status="up",
            ipv4=["203.0.113.2/24"],
        ),
        InterfaceInfo(
            device="em1",
            identifier="lan",
            description="LAN",
            status="up",
            ipv4=["192.168.1.1/24"],
        ),
        InterfaceInfo(
            device="em2",
            identifier="opt1",
            description="IOT",
            status="up",
            ipv4=["10.20.0.1/24"],
        ),
        InterfaceInfo(
            device="lo0",
            identifier="lo0",
            description="Loopback",
            status="up",
            ipv4=["127.0.0.1/8"],
        ),
    ]
    return build_zone_map(interfaces, arp_entries)


def _make_digest(zone_map, events, settings):
    c = Condenser(settings, zone_map)
    c.ingest(events)
    start = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    return c.close_window(start, start + timedelta(seconds=60), RollingBaseline(30, 10), "window")


# ---- Capture, merge, filtering, seeding, MAC history, retention, migration ----

def test_arp_and_log_merge_fills_fields_without_overwriting_known(
    make_settings, db_path, make_event
):
    settings = make_settings(db_path=db_path)
    inv = HostInventory(db_path, settings)
    now = 1_700_000_000.0

    # Seed initial table with one known device so subsequent windows produce new devices
    zm_seed = _make_zone_map([
        ArpEntry(
            ip="192.168.1.2", mac="aa:00:00:00:00:01", intf="em1",
            intf_description="LAN", hostname="nas", manufacturer="Synology",
        )
    ])
    run(inv.record_window(zm_seed, None, now=now))

    # Window 2: 192.168.1.50 arrives via firewall log only (no ARP yet)
    zm_w2 = _make_zone_map()
    d_w2 = _make_digest(
        zm_w2,
        [make_event(iface="em1", action="pass", src="192.168.1.50", dst="8.8.8.8", dport=443)],
        settings,
    )
    run(inv.record_window(zm_w2, d_w2, now=now + 60))
    row = run(db.fetchone("SELECT * FROM hosts WHERE ip = '192.168.1.50'", db_path=db_path))
    assert row["first_source"] == "log"
    assert row["mac"] == ""
    assert row["vendor"] == ""
    assert row["hostname"] == ""
    assert row["zone"] == "LAN"
    assert row["seen_windows"] == 1
    assert row["seeded"] == 0
    assert row["announced"] == 1  # webhook not configured -> marked announced

    # Window 3: 192.168.1.50 appears in BOTH ARP (with metadata) and log -> seen_windows=2 (not 3)
    zm_w3 = _make_zone_map([
        ArpEntry(
            ip="192.168.1.50", mac="AA:BB:CC:DD:EE:50", intf="em1",
            intf_description="LAN", hostname="laptop-1", manufacturer="Apple, Inc.",
        )
    ])
    run(inv.record_window(zm_w3, d_w2, now=now + 120))
    row = run(db.fetchone("SELECT * FROM hosts WHERE ip = '192.168.1.50'", db_path=db_path))
    assert row["first_source"] == "log"  # preserved
    assert row["mac"] == "aa:bb:cc:dd:ee:50"
    assert row["vendor"] == "Apple, Inc."
    assert row["hostname"] == "laptop-1"
    assert row["seen_windows"] == 2
    assert row["last_seen"] == pytest.approx(now + 120)

    # Window 4: ARP has empty hostname/vendor -> must NOT overwrite existing values
    zm_w4 = _make_zone_map([
        ArpEntry(
            ip="192.168.1.50", mac="aa:bb:cc:dd:ee:50", intf="em1",
            intf_description="LAN", hostname="", manufacturer="",
        )
    ])
    run(inv.record_window(zm_w4, None, now=now + 180))
    row = run(db.fetchone("SELECT * FROM hosts WHERE ip = '192.168.1.50'", db_path=db_path))
    assert row["hostname"] == "laptop-1"
    assert row["vendor"] == "Apple, Inc."
    assert row["seen_windows"] == 3


def test_internal_zone_and_special_address_filtering(make_settings, db_path, make_event):
    settings = make_settings(db_path=db_path)
    inv = HostInventory(db_path, settings)

    arp = [
        ArpEntry(ip="192.168.1.10", mac="00:11:22:33:44:10", intf="em1", intf_description="LAN"),
        ArpEntry(ip="10.20.0.10", mac="00:11:22:33:44:20", intf="em2", intf_description="IOT"),
        # Excluded ARP entries:
        ArpEntry(ip="192.168.1.11", mac="00:11:22:33:44:11", intf="em1", expired=True),
        ArpEntry(ip="203.0.113.1", mac="00:11:22:33:44:01", intf="em0", intf_description="WAN"),
        ArpEntry(
            ip="192.168.1.1", mac="00:11:22:33:44:00", intf="em1", intf_description="LAN"
        ),
        ArpEntry(
            ip="192.168.1.99", mac="00:11:22:33:44:99", intf="em0", intf_description="WAN"
        ),
        ArpEntry(ip="169.254.1.5", mac="00:11:22:33:44:fe", intf="em1"),  # link-local
        ArpEntry(ip="127.0.0.2", mac="00:11:22:33:44:7f", intf="lo0"),    # loopback
        ArpEntry(ip="0.0.0.0", mac="00:00:00:00:00:00", intf="em1"),
        ArpEntry(ip="224.0.0.251", mac="01:00:5e:00:00:fb", intf="em1"),  # multicast
        ArpEntry(ip="192.168.1.255", mac="ff:ff:ff:ff:ff:ff", intf="em1"),  # broadcast
    ]
    zm = _make_zone_map(arp)
    events = [
        make_event(iface="em1", action="pass", src="192.168.1.20", dst="1.1.1.1", dport=443),
        make_event(iface="em2", action="pass", src="10.20.0.20", dst="1.1.1.1", dport=443),
        # Excluded log sources:
        make_event(
            iface="em0", action="block", src="198.51.100.5", dst="203.0.113.2", dport=22
        ),
        make_event(
            iface="em1", action="block", src="172.16.99.9", dst="192.168.1.1", dport=80
        ),
        make_event(
            iface="em1", action="pass", src="192.168.1.1", dst="1.1.1.1", dport=53
        ),
        make_event(iface="em1", action="block", src="0.0.0.0", dst="255.255.255.255", dport=67),
        make_event(iface="em1", action="block", src="169.254.10.10", dst="192.168.1.1", dport=80),
        make_event(iface="em1", action="block", src="224.0.0.1", dst="192.168.1.1", dport=80),
    ]
    digest = _make_digest(zm, events, settings)
    run(inv.record_window(zm, digest, now=1_700_000_000.0))

    ips = {r["ip"]: r for r in run(db.fetchall("SELECT * FROM hosts", db_path=db_path))}
    assert set(ips) == {"192.168.1.10", "10.20.0.10", "192.168.1.20", "10.20.0.20"}
    assert ips["192.168.1.10"]["zone"] == "LAN"
    assert ips["10.20.0.10"]["zone"] == "OPT"


def test_seeding_on_empty_table_then_new_devices(make_settings, db_path):
    settings = make_settings(db_path=db_path, host_learning_hours=24)
    inv = HostInventory(db_path, settings)
    now = 1_700_000_000.0

    zm1 = _make_zone_map([
        ArpEntry(ip="192.168.1.10", mac="00:00:00:00:00:10", intf="em1"),
        ArpEntry(ip="192.168.1.11", mac="00:00:00:00:00:11", intf="em1"),
    ])
    # First window on empty table -> seeded=1, announced=1, no unannounced returned
    assert run(inv.record_window(zm1, None, now=now)) == []
    rows = run(db.fetchall("SELECT * FROM hosts ORDER BY ip", db_path=db_path))
    assert len(rows) == 2
    assert all(r["seeded"] == 1 and r["announced"] == 1 for r in rows)
    assert all(host_state(r, now + 60) == "learning" for r in rows)

    # Second window discovers 192.168.1.12 -> seeded=0, unannounced
    zm2 = _make_zone_map([
        ArpEntry(ip="192.168.1.10", mac="00:00:00:00:00:10", intf="em1"),
        ArpEntry(ip="192.168.1.12", mac="00:00:00:00:00:12", intf="em1"),
    ])
    new_rows = run(inv.record_window(zm2, None, now=now + 60))
    assert [r["ip"] for r in new_rows] == ["192.168.1.12"]
    row12 = run(db.fetchone("SELECT * FROM hosts WHERE ip = '192.168.1.12'", db_path=db_path))
    assert row12["seeded"] == 0
    assert row12["learning_until"] == pytest.approx(now + 60 + 24 * 3600)
    assert host_state(row12, now + 120) == "new"


def test_cap_evicts_oldest_last_seen(make_settings, db_path):
    settings = make_settings(db_path=db_path, hosts_max=3)
    inv = HostInventory(db_path, settings)
    now = 1_700_000_000.0

    for i, offset in enumerate((10, 20, 30), start=1):
        zm = _make_zone_map([ArpEntry(ip=f"192.168.1.{i}", mac=f"00:00:00:00:00:0{i}", intf="em1")])
        run(inv.record_window(zm, None, now=now + offset))

    # Add 4th host -> oldest (192.168.1.1, last_seen=now+10) evicted
    zm4 = _make_zone_map([ArpEntry(ip="192.168.1.4", mac="00:00:00:00:00:04", intf="em1")])
    run(inv.record_window(zm4, None, now=now + 40))

    ips = {r["ip"] for r in run(db.fetchall("SELECT ip FROM hosts", db_path=db_path))}
    assert ips == {"192.168.1.2", "192.168.1.3", "192.168.1.4"}


def test_mac_change_recorded_bounded_last_three(make_settings, db_path):
    settings = make_settings(db_path=db_path)
    inv = HostInventory(db_path, settings)
    now = 1_700_000_000.0

    macs = [
        "00:00:00:00:00:01",
        "00:00:00:00:00:02",
        "00:00:00:00:00:03",
        "00:00:00:00:00:04",
        "00:00:00:00:00:05",
    ]
    for idx, mac in enumerate(macs):
        zm = _make_zone_map([
            ArpEntry(ip="192.168.1.50", mac=mac, intf="em1", manufacturer=f"Vendor{idx}")
        ])
        run(inv.record_window(zm, None, now=now + idx * 60))

    row = run(db.fetchone(
        "SELECT mac, vendor, mac_history FROM hosts WHERE ip = '192.168.1.50'",
        db_path=db_path,
    ))
    assert row["mac"] == "00:00:00:00:00:05"
    assert row["vendor"] == "Vendor4"
    history = json.loads(row["mac_history"])
    assert len(history) == 3
    assert [h["new_mac"] for h in history] == macs[2:]


def test_retention_prunes_old_hosts_and_respects_zero(db_path):
    now = 1_700_000_000.0
    run(db.execute(
        "INSERT INTO hosts (ip, first_seen, last_seen, first_source, learning_until)"
        " VALUES ('192.168.1.10', ?, ?, 'arp', 0)",
        (now - 100 * db.DAY_SEC, now - 91 * db.DAY_SEC),
        db_path=db_path,
    ))
    run(db.execute(
        "INSERT INTO hosts (ip, first_seen, last_seen, first_source, learning_until)"
        " VALUES ('192.168.1.20', ?, ?, 'arp', 0)",
        (now - 100 * db.DAY_SEC, now - 10 * db.DAY_SEC),
        db_path=db_path,
    ))
    disabled = run(db.prune(db_path, now, hosts_days=0))
    assert disabled["hosts"] == 0
    counts = run(db.prune(db_path, now, hosts_days=90))
    assert counts["hosts"] == 1
    remaining = run(db.fetchall("SELECT ip FROM hosts", db_path=db_path))
    assert [r["ip"] for r in remaining] == ["192.168.1.20"]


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
    db.init_db(path)

    tables = {
        r["name"]
        for r in run(db.fetchall("SELECT name FROM sqlite_master WHERE type='table'", db_path=path))
    }
    assert "hosts" in tables
    indexes = {
        r["name"]
        for r in run(db.fetchall("SELECT name FROM sqlite_master WHERE type='index'", db_path=path))
    }
    assert "idx_hosts_last_seen" in indexes


def test_monitor_hook_failure_never_breaks_polling_and_digest_unchanged(
    make_settings, db_path, make_event, monkeypatch
):
    settings = make_settings(db_path=db_path)
    zm = _make_zone_map([ArpEntry(ip="192.168.1.10", mac="00:11:22:33:44:10", intf="em1")])
    events = [make_event(iface="em1", action="pass", src="192.168.1.50", dst="8.8.8.8", dport=443)]

    class _FakeLem:
        pass

    class _FakeNotifier:
        async def maybe_send(self, incident):
            return False

        async def send_new_devices(self, hosts):
            return False

    pipeline = Pipeline(settings, db_path, _FakeLem(), _FakeNotifier())

    async def source():
        return events

    async def context():
        return zm

    mon = Monitor(settings, db_path, source, context, pipeline)
    run(mon.tick())

    async def broken_record(*args, **kwargs):
        raise RuntimeError("boom secret")

    monkeypatch.setattr(mon.hosts, "record_window", broken_record)
    # Must not raise
    run(mon.close_and_process())
    assert mon._failures == 0
    assert mon._poll_gap is False

    # Digest output is identical whether host tracking is on or off
    w_track = run(db.fetchone(
        "SELECT digest_json FROM windows ORDER BY id DESC LIMIT 1", db_path=db_path
    ))
    d_track = json.loads(w_track["digest_json"])
    settings_off = make_settings(db_path=db_path, host_tracking=False)
    mon_off = Monitor(settings_off, db_path, source, context, pipeline)
    run(mon_off.tick())
    run(mon_off.close_and_process())
    w_notrack = run(db.fetchone(
        "SELECT digest_json FROM windows ORDER BY id DESC LIMIT 1", db_path=db_path
    ))
    d_notrack = json.loads(w_notrack["digest_json"])
    d_track["window"] = {}
    d_notrack["window"] = {}
    assert d_track == d_notrack

    # With host_tracking=False on a clean DB, nothing is captured
    db_off = db_path + ".off"
    db.init_db(db_off)
    inv_off = HostInventory(db_off, settings_off)
    assert run(inv_off.record_window(zm, None)) == []
    assert run(db.fetchall("SELECT * FROM hosts", db_path=db_off)) == []


# ---- New-device alerts ----

def _make_notifier(make_settings, db_path, handler, **settings_kw):
    settings = make_settings(discord_webhook_url=WEBHOOK, **settings_kw)
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return settings, DiscordNotifier(settings, db_path, http=http)


def test_batched_new_device_alert_gt10_bypasses_severity_and_no_llm_or_incident(
    make_settings, db_path
):
    calls = []

    def handler(request):
        assert str(request.url) == WEBHOOK
        calls.append(json.loads(request.content))
        return httpx.Response(204)

    settings, notifier = _make_notifier(
        make_settings, db_path, handler, discord_min_severity="critical"
    )

    # Seed first so subsequent window triggers new devices
    inv = HostInventory(db_path, settings)
    zm_seed = _make_zone_map([ArpEntry(ip="192.168.1.2", mac="00:00:00:00:00:02", intf="em1")])
    run(inv.record_window(zm_seed, None, notifier=notifier, now=1_700_000_000.0))
    assert calls == []

    # Discover 12 devices in one window
    arp = [
        ArpEntry(
            ip=f"192.168.1.{10 + i}",
            mac=f"00:11:22:33:44:{10 + i:02x}",
            intf="em1",
            intf_description="LAN",
            hostname=f"dev-{i}" if i == 0 else "",
            manufacturer="Acme Corp",
        )
        for i in range(12)
    ]
    zm_new = _make_zone_map(arp)
    run(inv.record_window(zm_new, None, notifier=notifier, now=1_700_000_060.0))

    # Exactly ONE Discord message, bypassing discord_min_severity="critical"
    assert len(calls) == 1
    embed = calls[0]["embeds"][0]
    assert "12 new devices" in embed["title"]
    desc = embed["description"]
    assert "192.168.1.10" in desc
    assert "dev-0" in desc
    assert "00:11:22:33:44:0a" in desc
    assert "Acme Corp" in desc
    assert "LAN" in desc
    assert "via arp" in desc
    assert "and 2 more" in desc
    assert "192.168.1.21" not in desc  # capped at 10

    # No incident rows, no LLM calls
    assert run(db.fetchall("SELECT * FROM incidents", db_path=db_path)) == []
    assert run(db.fetchall("SELECT * FROM llm_usage", db_path=db_path)) == []
    # All marked announced=1
    unann = run(db.fetchall("SELECT ip FROM hosts WHERE announced = 0", db_path=db_path))
    assert unann == []


def test_new_device_alerts_disabled_or_no_webhook_marks_announced(make_settings, db_path):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(204)

    # 1. NEW_DEVICE_ALERTS=false
    s_off, n_off = _make_notifier(make_settings, db_path, handler, new_device_alerts=False)
    inv_off = HostInventory(db_path, s_off)
    run(inv_off.record_window(
        _make_zone_map([ArpEntry(ip="192.168.1.2", mac="00:00:00:00:00:02", intf="em1")]),
        None, notifier=n_off, now=1_700_000_000.0,
    ))
    run(inv_off.record_window(
        _make_zone_map([ArpEntry(ip="192.168.1.3", mac="00:00:00:00:00:03", intf="em1")]),
        None, notifier=n_off, now=1_700_000_060.0,
    ))
    assert calls == []
    row3 = run(db.fetchone("SELECT announced FROM hosts WHERE ip = '192.168.1.3'", db_path=db_path))
    assert row3["announced"] == 1

    # 2. No webhook configured
    s_noweb = make_settings(db_path=db_path, discord_webhook_url="", new_device_alerts=True)
    n_noweb = DiscordNotifier(
        s_noweb, db_path, http=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )
    inv_noweb = HostInventory(db_path, s_noweb)
    run(inv_noweb.record_window(
        _make_zone_map([ArpEntry(ip="192.168.1.4", mac="00:00:00:00:00:04", intf="em1")]),
        None, notifier=n_noweb, now=1_700_000_120.0,
    ))
    assert calls == []
    row4 = run(db.fetchone("SELECT announced FROM hosts WHERE ip = '192.168.1.4'", db_path=db_path))
    assert row4["announced"] == 1


def test_new_device_alert_failure_retries_up_to_3_times_and_hides_url(
    make_settings, db_path, caplog
):
    attempts = []

    def failing_handler(request):
        attempts.append(request)
        raise httpx.ConnectError(f"cannot reach {request.url}", request=request)

    settings, notifier = _make_notifier(make_settings, db_path, failing_handler)
    inv = HostInventory(db_path, settings)

    # Seed
    run(inv.record_window(
        _make_zone_map([ArpEntry(ip="192.168.1.2", mac="00:00:00:00:00:02", intf="em1")]),
        None, notifier=notifier, now=1_700_000_000.0,
    ))

    zm = _make_zone_map([ArpEntry(ip="192.168.1.99", mac="00:00:00:00:00:99", intf="em1")])
    sql_ann = "SELECT announced, announce_attempts FROM hosts WHERE ip = '192.168.1.99'"
    with caplog.at_level(logging.DEBUG):
        # Attempt 1 -> stays unannounced
        run(inv.record_window(zm, None, notifier=notifier, now=1_700_000_060.0))
        row = run(db.fetchone(sql_ann, db_path=db_path))
        assert row["announced"] == 0 and row["announce_attempts"] == 1

        # Attempt 2 -> stays unannounced
        run(inv.record_window(zm, None, notifier=notifier, now=1_700_000_120.0))
        row = run(db.fetchone(sql_ann, db_path=db_path))
        assert row["announced"] == 0 and row["announce_attempts"] == 2

        # Attempt 3 -> gives up and marks announced=1
        run(inv.record_window(zm, None, notifier=notifier, now=1_700_000_180.0))
        row = run(db.fetchone(sql_ann, db_path=db_path))
        assert row["announced"] == 1 and row["announce_attempts"] == 3

        # Attempt 4 -> no further HTTP call
        run(inv.record_window(zm, None, notifier=notifier, now=1_700_000_240.0))

    assert len(attempts) == 3
    assert "TOPSECRET-HOST-HOOK" not in caplog.text


# ---- API, Hosts page, Dashboard card, Settings round-trip, Docs/Compose ----

def _seed_host(
    db_path,
    ip: str,
    *,
    mac: str = "00:11:22:33:44:55",
    vendor: str = "Acme",
    hostname: str = "",
    zone: str = "LAN",
    first_seen: float,
    last_seen: float,
    first_source: str = "arp",
    seen_windows: int = 1,
    learning_until: float = 0.0,
    seeded: int = 0,
    announced: int = 1,
    mac_history: list | None = None,
):
    run(db.execute(
        "INSERT INTO hosts (ip, mac, vendor, hostname, zone, first_seen, last_seen,"
        " first_source, seen_windows, learning_until, seeded, announced, mac_history)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            ip, mac, vendor, hostname, zone, first_seen, last_seen,
            first_source, seen_windows, learning_until, seeded, announced,
            json.dumps(mac_history or []),
        ),
        db_path=db_path,
    ))


def test_api_hosts_filters_limits_states_and_learning_zero(make_settings, db_path):
    from fastapi.testclient import TestClient

    from app.main import create_app

    now = time.time()
    # 1. new (first_seen < 24h, seeded=0)
    _seed_host(
        db_path, "192.168.1.10", hostname="phone", vendor="Apple", zone="LAN",
        first_seen=now - 3600, last_seen=now - 60, learning_until=now + 20 * 3600,
        seeded=0,
    )
    # 2. learning (seeded=1, now < learning_until)
    _seed_host(
        db_path, "192.168.1.20", hostname="nas", vendor="Synology", zone="LAN",
        first_seen=now - 3600, last_seen=now - 60, learning_until=now + 20 * 3600,
        seeded=1,
    )
    # 3. ready (seeded=1, first_seen beyond 24h)
    _seed_host(
        db_path, "10.20.0.30", hostname="cam", vendor="Axis", zone="OPT",
        first_seen=now - 25 * 3600, last_seen=now - 60, learning_until=now - 3600,
        seeded=1,
    )
    # 4. quiet (not seen for 7d)
    _seed_host(
        db_path, "192.168.1.40", hostname="printer", vendor="Brother", zone="LAN",
        first_seen=now - 20 * 86400, last_seen=now - 8 * 86400, learning_until=0.0,
        seeded=1,
    )

    app = create_app(
        make_settings(db_path=db_path, host_learning_hours=24),
        start_background=False,
    )
    with TestClient(app) as client:
        resp = client.get("/api/hosts")
        assert resp.status_code == 200
        body = resp.json()
        assert body["summary"] == {"total": 4, "new_24h": 1, "learning": 1, "quiet_7d": 1}
        by_ip = {h["ip"]: h for h in body["hosts"]}
        assert by_ip["192.168.1.10"]["state"] == "new"
        assert by_ip["192.168.1.20"]["state"] == "learning"
        assert by_ip["10.20.0.30"]["state"] == "ready"
        assert by_ip["192.168.1.40"]["state"] == "quiet"

        # Filters: zone, state, q, limit, offset
        opt = client.get("/api/hosts", params={"zone": "OPT"}).json()
        assert [h["ip"] for h in opt["hosts"]] == ["10.20.0.30"]
        assert opt["summary"]["total"] == 4  # summary stays unfiltered

        only_new = client.get("/api/hosts", params={"state": "new"}).json()
        assert [h["ip"] for h in only_new["hosts"]] == ["192.168.1.10"]

        search = client.get("/api/hosts", params={"q": "synology"}).json()
        assert [h["ip"] for h in search["hosts"]] == ["192.168.1.20"]

        paged = client.get("/api/hosts", params={"limit": 2, "offset": 1}).json()
        assert len(paged["hosts"]) == 2

        # Validation
        assert client.get("/api/hosts", params={"state": "invalid"}).status_code == 422
        assert client.get("/api/hosts", params={"limit": 0}).status_code == 422
        assert client.get("/api/hosts", params={"limit": 501}).status_code == 422
        assert client.get("/api/hosts", headers={"Host": "evil.test"}).status_code == 400

        # Lowering HOST_LEARNING_HOURS to 0 flips the learning host to ready immediately
        assert client.post("/api/settings", json={"host_learning_hours": 0}).status_code == 200
        after_zero = client.get("/api/hosts").json()
        assert after_zero["summary"]["learning"] == 0
        assert {h["ip"]: h["state"] for h in after_zero["hosts"]}["192.168.1.20"] == "ready"


def test_host_state_learning_hours_and_none_fallback():
    now = 1_700_000_000.0
    row = {
        "first_seen": now - 2 * 3600,
        "last_seen": now - 60,
        "learning_until": now + 22 * 3600,
        "seeded": 1,
    }
    # learning_hours=None falls back to stored learning_until
    assert host_state(row, now) == "learning"
    assert host_state(row, now + 23 * 3600) == "ready"
    # Explicit hours override stored column in both directions
    assert host_state(row, now, learning_hours=1) == "ready"
    assert host_state(row, now, learning_hours=0) == "ready"
    assert host_state(row, now, learning_hours=48) == "learning"
    stale_stored = {**row, "first_seen": now - 30 * 3600, "learning_until": 0.0}
    assert host_state(stale_stored, now) == "ready"  # fallback uses stored 0.0
    assert host_state(stale_stored, now, learning_hours=48) == "learning"


def test_hosts_page_and_dashboard_use_current_learning_hours(make_settings, db_path):
    from fastapi.testclient import TestClient

    from app.main import create_app

    now = time.time()
    run(db.create_session(now - 7200, db_path=db_path))
    _seed_host(
        db_path, "192.168.1.77", hostname="nas", zone="LAN",
        first_seen=now - 2 * 3600, last_seen=now - 30,
        learning_until=now + 22 * 3600, seeded=1,
    )
    app = create_app(
        make_settings(db_path=db_path, host_learning_hours=24, host_baseline_min_windows=0),
        start_background=False,
    )
    with TestClient(app) as client:
        # Initially 24h -> learning
        html = client.get("/hosts").text
        assert "Learning: 1" in html
        assert ">learning</span>" in html
        assert "learning until" in html
        assert "1 learning" in client.get("/").text

        # Lowering to 1h flips existing host learning -> ready
        assert client.post("/api/settings", json={"host_learning_hours": 1}).status_code == 200
        lowered = client.get("/hosts").text
        assert "Learning: 0" in lowered
        assert ">ready</span>" in lowered
        assert "Behaviour flags active" in lowered
        assert "0 learning" in client.get("/").text

        # Raising to 48h puts it back in learning
        assert client.post("/api/settings", json={"host_learning_hours": 48}).status_code == 200
        raised = client.get("/hosts").text
        assert "Learning: 1" in raised
        assert ">learning</span>" in raised

        # 0h shows Learning until: none
        assert client.post("/api/settings", json={"host_learning_hours": 0}).status_code == 200
        zero = client.get("/hosts").text
        assert "Learning: 0" in zero
        assert ">ready</span>" in zero
        assert ">none<" in zero


def test_hosts_page_states_nav_chevron_layout_and_dashboard_card(make_settings, db_path):
    from fastapi.testclient import TestClient

    from app.main import create_app

    # 1. Tracking off -> Hosts page explains it is off, Dashboard hides Hosts card
    app_off = create_app(
        make_settings(db_path=db_path, host_tracking=False), start_background=False
    )
    with TestClient(app_off) as client:
        html = client.get("/hosts").text
        assert "Host tracking is disabled" in html
        dash = client.get("/").text
        assert "Hosts:" not in dash

    # 2. Tracking on, monitoring never ran
    app_empty = create_app(
        make_settings(db_path=db_path, host_tracking=True, host_learning_hours=0),
        start_background=False,
    )
    with TestClient(app_empty) as client:
        html = client.get("/hosts").text
        exp_idx = html.index('href="/exposure"')
        hosts_idx = html.index('href="/hosts"')
        set_idx = html.index('href="/settings"')
        assert exp_idx < hosts_idx < set_idx
        assert (
            "Devices SecWatch has seen on your network,"
            " from the ARP table and firewall logs."
        ) in html
        assert "off (0 h)" in html
        assert "Monitoring has not run yet" in html
        assert "demo" not in html.lower()
        assert "min-w-[" not in html and "overflow-x-auto" not in html

    # 3. Populated hosts + session -> chevron details, MAC history, dashboard count
    now = time.time()
    run(db.create_session(now - 600, db_path=db_path))
    _seed_host(
        db_path, "192.168.1.50", mac="00:11:22:33:44:50", vendor="Apple",
        hostname="workstation", zone="LAN", first_seen=now - 300, last_seen=now - 30,
        first_source="arp", seen_windows=7, learning_until=now + 24 * 3600, seeded=0,
        mac_history=[{
            "old_mac": "00:11:22:33:44:01",
            "new_mac": "00:11:22:33:44:50",
            "ts": now - 100,
        }],
    )
    _seed_host(
        db_path, "192.168.1.60", mac="00:11:22:33:44:60", vendor="Intel",
        hostname="server", zone="LAN", first_seen=now - 300, last_seen=now - 30,
        first_source="log", seen_windows=3, learning_until=now + 24 * 3600, seeded=1,
    )
    app = create_app(make_settings(db_path=db_path, host_tracking=True), start_background=False)
    with TestClient(app) as client:
        html = client.get("/hosts").text
        assert "workstation" in html
        assert "192.168.1.50" in html
        assert "00:11:22:33:44:50" in html
        assert "Apple" in html
        assert "<details" in html and "chevron" in html
        assert "Seen windows:" in html and ">7<" in html
        assert "00:11:22:33:44:01 → 00:11:22:33:44:50" in html
        assert "min-w-[" not in html and "overflow-x-auto" not in html
        assert "demo" not in html.lower()

        dash = client.get("/").text
        assert "Hosts: 2 known, 1 new in the last 24 h, 1 learning" in dash
        assert 'href="/hosts"' in dash


def test_host_settings_round_trip_and_compose_consistency(make_settings, db_path):
    from pathlib import Path

    import yaml
    from fastapi.testclient import TestClient

    from app.main import create_app

    app = create_app(make_settings(db_path=db_path), start_background=False)
    with TestClient(app) as client:
        # API round-trip (HOST_LEARNING_HOURS=0 allowed)
        resp = client.post("/api/settings", json={
            "host_tracking": False,
            "host_learning_hours": 0,
            "new_device_alerts": False,
        })
        assert resp.status_code == 200
        rt = resp.json()["runtime"]
        assert rt["host_tracking"] is False
        assert rt["host_learning_hours"] == 0
        assert rt["new_device_alerts"] is False

        # Form partial round-trip re-enables tracking and sets hours=12
        form = client.post("/partials/settings", data={
            "host_tracking": "true",
            "host_learning_hours": "12",
            "new_device_alerts": "true",
        })
        assert "Settings saved" in form.text

    # Persisted across app restart
    app2 = create_app(make_settings(db_path=db_path), start_background=False)
    with TestClient(app2) as client:
        pub = client.get("/api/settings").json()
        assert pub["host_tracking"] is True
        assert pub["host_learning_hours"] == 12
        assert pub["new_device_alerts"] is True

    # Code defaults / docs consistency for all 5 new settings (optional, not in compose)
    from app.config import INTERNAL_SETTINGS, Settings

    root = Path(__file__).resolve().parent.parent
    compose = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    env = compose["services"]["secwatch"]["environment"]
    config_md = (root / "docs" / "CONFIGURATION.md").read_text(encoding="utf-8")
    for var in (
        "HOST_TRACKING",
        "HOST_LEARNING_HOURS",
        "NEW_DEVICE_ALERTS",
        "HOSTS_MAX",
        "RETENTION_HOSTS_DAYS",
    ):
        assert var.lower() in Settings.model_fields, f"{var} missing from Settings"
        assert var not in env, f"optional setting {var} should not be in docker-compose.yml"
        if var.lower() in INTERNAL_SETTINGS:
            assert f"| `{var}` |" not in config_md, (
                f"internal setting {var} should not be in docs/CONFIGURATION.md"
            )
        else:
            assert f"`{var}`" in config_md, f"{var} missing from docs/CONFIGURATION.md"

