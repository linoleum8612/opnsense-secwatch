"""Per-host behaviour profile, new_dest_port / host_fanout flags.

The gatekeeper's default call must stay byte-identical (pinned by a
snapshot recorded before the extra_flags parameter existed).
Parts 1–2: profile learn/evaluate, eligibility, pipeline wiring, Discord.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest

from app import db
from app.condenser import Condenser, RollingBaseline, gatekeeper
from app.hosts import HostProfiler
from app.notifier import UNKNOWN_MEDIUM_FLAGS, DiscordNotifier
from app.pipeline import Monitor, Pipeline

SNAPSHOT = Path(__file__).parent / "fixtures" / "gatekeeper_default_snapshot.json"
START = datetime(2026, 12, 1, 9, 0, 0)
END = START + timedelta(seconds=60)
NOW = 1_700_000_000.0


def run(coro):
    return asyncio.run(coro)


def snapshot_events(make_event):
    """Fixed event list behind the pinned gatekeeper snapshot."""
    events = []
    events += [
        make_event(src="192.168.1.50", dst="10.10.50.10", proto="tcp",
                   iface="em1", action="block", dport=1000 + i)
        for i in range(20)
    ]
    events += [
        make_event(src="192.168.1.60", dst="10.10.50.20", proto="tcp",
                   iface="em1", action="pass", dport=445)
        for _ in range(4)
    ]
    events += [
        make_event(src="10.10.9.9", dst="10.10.100.67", proto="tcp", dport=p)
        for p in range(3000, 3025)
    ]
    events += [
        make_event(src="10.10.9.8", dst="10.10.100.67", proto="tcp",
                   dport=22, action="pass")
        for _ in range(20)
    ]
    events += [
        make_event(src="10.10.9.7", dst="10.10.50.30", proto="tcp",
                   dport=8080, action="block")
        for _ in range(3)
    ]
    return events


def _warm_baseline():
    baseline = RollingBaseline(30, 10)
    for _ in range(10):
        baseline.update(10)
    return baseline


def _snapshot_inputs(make_settings, zone_map, make_event):
    settings = make_settings()
    baseline = _warm_baseline()
    condenser = Condenser(settings, zone_map)
    condenser.ingest(snapshot_events(make_event))
    digest = condenser.close_window(START, END, baseline, "window")
    return digest, settings, baseline


def _as_json(digest, candidates):
    return {
        "digest": json.loads(digest.model_dump_json(by_alias=True)),
        "candidates": [
            json.loads(c.model_dump_json(by_alias=True)) for c in candidates
        ],
    }


def test_gatekeeper_default_call_byte_identical(make_settings, zone_map, make_event):
    """Pitfall guard: same fixed events → identical digest, flags and candidates
    whether extra_flags is omitted, None or empty (snapshot recorded before host flags)."""
    expected = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    digest, settings, baseline = _snapshot_inputs(make_settings, zone_map, make_event)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert _as_json(digest, candidates) == expected
    assert digest.flags == expected["digest"]["flags"]
    for extra in (None, {}):
        digest2, settings2, baseline2 = _snapshot_inputs(
            make_settings, zone_map, make_event
        )
        candidates2 = gatekeeper(
            digest2, settings2, zone_map, baseline2, extra_flags=extra
        )
        assert _as_json(digest2, candidates2) == expected


# ---- shared helpers for profiler tests ----

def _digest(zone_map, events, settings):
    condenser = Condenser(settings, zone_map)
    condenser.ingest(events)
    return condenser.close_window(START, END, RollingBaseline(30, 10), "window")


def _pass_events(make_event, src="192.168.1.50", ports=(443,), dst_base="10.10.50",
                 n_ips=1, proto="tcp", action="pass", iface="em1"):
    return [
        make_event(src=src, dst=f"{dst_base}.{10 + i}", proto=proto, iface=iface,
                   action=action, dport=p)
        for p in ports
        for i in range(n_ips)
    ]


def _seed_inventory(
    db_path, ip, *, now=NOW, first_seen=None, learning_until=0.0, seen_windows=12
):
    run(db.execute(
        "INSERT INTO hosts (ip, first_seen, last_seen, first_source, seen_windows,"
        " learning_until, seeded, announced)"
        " VALUES (?, ?, ?, 'log', ?, ?, 1, 1)",
        (ip, now - 86400 if first_seen is None else first_seen,
         now - 60, seen_windows, learning_until),
        db_path=db_path,
    ))


def _seed_samples(db_path, ip, samples):
    run(db.execute(
        "INSERT INTO host_samples (ip, samples_json) VALUES (?, ?)"
        " ON CONFLICT(ip) DO UPDATE SET samples_json = excluded.samples_json",
        (ip, json.dumps(samples)),
        db_path=db_path,
    ))


# ---- learn — pass-only, internal-only, exclusions, caps, retention ----

def test_learn_pass_only_internal_only_and_excluded_destinations(
    make_settings, db_path, make_event, zone_map
):
    settings = make_settings(db_path=db_path)
    profiler = HostProfiler(db_path, settings)
    lan = "192.168.1.50"
    for ip in (lan, "10.10.9.9"):
        _seed_inventory(db_path, ip, now=NOW)
    events = [
        # Counts: passed, internal source, internet + internal destinations.
        make_event(src=lan, dst="10.10.50.10", proto="tcp", iface="em1",
                   action="pass", dport=443),
        make_event(src=lan, dst="192.168.1.60", proto="tcp", iface="em1",
                   action="pass", dport=445),
        make_event(src=lan, dst="10.10.50.11", proto="udp", iface="em1",
                   action="pass", dport=53),
        # Blocked flows never count.
        make_event(src=lan, dst="10.10.50.12", proto="tcp", iface="em1",
                   action="block", dport=22),
        # Excluded destinations never count.
        make_event(src=lan, dst="192.168.1.1", proto="tcp", iface="em1",
                   action="pass", dport=8443),  # firewall IP
        make_event(src=lan, dst="192.168.1.255", proto="udp", iface="em1",
                   action="pass", dport=137),  # broadcast
        make_event(src=lan, dst="224.0.0.251", proto="udp", iface="em1",
                   action="pass", dport=5353),  # multicast
        make_event(src=lan, dst="127.0.0.2", proto="tcp", iface="em1",
                   action="pass", dport=9999),  # loopback
        # WAN source never counts.
        make_event(src="10.10.9.9", dst="192.168.1.60", proto="tcp",
                   action="pass", dport=22),
    ]
    digest = _digest(zone_map, events, settings)
    run(profiler.learn(digest, zone_map, NOW))

    rows = run(db.fetchall(
        "SELECT ip, key, hits FROM host_profile ORDER BY ip, key", db_path=db_path
    ))
    assert [(r["ip"], r["key"]) for r in rows] == [
        (lan, "tcp/443"), (lan, "tcp/445"), (lan, "udp/53"),
    ]
    assert all(r["hits"] == 1 for r in rows)
    samples = run(db.fetchall("SELECT * FROM host_samples", db_path=db_path))
    assert len(samples) == 1 and samples[0]["ip"] == lan
    assert json.loads(samples[0]["samples_json"]) == [3]

    # Second window: hits accumulate, first_seen preserved.
    run(profiler.learn(digest, zone_map, NOW + 60))
    row = run(db.fetchone(
        "SELECT * FROM host_profile WHERE ip = ? AND key = 'tcp/443'",
        (lan,), db_path=db_path,
    ))
    assert row["hits"] == 2
    assert row["first_seen"] == pytest.approx(NOW)
    assert row["last_seen"] == pytest.approx(NOW + 60)


def test_learn_ignores_ephemeral_ports(make_settings, db_path, make_event, zone_map):
    settings = make_settings(db_path=db_path)
    profiler = HostProfiler(db_path, settings)
    lan = "192.168.1.50"
    _seed_inventory(db_path, lan, now=NOW)
    events = _pass_events(make_event, ports=(49151, 49152, 60000))
    digest = _digest(zone_map, events, settings)
    run(profiler.learn(digest, zone_map, NOW))
    rows = run(db.fetchall("SELECT key FROM host_profile", db_path=db_path))
    assert [r["key"] for r in rows] == ["tcp/49151"]


def test_learn_skips_uninventoried_sources_and_samples_roll_30(
    make_settings, db_path, make_event, zone_map
):
    settings = make_settings(db_path=db_path)
    profiler = HostProfiler(db_path, settings)
    lan = "192.168.1.50"
    events = _pass_events(make_event, n_ips=2)
    digest = _digest(zone_map, events, settings)
    # Not in hosts yet -> nothing learned.
    run(profiler.learn(digest, zone_map, NOW))
    assert run(db.fetchall("SELECT * FROM host_profile", db_path=db_path)) == []
    assert run(db.fetchall("SELECT * FROM host_samples", db_path=db_path)) == []

    # Once inventoried, learned; samples keep only the last 30 windows.
    _seed_inventory(db_path, lan, now=NOW)
    for i in range(35):
        run(profiler.learn(digest, zone_map, NOW + i * 60))
    row = run(db.fetchone(
        "SELECT samples_json FROM host_samples WHERE ip = ?", (lan,), db_path=db_path
    ))
    assert json.loads(row["samples_json"]) == [2] * 30


def test_profile_port_cap_evicts_oldest_last_seen(
    make_settings, db_path, make_event, zone_map
):
    settings = make_settings(db_path=db_path, host_profile_max_ports=3)
    profiler = HostProfiler(db_path, settings)
    lan = "192.168.1.50"
    _seed_inventory(db_path, lan, now=NOW)
    for i, port in enumerate((1000, 1001, 1002)):
        digest = _digest(zone_map, _pass_events(make_event, ports=(port,)), settings)
        run(profiler.learn(digest, zone_map, NOW + i * 60))
    # Touch the oldest key so it survives; 1001 becomes the oldest.
    digest = _digest(zone_map, _pass_events(make_event, ports=(1000, 1003)), settings)
    run(profiler.learn(digest, zone_map, NOW + 180))
    rows = run(db.fetchall(
        "SELECT key FROM host_profile WHERE ip = ? ORDER BY key", (lan,), db_path=db_path
    ))
    assert [r["key"] for r in rows] == ["tcp/1000", "tcp/1002", "tcp/1003"]


def test_retention_deletes_profile_and_samples_of_pruned_hosts(
    make_settings, db_path, make_event, zone_map
):
    settings = make_settings(db_path=db_path)
    profiler = HostProfiler(db_path, settings)
    old, fresh = "192.168.1.50", "192.168.1.60"
    for ip, last in ((old, NOW - 91 * db.DAY_SEC), (fresh, NOW - 60)):
        run(db.execute(
            "INSERT INTO hosts (ip, first_seen, last_seen, first_source,"
            " learning_until, seeded, announced) VALUES (?, ?, ?, 'log', 0, 1, 1)",
            (ip, NOW - 100 * db.DAY_SEC, last), db_path=db_path,
        ))
        digest = _digest(zone_map, _pass_events(make_event, src=ip), settings)
        run(profiler.learn(digest, zone_map, NOW))
    disabled = run(db.prune(db_path, NOW, hosts_days=0))
    assert disabled["hosts"] == 0
    counts = run(db.prune(db_path, NOW, hosts_days=90))
    assert counts["hosts"] == 1
    for table in ("host_profile", "host_samples"):
        rows = run(db.fetchall(f"SELECT ip FROM {table}", db_path=db_path))
        assert [r["ip"] for r in rows] == [fresh], table


def test_host_tracking_false_disables_profiling(
    make_settings, db_path, make_event, zone_map
):
    settings = make_settings(db_path=db_path, host_tracking=False,
                             host_baseline_min_windows=1, host_new_port_min=1)
    profiler = HostProfiler(db_path, settings)
    lan = "192.168.1.50"
    _seed_inventory(db_path, lan, now=NOW)
    _seed_samples(db_path, lan, [1] * 10)
    digest = _digest(zone_map, _pass_events(make_event, ports=(443, 8443, 9000)), settings)
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {}
    run(profiler.learn(digest, zone_map, NOW))
    assert run(db.fetchall("SELECT * FROM host_profile", db_path=db_path)) == []
    row = run(db.fetchone(
        "SELECT samples_json FROM host_samples WHERE ip = ?", (lan,), db_path=db_path
    ))
    assert json.loads(row["samples_json"]) == [1] * 10  # untouched


# ---- new_dest_port ----

def _seed_profile_ports(db_path, ip, keys, *, now=NOW, hits=5):
    for key in keys:
        run(db.execute(
            "INSERT INTO host_profile (ip, kind, key, first_seen, last_seen, hits)"
            " VALUES (?, 'port', ?, ?, ?, ?)",
            (ip, key, now - 86400, now - 60, hits), db_path=db_path,
        ))


def _eligible_host(
    db_path, ip, *, samples=None, first_seen=None, learning_until=0.0
):
    _seed_inventory(db_path, ip, first_seen=first_seen, learning_until=learning_until)
    _seed_samples(db_path, ip, [1] * 10 if samples is None else samples)


def test_new_dest_port_threshold_and_known_and_ephemeral_ports(
    make_settings, db_path, make_event, zone_map
):
    settings = make_settings(db_path=db_path)
    profiler = HostProfiler(db_path, settings)
    lan = "192.168.1.50"
    _eligible_host(db_path, lan)
    _seed_profile_ports(db_path, lan, ["tcp/443"])

    # Below threshold: 2 unknown ports (443 is known, 50000 is ephemeral).
    events = _pass_events(make_event, ports=(443, 8080, 8081, 50000))
    digest = _digest(zone_map, events, settings)
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {}

    # At threshold: 3 unknown ports.
    events = _pass_events(make_event, ports=(443, 8080, 8081, 8082, 50000, 60000))
    digest = _digest(zone_map, events, settings)
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {lan: ["new_dest_port"]}

    # Once learned, the same ports are no longer new.
    run(profiler.learn(digest, zone_map, NOW + 60))
    assert run(profiler.evaluate(digest, zone_map, NOW + 60)) == {}

    # Above threshold with a lower configured minimum.
    strict = make_settings(db_path=db_path, host_new_port_min=2)
    assert run(HostProfiler(db_path, strict).evaluate(
        _digest(zone_map, _pass_events(make_event, ports=(9000, 9001, 443)), strict),
        zone_map, NOW + 120,
    )) == {lan: ["new_dest_port"]}


# ---- host_fanout ----

def test_host_fanout_needs_sigma_rule_and_absolute_floor(
    make_settings, db_path, make_event, zone_map
):
    settings = make_settings(db_path=db_path)
    profiler = HostProfiler(db_path, settings)
    lan = "192.168.1.50"
    # Zero-variance host: mean=2, std=0 → threshold = 2 + 3*max(0, 2) = 8.
    _eligible_host(db_path, lan, samples=[2] * 10)
    _seed_profile_ports(db_path, lan, ["tcp/443"])

    # Above std-floor threshold but below HOST_FANOUT_MIN_IPS → no flag.
    digest = _digest(zone_map, _pass_events(make_event, n_ips=9), settings)
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {}

    # At the floor exactly (20 > 8) → flag.
    digest = _digest(zone_map, _pass_events(make_event, n_ips=20), settings)
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {lan: ["host_fanout"]}

    # High-variance host: samples [0,20]*5 → mean 10, std 10, threshold 40.
    _seed_samples(db_path, lan, [0, 20] * 5)
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {}
    # A lower sigma brings 20 above the threshold again (10 + 0.5*10 = 15).
    low_sigma = make_settings(db_path=db_path, host_fanout_sigma=0.5)
    assert run(HostProfiler(db_path, low_sigma).evaluate(digest, zone_map, NOW)) == {
        lan: ["host_fanout"]
    }

    # Exactly at the zero-std threshold (8 IPs, not > 8) → no flag.
    _seed_samples(db_path, lan, [2] * 10)
    floor_settings = make_settings(db_path=db_path, host_fanout_min_ips=1)
    digest8 = _digest(zone_map, _pass_events(make_event, n_ips=8), floor_settings)
    assert run(HostProfiler(db_path, floor_settings).evaluate(
        digest8, zone_map, NOW
    )) == {}


def test_both_flags_can_fire_together(make_settings, db_path, make_event, zone_map):
    settings = make_settings(db_path=db_path)
    profiler = HostProfiler(db_path, settings)
    lan = "192.168.1.50"
    _eligible_host(db_path, lan, samples=[1] * 10)
    events = _pass_events(make_event, ports=(8080, 8081, 8082), n_ips=25)
    digest = _digest(zone_map, events, settings)
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {
        lan: ["new_dest_port", "host_fanout"]
    }


# ---- eligibility ----

def test_eligibility_learning_period_and_min_samples(
    make_settings, db_path, make_event, zone_map
):
    settings = make_settings(db_path=db_path)
    profiler = HostProfiler(db_path, settings)
    lan = "192.168.1.50"
    events = _pass_events(make_event, ports=(8080, 8081, 8082), n_ips=25)
    digest = _digest(zone_map, events, settings)

    # Still inside the 24 h learning period (first seen 23 h ago), despite enough samples.
    _eligible_host(
        db_path, lan, first_seen=NOW - 23 * 3600, learning_until=NOW + 3600
    )
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {}
    # Eligible exactly when the learning period elapses.
    assert run(profiler.evaluate(digest, zone_map, NOW + 3600)) != {}

    # HOST_LEARNING_HOURS=0 still needs 10 samples.
    settings.host_learning_hours = 0
    _seed_samples(db_path, lan, [1] * 9)
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {}
    _seed_samples(db_path, lan, [1] * 10)
    assert run(profiler.evaluate(digest, zone_map, NOW)) != {}

    # Not inventoried at all → never eligible.
    other = _digest(zone_map, _pass_events(make_event, src="192.168.1.99",
                                           ports=(8080, 8081, 8082), n_ips=25), settings)
    assert run(profiler.evaluate(other, zone_map, NOW + 7200)) == {}


def test_learning_hours_change_applies_to_existing_hosts(
    make_settings, db_path, make_event, zone_map
):
    settings = make_settings(db_path=db_path, host_learning_hours=24)
    profiler = HostProfiler(db_path, settings)
    lan = "192.168.1.50"
    events = _pass_events(make_event, ports=(8080, 8081, 8082), n_ips=25)
    digest = _digest(zone_map, events, settings)

    # First seen 2 h ago, stored learning_until = +22 h.
    _eligible_host(
        db_path, lan, first_seen=NOW - 2 * 3600, learning_until=NOW + 22 * 3600
    )
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {}

    # Lowering HOST_LEARNING_HOURS to 1 makes the existing host eligible immediately.
    settings.host_learning_hours = 1
    assert run(profiler.evaluate(digest, zone_map, NOW)) != {}

    # Raising HOST_LEARNING_HOURS to 48 makes an older host wait again,
    # even though its stored learning_until=0 was already in the past.
    run(db.execute(
        "UPDATE hosts SET first_seen = ?, learning_until = 0 WHERE ip = ?",
        (NOW - 30 * 3600, lan), db_path=db_path,
    ))
    settings.host_learning_hours = 48
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {}

    # Setting 0 makes it eligible immediately again (if samples >= min_windows).
    settings.host_learning_hours = 0
    assert run(profiler.evaluate(digest, zone_map, NOW)) != {}
    _seed_samples(db_path, lan, [1] * 9)
    assert run(profiler.evaluate(digest, zone_map, NOW)) == {}


# ---- gatekeeper merge — host-only source becomes a candidate ----

def test_gatekeeper_merges_host_flags_and_host_only_source_becomes_candidate(
    make_settings, zone_map, make_event
):
    lan = "192.168.1.50"
    settings = make_settings()
    baseline = RollingBaseline(30, 10)
    condenser = Condenser(settings, zone_map)
    condenser.ingest(_pass_events(make_event, ports=(443,)))
    digest = condenser.close_window(START, END, baseline, "window")
    # Without extra flags this window is quiet.
    assert gatekeeper(digest, settings, zone_map, baseline) == []

    condenser.ingest(_pass_events(make_event, ports=(443,)))
    digest = condenser.close_window(START, END, baseline, "window")
    candidates = gatekeeper(
        digest, settings, zone_map, baseline,
        extra_flags={lan: ["new_dest_port"], "192.168.1.200": ["host_fanout"]},
    )
    assert len(candidates) == 1
    cand = candidates[0]
    assert cand.src == lan and cand.flags == ["new_dest_port"]
    assert cand.digest.flags == ["new_dest_port"]
    assert digest.flags == ["new_dest_port"]

    # Merged with existing Stage 1 flags, deduplicated and sorted.
    condenser.ingest([
        make_event(src=lan, dst="10.10.50.10", proto="tcp", iface="em1",
                   action="block", dport=1000 + i)
        for i in range(20)
    ])
    digest = condenser.close_window(START, END, baseline, "window")
    candidates = gatekeeper(
        digest, settings, zone_map, baseline,
        extra_flags={lan: ["port_scan", "new_dest_port"]},
    )
    assert candidates[0].flags == [
        "new_dest_port", "outbound_lan_block_spike", "port_scan"
    ]


# ---- Monitor wiring — ordering, poll_gap, failure isolation ----

def _make_monitor(make_settings, db_path, zone_map, events, monkeypatch, **settings_kw):
    settings = make_settings(db_path=db_path, **settings_kw)

    class _FakeLem:
        pass

    class _FakeNotifier:
        async def maybe_send(self, incident):
            return False

        async def send_new_devices(self, hosts):
            return False

    pipeline = Pipeline(settings, db_path, _FakeLem(), _FakeNotifier())
    captured: dict = {"windows": []}

    async def fake_process_window(digest, candidates, context=None, session_id=None):
        captured["windows"].append((digest, candidates))
        return []

    monkeypatch.setattr(pipeline, "process_window", fake_process_window)

    async def source():
        return list(events)

    async def context():
        return zone_map

    mon = Monitor(settings, db_path, source, context, pipeline)
    return mon, captured


def test_monitor_flags_new_behaviour_in_first_window_then_learns_it(
    make_settings, db_path, make_event, zone_map, monkeypatch
):
    import time
    lan = "192.168.1.50"
    _eligible_host(db_path, lan)
    _seed_profile_ports(db_path, lan, ["tcp/443"], now=time.time())
    events = _pass_events(make_event, ports=(443, 8080, 8081, 8082))
    mon, captured = _make_monitor(
        make_settings, db_path, zone_map, events, monkeypatch
    )
    run(mon.tick())
    run(mon.close_and_process())
    digest, candidates = captured["windows"][0]
    assert [c.src for c in candidates] == [lan]
    assert candidates[0].flags == ["new_dest_port"]
    assert digest.flags == ["new_dest_port"]
    # The behaviour was learned AFTER evaluation.
    keys = {r["key"] for r in run(db.fetchall(
        "SELECT key FROM host_profile WHERE ip = ?", (lan,), db_path=db_path
    ))}
    assert {"tcp/8080", "tcp/8081", "tcp/8082"} <= keys
    row = run(db.fetchone(
        "SELECT samples_json FROM host_samples WHERE ip = ?", (lan,), db_path=db_path
    ))
    assert len(json.loads(row["samples_json"])) == 11

    # Next identical window: nothing new anymore → quiet.
    run(mon.tick())
    run(mon.close_and_process())
    _, candidates2 = captured["windows"][1]
    assert candidates2 == []


def test_monitor_poll_gap_window_not_learned_and_tracking_off(
    make_settings, db_path, make_event, zone_map, monkeypatch
):
    lan = "192.168.1.50"
    _eligible_host(db_path, lan)
    events = _pass_events(make_event, ports=(8080, 8081, 8082))
    mon, captured = _make_monitor(
        make_settings, db_path, zone_map, events, monkeypatch
    )
    run(mon.tick())
    mon._poll_gap = True
    run(mon.close_and_process())
    # Catch-up window still raises the flag, but must not train the profile.
    _, candidates = captured["windows"][0]
    assert candidates and candidates[0].flags == ["new_dest_port"]
    row = run(db.fetchone(
        "SELECT samples_json FROM host_samples WHERE ip = ?", (lan,), db_path=db_path
    ))
    assert json.loads(row["samples_json"]) == [1] * 10
    assert run(db.fetchall("SELECT * FROM host_profile", db_path=db_path)) == []

    # HOST_TRACKING=false → no extra flags at all, same quiet window.
    db_off = db_path + ".off"
    db.init_db(db_off)
    _eligible_host(db_off, lan)
    mon_off, captured_off = _make_monitor(
        make_settings, db_off, zone_map, events, monkeypatch, host_tracking=False
    )
    run(mon_off.tick())
    run(mon_off.close_and_process())
    _, candidates_off = captured_off["windows"][0]
    assert candidates_off == []


def test_monitor_profiler_failure_never_breaks_window(
    make_settings, db_path, make_event, zone_map, monkeypatch, caplog
):
    import logging
    lan = "192.168.1.50"
    _eligible_host(db_path, lan)
    events = _pass_events(make_event, ports=(8080, 8081, 8082))
    mon, captured = _make_monitor(
        make_settings, db_path, zone_map, events, monkeypatch
    )

    async def broken_evaluate(*args, **kwargs):
        raise RuntimeError("boom secret")

    async def broken_learn(*args, **kwargs):
        raise RuntimeError("boom secret learn")

    monkeypatch.setattr(mon.profiler, "evaluate", broken_evaluate)
    monkeypatch.setattr(mon.profiler, "learn", broken_learn)
    run(mon.tick())
    with caplog.at_level(logging.DEBUG):
        run(mon.close_and_process())  # must not raise
    assert mon._failures == 0 and mon._poll_gap is False
    _, candidates = captured["windows"][0]
    assert candidates == []  # window proceeded with no extra flags
    assert "RuntimeError" in caplog.text
    assert "boom secret" not in caplog.text
    # Learning failure left the profile untouched.
    assert run(db.fetchall("SELECT * FROM host_profile", db_path=db_path)) == []


# ---- Discord bypass, cooldown, off switch ----

WEBHOOK = "https://discord.test/api/webhooks/777/TOPSECRET-PROFILE-HOOK"


def _profile_incident(**kw):
    base = {
        "id": None, "signature": "sig-host", "severity": "low",
        "category": "other", "confidence": 0.7, "title": "new ports",
        "summary": "192.168.1.50 used new destination ports",
        "src_ip": "192.168.1.50", "src_zone": "LAN", "src_host": None,
        "flags": ["new_dest_port"], "deep_json": None,
    }
    base.update(kw)
    return base


def _profiler_notifier(make_settings, db_path, calls, **settings_kw):
    settings = make_settings(db_path=db_path, discord_webhook_url=WEBHOOK, **settings_kw)

    def handler(request):
        assert str(request.url) == WEBHOOK
        calls.append(request)
        return httpx.Response(204)

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return DiscordNotifier(settings, db_path, http=http)


def test_host_flags_bypass_severity_threshold_but_not_cooldown(make_settings, db_path):
    calls = []
    notifier = _profiler_notifier(
        make_settings, db_path, calls, discord_min_severity="critical"
    )
    for flag in ("new_dest_port", "host_fanout"):
        assert run(notifier.maybe_send(
            _profile_incident(flags=[flag], signature=f"sig-{flag}")
        )) is True
    assert len(calls) == 2
    # Per-signature cooldown still applies to the bypass.
    assert run(notifier.maybe_send(
        _profile_incident(signature="sig-new_dest_port")
    )) is False
    assert len(calls) == 2
    # unknown severity with a host flag also notifies (LLM failure policy).
    assert run(notifier.maybe_send(
        _profile_incident(severity="unknown", signature="sig-unknown")
    )) is True
    # Every other incident still respects DISCORD_MIN_SEVERITY.
    assert run(notifier.maybe_send(
        _profile_incident(flags=["port_scan"], signature="sig-scan")
    )) is False


def test_host_alerts_discord_off_switch(make_settings, db_path):
    calls = []
    notifier = _profiler_notifier(
        make_settings, db_path, calls,
        discord_min_severity="critical", host_alerts_discord=False,
    )
    assert run(notifier.maybe_send(_profile_incident())) is False
    assert calls == []
    # Regular threshold behaviour is unaffected by the off switch.
    assert run(notifier.maybe_send(
        _profile_incident(severity="critical", signature="sig-crit")
    )) is True


def test_unknown_medium_flags_include_host_flags():
    assert "new_dest_port" in UNKNOWN_MEDIUM_FLAGS
    assert "host_fanout" in UNKNOWN_MEDIUM_FLAGS


# ---- settings round-trip and env/compose/docs consistency ----

NEW_SETTINGS = {
    "HOST_BASELINE_MIN_WINDOWS": 10,
    "HOST_NEW_PORT_MIN": 3,
    "HOST_EPHEMERAL_PORT_FLOOR": 49152,
    "HOST_FANOUT_SIGMA": 3.0,
    "HOST_FANOUT_STD_FLOOR": 2.0,
    "HOST_FANOUT_MIN_IPS": 20,
    "HOST_PROFILE_MAX_PORTS": 200,
    "HOST_ALERTS_DISCORD": True,
}


def test_host_profile_settings_round_trip_and_compose_consistency(
    make_settings, db_path
):
    from fastapi.testclient import TestClient

    from app.config import INTERNAL_SETTINGS
    from app.main import create_app

    root = Path(__file__).resolve().parent.parent
    # Defaults round-trip through Settings and the public settings dict (user-facing only).
    settings = make_settings(db_path=db_path)
    pub = settings.public_dict()
    for var, default in NEW_SETTINGS.items():
        key = var.lower()
        assert getattr(settings, key) == default, var
        if key in INTERNAL_SETTINGS:
            assert key not in pub, var
        else:
            assert pub[key] == default, var

    app = create_app(make_settings(db_path=db_path), start_background=False)
    with TestClient(app) as client:
        api = client.get("/api/settings").json()
        for var, default in NEW_SETTINGS.items():
            key = var.lower()
            if key in INTERNAL_SETTINGS:
                assert key not in api, var
            else:
                assert api[key] == default, var
        assert "demo" not in json.dumps(api).lower()

    import yaml
    compose = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    env = compose["services"]["secwatch"]["environment"]
    config_md = (root / "docs" / "CONFIGURATION.md").read_text(encoding="utf-8")
    for var, default in NEW_SETTINGS.items():
        assert var not in env, f"optional setting {var} should not be in docker-compose.yml"
        default_str = str(default).lower() if isinstance(default, bool) else str(default)
        if var.lower() in INTERNAL_SETTINGS:
            assert f"| `{var}` |" not in config_md, (
                f"internal setting {var} should not be in docs/CONFIGURATION.md"
            )
        else:
            assert f"| `{var}` | `{default_str}` |" in config_md, (
                f"{var} missing or wrong default in docs/CONFIGURATION.md"
            )
    assert "## Devices and behaviour" in config_md


# ---- Hosts page detail rows and API ----

def test_hosts_detail_usual_ports_recent_flags_and_tooltips(make_settings, db_path):
    import time

    from fastapi.testclient import TestClient

    from app.main import create_app

    now = time.time()
    lan = "192.168.1.50"
    learning = "192.168.1.60"
    # Ready host with a full profile and a recent behaviour incident.
    _seed_host_row(db_path, lan, first_seen=now - 86400, last_seen=now - 30,
                   learning_until=0.0)
    _seed_samples(db_path, lan, [1] * 12)
    for i in range(12):
        run(db.execute(
            "INSERT INTO host_profile (ip, kind, key, first_seen, last_seen, hits)"
            " VALUES (?, 'port', ?, ?, ?, ?)",
            (lan, f"tcp/{1000 + i}", now - 86400, now - 60, i + 1), db_path=db_path,
        ))
    window_id = run(db.execute(
        "INSERT INTO windows (start, end, mode, digest_json, flags_json, status)"
        " VALUES ('s', 'e', 'window', '{}', ?, 'evaluated')",
        (json.dumps(["new_dest_port", "port_scan"]),), db_path=db_path,
    ))
    incident_id = run(db.execute(
        "INSERT INTO incidents (window_id, signature, src_ip, severity, title,"
        " summary, created_at) VALUES (?, 'sig-x', ?, 'low', 'New ports used',"
        " 'summary', ?)",
        (window_id, lan, now - 120), db_path=db_path,
    ))
    # An unrelated incident (no host flags) must not appear under Recent flags.
    other_window = run(db.execute(
        "INSERT INTO windows (start, end, mode, digest_json, flags_json, status)"
        " VALUES ('s', 'e', 'window', '{}', ?, 'evaluated')",
        (json.dumps(["port_scan"]),), db_path=db_path,
    ))
    run(db.execute(
        "INSERT INTO incidents (window_id, signature, src_ip, severity, title,"
        " summary, created_at) VALUES (?, 'sig-y', ?, 'low', 'Old scan',"
        " 'summary', ?)",
        (other_window, lan, now - 60), db_path=db_path,
    ))
    # Host still learning and short of samples → tooltip states both waits.
    _seed_host_row(db_path, learning, first_seen=now - 3600, last_seen=now - 30,
                   learning_until=now + 20 * 3600)

    app = create_app(make_settings(db_path=db_path), start_background=False)
    with TestClient(app) as client:
        html = client.get("/hosts").text
        assert "Usual ports:" in html and "Recent flags:" in html
        assert "12 known ports" in html
        # Top 10 by hits (tcp/1011 has the most); the two weakest are cut.
        assert "tcp/1011" in html and "tcp/1002" in html
        assert "tcp/1000" not in html and "tcp/1001" not in html
        assert "New ports used" in html
        assert f'href="/incidents?open={incident_id}"' in html
        assert "new_dest_port" in html
        assert "Old scan" not in html
        assert "none learned yet" in html  # learning host has no profile
        # Tooltips: why each host is (not) eligible.
        assert "Behaviour flags active" in html
        assert "10 more observed windows" in html
        assert "learning until" in html
        # Chevron rows closed by default; no horizontal-scroll classes; no demo.
        assert "<details" in html and "<details open" not in html
        assert "min-w-[" not in html and "overflow-x-auto" not in html
        assert "demo" not in html.lower()

        body = client.get("/api/hosts").json()
        assert "demo" not in json.dumps(body).lower()
        by_ip = {h["ip"]: h for h in body["hosts"]}
        ready = by_ip[lan]
        assert ready["known_ports"] == 12
        assert len(ready["usual_ports"]) == 10
        assert ready["usual_ports"][0] == {"key": "tcp/1011", "hits": 12}
        assert ready["needs_windows"] == 0 and ready["sample_windows"] == 12
        assert [f["id"] for f in ready["recent_flags"]] == [incident_id]
        assert ready["recent_flags"][0]["flags"] == ["new_dest_port"]
        learner = by_ip[learning]
        assert learner["usual_ports"] == [] and learner["known_ports"] == 0
        assert learner["needs_windows"] == 10 and learner["recent_flags"] == []


def _seed_host_row(db_path, ip, *, first_seen, last_seen, learning_until):
    run(db.execute(
        "INSERT INTO hosts (ip, mac, vendor, hostname, zone, first_seen, last_seen,"
        " first_source, seen_windows, learning_until, seeded, announced)"
        " VALUES (?, '00:11:22:33:44:50', 'Acme', '', 'LAN', ?, ?, 'log', 12, ?, 1, 1)",
        (ip, first_seen, last_seen, learning_until), db_path=db_path,
    ))