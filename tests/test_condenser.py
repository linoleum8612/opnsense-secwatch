"""Digest aggregation + Stage 1 gatekeeper — all deterministic, 0 LLM tokens."""

import hashlib
from datetime import datetime, timedelta

import pytest

from app.condenser import Condenser, RollingBaseline, gatekeeper
from app.prompts import build_fast_user

START = datetime(2026, 12, 1, 9, 0, 0)
END = START + timedelta(seconds=60)

LAN_SRC = "192.168.1.50"
WAN_SRC = "10.10.9.9"
WAN_DST = "10.10.50.10"
FW_WAN_IP = "10.10.100.67"
FW_LAN_IP = "192.168.1.1"
WAN_BCAST = "10.10.255.255"


def build_digest(events, make_settings, zone_map, baseline=None, **settings_kw):
    settings = make_settings(**settings_kw)
    baseline = baseline if baseline is not None else RollingBaseline(30, 10)
    condenser = Condenser(settings, zone_map)
    condenser.ingest(events)
    digest = condenser.close_window(START, END, baseline, settings.condense_mode)
    return digest, settings, baseline


def warm_baseline(mean=10, n=10):
    baseline = RollingBaseline(30, 10)
    for _ in range(n):
        baseline.update(mean)
    return baseline


def lan_scan_events(make_event, n_ports=20, src=LAN_SRC):
    return [
        make_event(src=src, dst=WAN_DST, proto="tcp", iface="em1",
                   action="block", dport=1000 + i)
        for i in range(n_ports)
    ]


# ---- RollingBaseline ----

def test_rolling_baseline_cold_start_and_stats():
    baseline = RollingBaseline(maxlen=5, cold_start=3)
    assert baseline.mean_std() == (0.0, 0.0)
    assert not baseline.ready
    baseline.update(10)
    baseline.update(20)
    assert not baseline.ready
    baseline.update(30)
    assert baseline.ready
    mean, std = baseline.mean_std()
    assert mean == 20.0
    assert std == pytest.approx(8.164965809)
    for value in (40, 50, 60):  # maxlen=5 evicts oldest
        baseline.update(value)
    assert baseline.mean_std()[0] == 40.0


# ---- digest aggregation ----

def test_digest_schema_keys_and_window(make_settings, zone_map, make_event):
    digest, _, _ = build_digest(
        [make_event(), make_event(action="pass")], make_settings, zone_map
    )
    dumped = digest.model_dump(by_alias=True)
    assert dumped["window"]["start"] == START.isoformat()
    assert dumped["window"]["end"] == END.isoformat()
    assert dumped["window"]["seconds"] == 60
    assert dumped["window"]["mode"] == "window"
    assert dumped["totals"]["pass"] == 1
    assert dumped["totals"]["block"] == 1
    assert dumped["totals"]["block_rate"] == 0.5
    assert set(dumped["totals"]) >= {
        "pass", "block", "block_rate", "baseline_block_count_mean",
        "baseline_block_count_std", "block_count_delta",
    }


def test_flows_rollup_and_top_flows(make_settings, zone_map, make_event):
    events = (
        [make_event(dport=22)] * 5
        + [make_event(dport=23)] * 3
        + [make_event(dport=24)] * 2
        + [make_event(dport=p) for p in range(30, 40)]  # 10 singleton flows
    )
    digest, _, _ = build_digest(events, make_settings, zone_map, top_flows=3)
    assert len(digest.flows) == 4  # top 3 + one "other"
    assert [f.count for f in digest.flows[:3]] == [5, 3, 2]
    other = digest.flows[3]
    assert other.src == "other" and other.count == 10
    assert sum(f.count for f in digest.flows) == len(events)


def test_flow_zone_and_host_annotation(make_settings, zone_map, make_event):
    digest, _, _ = build_digest(
        [make_event(src=LAN_SRC, dst=FW_LAN_IP, iface="em1")], make_settings, zone_map
    )
    flow = digest.flows[0]
    assert flow.src_zone == "LAN" and flow.dst_zone == "LAN"
    assert flow.src_host is None  # no ARP hostname in fixture


def test_per_src_unique_ports_and_ips(make_settings, zone_map, make_event):
    events = [make_event(src=LAN_SRC, dst=WAN_DST, dport=p) for p in (22, 22, 80)]
    events += [make_event(src=LAN_SRC, dst="10.10.50.11", dport=22)]
    events += [make_event(action="pass")]
    digest, _, _ = build_digest(events, make_settings, zone_map)
    by_src = {p.src: p for p in digest.per_src}
    lan = by_src[LAN_SRC]
    assert lan.unique_dst_ports == 2 and lan.unique_dst_ips == 2
    assert lan.blocks == 4 and lan.passes == 0 and lan.zone == "LAN"
    assert by_src["10.10.100.87"].passes == 1


def test_close_window_resets_accumulators(make_settings, zone_map, make_event):
    settings = make_settings()
    condenser = Condenser(settings, zone_map)
    condenser.ingest([make_event()])
    baseline = RollingBaseline(30, 10)
    first = condenser.close_window(START, END, baseline, "window")
    second = condenser.close_window(START, END, baseline, "window")
    assert first.totals.block_count == 1
    assert second.totals.block_count == 0 and second.flows == []


def test_baseline_stats_are_pre_window(make_settings, zone_map, make_event):
    baseline = warm_baseline(mean=10)
    digest, _, _ = build_digest(
        [make_event()] * 60, make_settings, zone_map, baseline=baseline
    )
    assert digest.totals.baseline_block_count_mean == 10.0
    assert digest.totals.baseline_block_count_std == 0.0
    assert digest.totals.block_count_delta == 50.0
    # neither close_window nor gatekeeper touched the baseline
    assert baseline.mean_std() == (10.0, 0.0)


# ---- gatekeeper flags ----

def test_lan_port_scan_flagged_and_ranked_first(make_settings, zone_map, make_event):
    # WAN actor: louder (auth burst on exposed fw SSH) but ranked after LAN.
    events = lan_scan_events(make_event, n_ports=20)
    events += [
        make_event(src=WAN_SRC, dst=FW_WAN_IP, proto="tcp", action="pass", dport=22)
        for _ in range(50)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert len(candidates) == 2
    assert candidates[0].src == LAN_SRC and candidates[0].zone == "LAN"
    assert "port_scan" in candidates[0].flags
    assert candidates[1].src == WAN_SRC and "auth_burst" in candidates[1].flags
    assert candidates[0].count < candidates[1].count  # LAN first despite lower count
    assert "port_scan" in digest.flags and "auth_burst" in digest.flags


def test_host_sweep_flag(make_settings, zone_map, make_event):
    events = [
        make_event(src=LAN_SRC, dst=f"10.10.50.{i}", proto="tcp", dport=445)
        for i in range(1, 13)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert [c.src for c in candidates] == [LAN_SRC]
    # 12 blocked LAN→WAN flows also cross the outbound threshold
    assert set(candidates[0].flags) == {"host_sweep", "outbound_lan_block_spike"}


def test_auth_burst_remote_port_any_action(make_settings, zone_map, make_event):
    events = [
        make_event(src=LAN_SRC, dst="192.168.1.20", proto="tcp", dport=22,
                   action="pass", iface="em1")
        for _ in range(20)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert candidates and candidates[0].flags == ["auth_burst"]


def test_lan_to_wan_browsing_is_no_auth_burst(make_settings, zone_map, make_event):
    events = [
        make_event(src=LAN_SRC, dst=WAN_DST, proto="tcp", dport=443,
                   action="pass", iface="em1")
        for _ in range(30)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    assert digest.auth_bursts == []
    assert gatekeeper(digest, settings, zone_map, baseline) == []


def test_wan_to_firewall_ssh_pass_is_auth_burst(make_settings, zone_map, make_event):
    events = [
        make_event(src=WAN_SRC, dst=FW_WAN_IP, proto="tcp", dport=22, action="pass")
        for _ in range(20)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert candidates and candidates[0].src == WAN_SRC
    assert candidates[0].flags == ["auth_burst"]


def test_web_port_auth_burst_only_firewall_or_block(make_settings, zone_map, make_event):
    # blocked LAN→WAN 443 qualifies (action == block)
    events = [
        make_event(src=LAN_SRC, dst=WAN_DST, proto="tcp", dport=443, action="block")
        for _ in range(20)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert candidates and "auth_burst" in candidates[0].flags


def test_auth_burst_below_threshold_no_flag(make_settings, zone_map, make_event):
    events = [
        make_event(src=WAN_SRC, dst=FW_WAN_IP, proto="tcp", dport=22, action="pass")
        for _ in range(19)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    assert gatekeeper(digest, settings, zone_map, baseline) == []


def test_outbound_lan_block_spike(make_settings, zone_map, make_event):
    events = [
        make_event(src=LAN_SRC, dst=WAN_DST, proto="tcp", dport=6667, iface="em1")
        for _ in range(10)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    assert digest.outbound_lan_blocks == 10
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert candidates[0].flags == ["outbound_lan_block_spike"]


def test_block_count_anomaly_after_cold_start(make_settings, zone_map, make_event):
    baseline = warm_baseline(mean=10)  # threshold: 10 + 3*max(0,5) = 25, delta ≥ 30
    events = [
        make_event(src=LAN_SRC, dst=FW_LAN_IP, proto="tcp", dport=445, iface="em1")
        for _ in range(60)
    ]
    digest, settings, _ = build_digest(events, make_settings, zone_map, baseline=baseline)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert candidates[0].flags == ["block_count_anomaly"]


def test_block_count_anomaly_needs_cold_start(make_settings, zone_map, make_event):
    baseline = RollingBaseline(30, 10)
    for _ in range(9):  # one short of cold start
        baseline.update(10)
    events = [
        make_event(src=LAN_SRC, dst=FW_LAN_IP, proto="tcp", dport=445, iface="em1")
        for _ in range(60)
    ]
    digest, settings, _ = build_digest(events, make_settings, zone_map, baseline=baseline)
    assert gatekeeper(digest, settings, zone_map, baseline) == []


def test_spike_not_hidden_by_its_own_window(make_settings, zone_map, make_event):
    """Evaluate BEFORE baseline.update — otherwise the spike inflates its own
    mean and hides itself."""
    baseline = warm_baseline(mean=10)
    events = [
        make_event(src=LAN_SRC, dst=FW_LAN_IP, proto="tcp", dport=445, iface="em1")
        for _ in range(60)
    ]
    digest, settings, _ = build_digest(events, make_settings, zone_map, baseline=baseline)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert candidates and "block_count_anomaly" in candidates[0].flags
    baseline.update(digest.totals.block_count)  # Monitor does this AFTER evaluating
    assert baseline.mean_std()[0] == pytest.approx(160 / 11, abs=0.01)


# ---- §15 anomaly fan-out guard ----

def anomaly_events(make_event, src, count, dst=FW_LAN_IP):
    return [
        make_event(src=src, dst=dst, proto="tcp", dport=445, iface="em1")
        for _ in range(count)
    ]


def test_anomaly_never_attached_to_unknown_zone_noise(make_settings, zone_map, make_event):
    """Live chaos finding: 0.0.0.0 → 224.0.0.1 IGMP noise got its own LLM call."""
    baseline = warm_baseline(mean=10)
    events = anomaly_events(make_event, LAN_SRC, 40)
    events += [
        make_event(src="0.0.0.0", dst="224.0.0.1", proto="igmp", dport=None)
        for _ in range(20)
    ]
    digest, settings, _ = build_digest(events, make_settings, zone_map, baseline=baseline)
    assert zone_map.zone_of("0.0.0.0") == "UNKNOWN"
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert [c.src for c in candidates] == [LAN_SRC]
    assert candidates[0].flags == ["block_count_anomaly"]
    assert "block_count_anomaly" in digest.flags


def test_block_count_anomaly_never_raised_for_wan_actor(make_settings, zone_map, make_event):
    """block_count_anomaly is LAN/internal-origin only — never raised for WAN."""
    baseline = warm_baseline(mean=10)
    # Loud WAN actor hitting another WAN IP (not _noise_target) on a non-auth
    # port and exceeding all window_anomaly + share thresholds must still never
    # carry block_count_anomaly.
    events = [
        make_event(src=WAN_SRC, dst=WAN_DST, proto="tcp", dport=9999, iface="em0")
        for _ in range(80)
    ]
    digest, settings, _ = build_digest(events, make_settings, zone_map, baseline=baseline)
    assert zone_map.zone_of(WAN_SRC) == "WAN"
    assert gatekeeper(digest, settings, zone_map, baseline) == []
    assert "block_count_anomaly" not in digest.flags


def test_block_count_anomaly_never_raised_for_unknown_only_window(
    make_settings, zone_map, make_event
):
    baseline = warm_baseline(mean=10)
    events = anomaly_events(make_event, "0.0.0.0", 60, dst="224.0.0.1")
    digest, settings, _ = build_digest(events, make_settings, zone_map, baseline=baseline)
    assert zone_map.zone_of("0.0.0.0") == "UNKNOWN"
    assert gatekeeper(digest, settings, zone_map, baseline) == []
    assert "block_count_anomaly" not in digest.flags


def test_anomaly_60_40_split_flags_both_actors(make_settings, zone_map, make_event):
    baseline = warm_baseline(mean=10)
    events = anomaly_events(make_event, LAN_SRC, 60)
    events += anomaly_events(make_event, "192.168.1.51", 40)
    digest, settings, _ = build_digest(events, make_settings, zone_map, baseline=baseline)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert {c.src for c in candidates} == {LAN_SRC, "192.168.1.51"}
    assert all(c.flags == ["block_count_anomaly"] for c in candidates)


def test_anomaly_95_5_split_flags_only_the_big_actor(make_settings, zone_map, make_event):
    baseline = warm_baseline(mean=10)
    events = anomaly_events(make_event, LAN_SRC, 95)
    events += anomaly_events(make_event, "192.168.1.51", 5)
    digest, settings, _ = build_digest(events, make_settings, zone_map, baseline=baseline)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert [c.src for c in candidates] == [LAN_SRC]
    assert candidates[0].flags == ["block_count_anomaly"]


def test_anomaly_min_actor_blocks_floor(make_settings, zone_map, make_event):
    """Even a 100 % share is not enough below ANOMALY_MIN_ACTOR_BLOCKS."""
    baseline = warm_baseline(mean=0)
    events = anomaly_events(make_event, LAN_SRC, 4)
    digest, settings, _ = build_digest(
        events, make_settings, zone_map, baseline=baseline,
        sigma_floor=0.0, delta_floor=0,
    )
    assert gatekeeper(digest, settings, zone_map, baseline) == []


def test_poll_gap_suppresses_only_the_anomaly_flag(make_settings, zone_map, make_event):
    """§15: the catch-up window after an OPNsense outage must not look like a
    block-count anomaly; all other flags still work, baseline untouched."""
    baseline = warm_baseline(mean=10)
    events = [e for e in lan_scan_events(make_event, n_ports=20) for _ in range(3)]
    digest, settings, _ = build_digest(events, make_settings, zone_map, baseline=baseline)
    digest.notes.append("poll_gap")  # Monitor adds this on a failed-poll window
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert candidates and candidates[0].src == LAN_SRC
    assert set(candidates[0].flags) == {"port_scan", "outbound_lan_block_spike"}
    assert "block_count_anomaly" not in digest.flags
    assert baseline.mean_std() == (10.0, 0.0)


# ---- WAN default-deny noise suppression ----

def wan_noise_events(make_event, count=200):
    # blocked WAN → firewall-own-IP / broadcast, 40 unique ports would be a
    # port_scan without zone-aware suppression
    return [
        make_event(src=WAN_SRC, dst=FW_WAN_IP if i % 2 else WAN_BCAST,
                   proto="udp", dport=2000 + (i % 40))
        for i in range(count)
    ]


def test_wan_default_deny_noise_raises_no_flag(make_settings, zone_map, make_event):
    baseline = warm_baseline(mean=100)  # burst override needs ≥ 5*100 = 500
    digest, settings, _ = build_digest(
        wan_noise_events(make_event, count=200), make_settings, zone_map,
        baseline=baseline,
    )
    assert gatekeeper(digest, settings, zone_map, baseline) == []
    assert digest.flags == []
    assert digest.samples == []  # quiet window drops raw lines


def test_wan_noise_burst_override(make_settings, zone_map, make_event):
    baseline = warm_baseline(mean=100)
    digest, settings, _ = build_digest(
        wan_noise_events(make_event, count=600), make_settings, zone_map,
        baseline=baseline,
    )
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert candidates and "port_scan" in candidates[0].flags


def test_wan_noise_to_unknown_internal_suppressed(make_settings, zone_map, make_event):
    baseline = warm_baseline(mean=100)
    events = [
        make_event(src=WAN_SRC, dst="172.16.5.9", proto="tcp", dport=3000 + i)
        for i in range(40)
    ]
    digest, settings, _ = build_digest(events, make_settings, zone_map, baseline=baseline)
    assert gatekeeper(digest, settings, zone_map, baseline) == []


def test_public_wan_scanner_blocked_on_auth_ports_is_noise(make_settings, zone_map, make_event):
    """Regression (live smoke): an internet scanner is zone WAN, and blocked probes
    of auth ports (22/80/443) are not 'exposed' -> no candidate, no LLM call."""
    ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 3389, 5900, 8080]
    events = [
        make_event(src="45.33.32.156", dst="10.10.100.67", proto="tcp", dport=p, action="block")
        for p in ports
    ] + [
        make_event(src="45.33.32.156", dst="10.10.100.67", proto="tcp", dport=443, action="block")
        for _ in range(25)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    assert zone_map.zone_of("45.33.32.156") == "WAN"
    assert gatekeeper(digest, settings, zone_map, baseline) == []


def test_noise_suppression_holds_in_busy_window_beyond_top_flows(
    make_settings, zone_map, make_event
):
    """Regression (live smoke): with >top_flows distinct flows the capped digest
    hid the WAN actor's flows, silently disabling suppression. The gatekeeper
    must use uncapped flows."""
    events = []
    for host in range(9):  # 9 dsts x 4 ports = 36 busy, benign LAN->LAN flows (3 hits each)
        for port in (8000, 8001, 8002, 8003):
            events += [
                make_event(src="192.168.1.60", dst=f"192.168.1.{100 + host}",
                           proto="tcp", dport=port, action="pass")
                for _ in range(3)
            ]
    events += [
        make_event(src="45.33.32.156", dst="10.10.100.67", proto="tcp",
                   dport=1000 + i, action="block")
        for i in range(30)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    assert len(digest.flows) == settings.top_flows + 1  # capped + 'other' row
    assert all(c.src != "45.33.32.156" for c in gatekeeper(digest, settings, zone_map, baseline))


def test_lan_to_internet_blocks_flag_outbound_spike(make_settings, zone_map, make_event):
    """Regression: public destinations are WAN, so LAN->internet blocks count."""
    events = [
        make_event(src=LAN_SRC, dst="93.184.216.34", proto="tcp", dport=4000 + i, action="block")
        for i in range(12)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    flags = {f for c in gatekeeper(digest, settings, zone_map, baseline) for f in c.flags}
    assert "outbound_lan_block_spike" in flags


# ---- candidates, signatures, raw lines ----

def test_two_actors_distinct_signatures_and_prompts(make_settings, zone_map, make_event):
    events = lan_scan_events(make_event, src=LAN_SRC)
    events += lan_scan_events(make_event, src="192.168.1.51")
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert len(candidates) == 2
    assert candidates[0].signature != candidates[1].signature
    context = {"topology": zone_map.topology, "known_hosts": zone_map.hosts}
    prompts = {build_fast_user(c, context) for c in candidates}
    assert len(prompts) == 2
    # each candidate digest is filtered to that actor + window totals
    for candidate in candidates:
        assert {f.src for f in candidate.digest.flows} == {candidate.src}
        assert [p.src for p in candidate.digest.per_src] == [candidate.src]
        assert candidate.digest.totals == digest.totals


def test_signature_is_sha1_of_flags_src_zones(make_settings, zone_map, make_event):
    digest, settings, baseline = build_digest(
        lan_scan_events(make_event), make_settings, zone_map
    )
    candidate = gatekeeper(digest, settings, zone_map, baseline)[0]
    expected = hashlib.sha1(
        "|".join(sorted(candidate.flags) + [LAN_SRC, "LAN->WAN"]).encode()
    ).hexdigest()
    assert candidate.signature == expected


def test_max_candidates_cap(make_settings, zone_map, make_event):
    events = []
    for i in range(4):
        events += lan_scan_events(make_event, src=f"192.168.1.5{i}")
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert len(candidates) == settings.max_candidates == 3


def test_always_evaluate_window_candidate(make_settings, zone_map, make_event):
    digest, settings, baseline = build_digest(
        [make_event()], make_settings, zone_map, always_evaluate=True
    )
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert len(candidates) == 1
    window_candidate = candidates[0]
    assert window_candidate.src is None and window_candidate.flags == []
    assert window_candidate.signature == hashlib.sha1(b"window").hexdigest()
    assert window_candidate.count == 1


def test_raw_line_attachment_rules(make_settings, zone_map, make_event):
    digest, settings, baseline = build_digest(
        lan_scan_events(make_event), make_settings, zone_map, attach_raw_lines=5
    )
    assert len(digest.samples) == 5  # provisionally attached at close
    candidate = gatekeeper(digest, settings, zone_map, baseline)[0]
    assert len(candidate.samples) == 5
    line = candidate.samples[0]
    assert line.startswith("2026-12-01T09:05:38 em1 block tcp ")
    assert f"{LAN_SRC}:47697->{WAN_DST}:" in line
    assert line.endswith("rule=Default deny / state violation rule")
    # quiet window: samples dropped unless attach_raw_always
    quiet, settings2, baseline2 = build_digest([make_event()], make_settings, zone_map)
    assert gatekeeper(quiet, settings2, zone_map, baseline2) == []
    assert quiet.samples == []
    always, settings3, baseline3 = build_digest(
        [make_event()], make_settings, zone_map, attach_raw_always=True
    )
    gatekeeper(always, settings3, zone_map, baseline3)
    assert len(always.samples) == 1


def test_samples_round_robin_across_actors(make_settings, zone_map, make_event):
    loud = [make_event(src=WAN_SRC, dst=FW_WAN_IP)] * 50
    quiet_lan = lan_scan_events(make_event)
    digest, settings, baseline = build_digest(
        loud + quiet_lan, make_settings, zone_map, attach_raw_lines=4
    )
    assert sum(1 for s in digest.samples if f" {LAN_SRC}:" in s) == 2
    assert sum(1 for s in digest.samples if f" {WAN_SRC}:" in s) == 2


# ---- risky_egress (pass traffic) ----

INTERNET_DST = "93.184.216.34"
UNKNOWN_SRC = "172.16.5.9"


@pytest.mark.parametrize("ports", [(445, 445, 445), (445, 3389, 23)])
def test_risky_egress_lan_pass_to_internet_flagged(make_settings, zone_map, make_event, ports):
    events = [
        make_event(src=LAN_SRC, dst=INTERNET_DST, proto="tcp", dport=p,
                   action="pass", iface="em1")
        for p in ports
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert [c.src for c in candidates] == [LAN_SRC]
    assert candidates[0].flags == ["risky_egress"]
    assert digest.flags == ["risky_egress"]


def test_risky_egress_below_threshold_not_flagged(make_settings, zone_map, make_event):
    events = [
        make_event(src=LAN_SRC, dst=INTERNET_DST, proto="tcp", dport=445,
                   action="pass", iface="em1")
        for _ in range(2)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    assert gatekeeper(digest, settings, zone_map, baseline) == []


def test_risky_egress_ignores_blocked_traffic(make_settings, zone_map, make_event):
    # 3 blocked -> no risky_egress, below outbound_lan_block_min
    events = [
        make_event(src=LAN_SRC, dst=INTERNET_DST, proto="tcp", dport=445,
                   action="block", iface="em1")
        for _ in range(3)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    assert gatekeeper(digest, settings, zone_map, baseline) == []

    # 10 blocked -> outbound_lan_block_spike unchanged, still no risky_egress
    events10 = [
        make_event(src=LAN_SRC, dst=INTERNET_DST, proto="tcp", dport=445,
                   action="block", iface="em1")
        for _ in range(10)
    ]
    digest10, settings10, baseline10 = build_digest(events10, make_settings, zone_map)
    candidates10 = gatekeeper(digest10, settings10, zone_map, baseline10)
    assert candidates10[0].flags == ["outbound_lan_block_spike"]


@pytest.mark.parametrize("src", [WAN_SRC, UNKNOWN_SRC])
def test_risky_egress_never_for_wan_or_unknown_src(make_settings, zone_map, make_event, src):
    events = [
        make_event(src=src, dst=INTERNET_DST, proto="tcp", dport=445,
                   action="pass", iface="em0")
        for _ in range(5)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    assert gatekeeper(digest, settings, zone_map, baseline) == []


@pytest.mark.parametrize("dst", [FW_WAN_IP, FW_LAN_IP, "192.168.1.99", "172.16.5.9"])
def test_risky_egress_never_for_firewall_private_or_lan_dst(
    make_settings, zone_map, make_event, dst
):
    events = [
        make_event(src=LAN_SRC, dst=dst, proto="tcp", dport=445,
                   action="pass", iface="em1")
        for _ in range(5)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    assert gatekeeper(digest, settings, zone_map, baseline) == []


def test_risky_egress_ssh_excluded_by_default_but_opt_in(make_settings, zone_map, make_event):
    events = [
        make_event(src=LAN_SRC, dst=INTERNET_DST, proto="tcp", dport=22,
                   action="pass", iface="em1")
        for _ in range(5)
    ]
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    assert gatekeeper(digest, settings, zone_map, baseline) == []

    digest2, settings2, baseline2 = build_digest(
        events, make_settings, zone_map, egress_risky_ports="22, 445"
    )
    candidates = gatekeeper(digest2, settings2, zone_map, baseline2)
    assert candidates and candidates[0].flags == ["risky_egress"]


def test_risky_egress_custom_port_parsing_and_disable(make_settings, zone_map, make_event):
    events = [
        make_event(src=LAN_SRC, dst=INTERNET_DST, proto="tcp", dport=8080,
                   action="pass", iface="em1")
        for _ in range(3)
    ]
    # spaces and invalid tokens are ignored without crashing
    digest, settings, baseline = build_digest(
        events, make_settings, zone_map, egress_risky_ports=" 445 , not-a-port , 8080 , "
    )
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert candidates and candidates[0].flags == ["risky_egress"]

    # empty string disables the risky-port check (even with egress_min_conns=0)
    digest_off, settings_off, baseline_off = build_digest(
        events, make_settings, zone_map, egress_risky_ports="", egress_min_conns=0
    )
    assert gatekeeper(digest_off, settings_off, zone_map, baseline_off) == []


def test_risky_egress_dns_check_opt_in_and_ignores_firewall(make_settings, zone_map, make_event):
    internet_dns = [
        make_event(src=LAN_SRC, dst="8.8.8.8", proto="udp", dport=53,
                   action="pass", iface="em1")
        for _ in range(3)
    ]
    # Off by default
    digest, settings, baseline = build_digest(internet_dns, make_settings, zone_map)
    assert gatekeeper(digest, settings, zone_map, baseline) == []

    # On -> flags internet resolver
    digest_on, settings_on, baseline_on = build_digest(
        internet_dns, make_settings, zone_map, egress_dns_check=True
    )
    candidates = gatekeeper(digest_on, settings_on, zone_map, baseline_on)
    assert candidates and candidates[0].flags == ["risky_egress"]

    # Firewall as resolver (LAN or WAN firewall IP) -> never flagged
    for fw_ip in (FW_LAN_IP, FW_WAN_IP):
        fw_dns = [
            make_event(src=LAN_SRC, dst=fw_ip, proto="udp", dport=53,
                       action="pass", iface="em1")
            for _ in range(5)
        ]
        d_fw, s_fw, b_fw = build_digest(
            fw_dns, make_settings, zone_map, egress_dns_check=True
        )
        assert gatekeeper(d_fw, s_fw, zone_map, b_fw) == []


def test_digest_and_flags_unchanged_when_no_risky_egress(make_settings, zone_map, make_event):
    """Fixed event list without risky egress produces identical digest/flags."""
    events = [
        make_event(src=LAN_SRC, dst=INTERNET_DST, proto="tcp", dport=443,
                   action="pass", iface="em1"),
        make_event(src=LAN_SRC, dst=INTERNET_DST, proto="tcp", dport=80,
                   action="pass", iface="em1"),
    ] + lan_scan_events(make_event, n_ports=15)
    digest, settings, baseline = build_digest(events, make_settings, zone_map)
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    assert len(candidates) == 1
    assert set(candidates[0].flags) == {"outbound_lan_block_spike", "port_scan"}
    assert digest.flags == ["outbound_lan_block_spike", "port_scan"]
    assert "risky_egress" not in digest.flags
    assert candidates[0].digest.flags == ["outbound_lan_block_spike", "port_scan"]
