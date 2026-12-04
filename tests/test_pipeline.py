"""Pipeline stages, suppression, failure policy, deep history, Monitor loop.

All offline: LLM via MockRegistry (mock mode) or httpx.MockTransport (live
mode for error paths). No real network anywhere.
"""

import json
import logging
import time
import types
from datetime import datetime, timedelta

import httpx
import pytest

import app.pipeline as pipeline_mod
from app import db
from app.condenser import Condenser, RollingBaseline, gatekeeper
from app.lemonade import LemonadeClient
from app.opnsense import UnreachableError
from app.pipeline import Monitor, Pipeline

START = datetime(2026, 12, 1, 9, 0, 0)
END = START + timedelta(seconds=60)
LAN_SRC = "192.168.1.50"

FAST_BASE = {
    "severity": "medium",
    "category": "port_scan",
    "confidence": 0.9,
    "escalate_to_deep": False,
    "title": "LAN port scan",
    "summary": "192.168.1.50 scanned ports on 10.10.50.10",
}
DEEP = {
    "root_cause": "Compromised LAN host",
    "attack_stage": "recon",
    "affected_assets": [LAN_SRC],
    "evidence": ["20 unique destination ports"],
    "risk": "Reconnaissance",
    "manual_remediation": [
        {"step": 1, "where": "Firewall → Rules → LAN", "action": "Block the host"}
    ],
    "false_positive_likelihood": "low",
}


class FakeNotifier:
    def __init__(self):
        self.sent = []

    async def maybe_send(self, incident):
        self.sent.append(dict(incident))
        return True


def no_network(request):
    raise AssertionError(f"unexpected network call: {request.method} {request.url}")


@pytest.fixture
def make_pipeline(make_settings, db_path, tmp_path):
    def _make(handler=None, **settings_kw):
        settings = make_settings(**settings_kw)
        http = httpx.AsyncClient(
            transport=httpx.MockTransport(handler or no_network)
        )
        lem = LemonadeClient(settings, db_path, http=http)
        notifier = FakeNotifier()
        return settings, Pipeline(settings, db_path, lem, notifier), notifier

    return _make


def scan_window(settings, zone_map, make_event, src=LAN_SRC, n_ports=20):
    condenser = Condenser(settings, zone_map)
    condenser.ingest([
        make_event(src=src, dst="10.10.50.10", proto="tcp", dport=1000 + i)
        for i in range(n_ports)
    ])
    baseline = RollingBaseline(30, 10)
    digest = condenser.close_window(START, END, baseline, "window")
    return digest, gatekeeper(digest, settings, zone_map, baseline)


def quiet_window(settings, zone_map, make_event):
    condenser = Condenser(settings, zone_map)
    condenser.ingest([make_event()])  # single WAN default-deny block
    baseline = RollingBaseline(30, 10)
    digest = condenser.close_window(START, END, baseline, "window")
    return digest, gatekeeper(digest, settings, zone_map, baseline)


def completion(content):
    return {
        "choices": [{"message": {"role": "assistant", "content": content}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


CONTEXT = {"topology": {"wan_if": "em0", "lan_ifs": ["em1"]}, "known_hosts": {}}


# ---- quiet windows ----

async def test_quiet_window_zero_llm_calls(
    make_pipeline, zone_map, make_event, db_path
):
    settings, pipeline, notifier = make_pipeline()
    digest, candidates = quiet_window(settings, zone_map, make_event)
    assert candidates == []
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    assert ids == []
    windows = await db.fetchall("SELECT * FROM windows", db_path=db_path)
    assert len(windows) == 1 and windows[0]["status"] == "quiet"
    assert json.loads(windows[0]["flags_json"]) == []
    assert await db.fetchall("SELECT * FROM llm_usage", db_path=db_path) == []
    assert await db.fetchall("SELECT * FROM incidents", db_path=db_path) == []
    assert notifier.sent == []


# ---- benign suppression ----

async def test_benign_suppression_and_3x_bypass(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, notifier = make_pipeline()
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})

    digest, candidates = scan_window(settings, zone_map, make_event, n_ports=20)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    assert len(ids) == 1
    incident = await db.fetchone("SELECT * FROM incidents WHERE id = ?", (ids[0],), db_path=db_path)
    assert incident["severity"] == "benign"  # stored for the audit trail
    assert notifier.sent == []               # but never notified
    row = await db.fetchone("SELECT * FROM benign_suppression", db_path=db_path)
    assert row["signature"] == candidates[0].signature and row["last_count"] == 20

    # same signature, count < 3×20 → skipped entirely (no LLM call, no incident)
    digest2, candidates2 = scan_window(settings, zone_map, make_event, n_ports=20)
    assert candidates2[0].signature == candidates[0].signature
    assert await pipeline.process_window(digest2, candidates2, CONTEXT) == []
    usage = await db.fetchall("SELECT * FROM llm_usage", db_path=db_path)
    assert len(usage) == 1  # still only the first evaluation
    assert len(await db.fetchall("SELECT * FROM incidents", db_path=db_path)) == 1

    # count ≥ 3×20 → re-evaluated
    digest3, candidates3 = scan_window(settings, zone_map, make_event, n_ports=60)
    ids3 = await pipeline.process_window(digest3, candidates3, CONTEXT)
    assert len(ids3) == 1
    assert len(await db.fetchall("SELECT * FROM llm_usage", db_path=db_path)) == 2


async def test_benign_suppression_expires(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline(benign_reeval_sec=1800)
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})
    digest, candidates = scan_window(settings, zone_map, make_event)
    await pipeline.process_window(digest, candidates, CONTEXT)
    await db.execute(
        "UPDATE benign_suppression SET last_eval_at = ?",
        (time.time() - 1801,), db_path=db_path,
    )
    digest2, candidates2 = scan_window(settings, zone_map, make_event)
    assert len(await pipeline.process_window(digest2, candidates2, CONTEXT)) == 1


# ---- escalation ----

async def test_high_severity_auto_deep_and_notify(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, notifier = make_pipeline()
    MockRegistry.register(
        "opnsense-fast", {**FAST_BASE, "severity": "high", "escalate_to_deep": False}
    )
    MockRegistry.register("opnsense-deep", DEEP)
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    incident = await db.fetchone("SELECT * FROM incidents WHERE id = ?", (ids[0],), db_path=db_path)
    assert incident["severity"] == "high"
    assert incident["src_ip"] == LAN_SRC
    assert json.loads(incident["fast_json"])["severity"] == "high"
    assert incident["deep_json"] is not None and incident["deep_at"] is not None
    assert json.loads(incident["deep_json"])["root_cause"] == "Compromised LAN host"
    assert len(notifier.sent) == 1
    assert notifier.sent[0]["severity"] == "high"
    assert "port_scan" in notifier.sent[0]["flags"]
    window = await db.fetchone("SELECT status FROM windows", db_path=db_path)
    assert window["status"] == "evaluated"


@pytest.mark.parametrize(
    "verdict_kw,expect_deep",
    [
        ({"severity": "critical"}, True),
        ({"severity": "medium", "escalate_to_deep": True}, True),
        ({"severity": "medium", "escalate_to_deep": False}, False),
        ({"severity": "low"}, False),
    ],
)
async def test_escalation_matrix(
    make_pipeline, zone_map, make_event, db_path, verdict_kw, expect_deep
):
    from app.lemonade import MockRegistry

    settings, pipeline, notifier = make_pipeline()
    MockRegistry.register("opnsense-fast", {**FAST_BASE, **verdict_kw})
    MockRegistry.register("opnsense-deep", DEEP)
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    incident = await db.fetchone("SELECT * FROM incidents WHERE id = ?", (ids[0],), db_path=db_path)
    assert (incident["deep_json"] is not None) is expect_deep
    assert len(notifier.sent) == 1  # notification attempt regardless of severity


# ---- failure policy: never lose an alert ----

async def _assert_unknown_incident(db_path, ids, notifier, error_class):
    incident = await db.fetchone("SELECT * FROM incidents WHERE id = ?", (ids[0],), db_path=db_path)
    assert incident["severity"] == "unknown"
    assert incident["fast_json"] is None
    assert incident["title"] == "outbound_lan_block_spike, port_scan"  # Stage 1 flags
    assert error_class in incident["summary"]
    # unknown + meaningful Stage 1 flags → still handed to the notifier,
    # which treats it as medium for the threshold check
    assert len(notifier.sent) == 1 and notifier.sent[0]["severity"] == "unknown"
    return incident


async def test_budget_exceeded_marks_window_skipped_budget(
    make_pipeline, zone_map, make_event, db_path
):
    settings, pipeline, notifier = make_pipeline(
        llm_mode="live", llm_max_calls_per_hour=1
    )
    await db.record_llm_usage(
        "opnsense-fast", 10, 5, 100.0, cached=False, ts=time.time(), db_path=db_path
    )
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)  # no_network transport
    assert len(ids) == 1
    await _assert_unknown_incident(db_path, ids, notifier, "LLMBudgetExceeded")
    window = await db.fetchone("SELECT status FROM windows", db_path=db_path)
    assert window["status"] == "skipped_budget"


async def test_invalid_json_keeps_incident(
    make_pipeline, zone_map, make_event, db_path, monkeypatch
):
    monkeypatch.setattr(pipeline_mod, "FAST_RETRY_DELAY_SEC", 0)
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=completion("this is not JSON"))

    settings, pipeline, notifier = make_pipeline(handler=handler, llm_mode="live")
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    assert len(calls) == 4  # 2 chat_json attempts (initial + repair retry each)
    await _assert_unknown_incident(db_path, ids, notifier, "LLMInvalidJSON")
    window = await db.fetchone("SELECT status FROM windows", db_path=db_path)
    assert window["status"] == "evaluated"


async def test_mock_miss_keeps_incident(
    make_pipeline, zone_map, make_event, db_path
):
    settings, pipeline, notifier = make_pipeline()  # mock mode, nothing registered
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    await _assert_unknown_incident(db_path, ids, notifier, "LLMMockMiss")


async def test_deep_failure_does_not_lose_fast_alert(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, notifier = make_pipeline()
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "critical"})
    # no deep mock registered → LLMMockMiss inside deep_dive
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    incident = await db.fetchone("SELECT * FROM incidents WHERE id = ?", (ids[0],), db_path=db_path)
    assert incident["severity"] == "critical" and incident["deep_json"] is None
    assert len(notifier.sent) == 1  # alert survives the deep failure


# ---- deep dive history ----

async def test_deep_history_query_by_src(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline()
    now = time.time()
    prior_ids = []
    for n, (src, age) in enumerate(
        [(LAN_SRC, 100), (LAN_SRC, 200), (LAN_SRC, 90000), ("192.168.1.99", 50)]
    ):
        prior_ids.append(await db.execute(
            "INSERT INTO incidents (window_id, signature, src_ip, severity, title,"
            " summary, created_at) VALUES (0, 'old', ?, 'low', ?, 'old', ?)",
            (src, f"old-{n}", now - age), db_path=db_path,
        ))
    captured = {}

    def deep_matcher(alias, messages):
        if alias != "opnsense-deep":
            return False
        captured["messages"] = messages
        return True

    MockRegistry.register("opnsense-fast", {**FAST_BASE, "escalate_to_deep": True})
    MockRegistry.register(deep_matcher, DEEP)
    digest, candidates = scan_window(settings, zone_map, make_event)
    await pipeline.process_window(digest, candidates, CONTEXT)
    payload = json.loads(captured["messages"][1]["content"])
    history_titles = {row["title"] for row in payload["history"]}
    # same src within 24 h only; >24 h, other src and the incident itself excluded
    # (ids are deliberately NOT in the payload: they would break cache-key stability)
    assert history_titles == {"old-0", "old-1"}
    assert all("id" not in row for row in payload["history"])
    assert "id" not in payload["incident"]
    assert payload["fast_verdict"]["escalate_to_deep"] is True
    assert payload["incident"]["src_ip"] == LAN_SRC
    assert {f["src"] for f in payload["digest"]["flows"]} == {LAN_SRC}
    assert captured["messages"][0]["role"] == "system"


async def test_manual_deep_dive(make_pipeline, zone_map, make_event, db_path):
    from app.lemonade import MockRegistry
    from app.prompts import DeepAnalysis

    settings, pipeline, _ = make_pipeline()
    MockRegistry.register("opnsense-fast", FAST_BASE)  # medium, no escalation
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    incident = await db.fetchone(
        "SELECT deep_json FROM incidents WHERE id = ?", (ids[0],), db_path=db_path
    )
    assert incident["deep_json"] is None
    MockRegistry.register("opnsense-deep", DEEP)
    result = await pipeline.deep_dive(ids[0])  # button path
    assert isinstance(result, DeepAnalysis)
    incident = await db.fetchone(
        "SELECT deep_json, deep_at FROM incidents WHERE id = ?", (ids[0],), db_path=db_path
    )
    assert incident["deep_json"] is not None and incident["deep_at"] is not None


# ---- Monitor ----

class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def make_monitor(settings, db_path, pipeline, zone_map, source, **kw):
    async def context_source():
        return zone_map

    return Monitor(settings, db_path, source, context_source, pipeline, **kw)


async def test_monitor_window_mode(make_pipeline, zone_map, make_event, db_path):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline(
        poll_sec=10, window_sec=60, context_refresh_sec=300
    )
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})
    polls = []

    async def source():
        batch = [
            make_event(src=LAN_SRC, dst="10.10.50.10", proto="tcp", dport=1000 + i)
            for i in range(20)
        ]
        polls.append(batch)
        return batch

    clock = FakeClock()
    sleeps = []
    monitor = make_monitor(settings, db_path, pipeline, zone_map, source,
                           clock=clock, sleep=None)

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        clock.t += seconds
        if clock.t >= 65:
            monitor.stop()

    monitor.sleep = fake_sleep
    await monitor.run()
    assert len(polls) == 7  # t = 0,10,...,60
    assert sleeps == [10] * 7
    windows = await db.fetchall("SELECT * FROM windows", db_path=db_path)
    assert len(windows) == 1
    digest_json = json.loads(windows[0]["digest_json"])
    assert digest_json["totals"]["block"] == 7 * 20
    assert digest_json["window"]["mode"] == "window"
    # baseline updated AFTER processing with the window's block count
    assert list(monitor.baseline._samples) == [140]


async def test_monitor_sample_mode(make_pipeline, zone_map, make_event, db_path):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline(
        condense_mode="sample", sample_interval_sec=300,
        sample_duration_sec=60, poll_sec=10,
    )
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})
    polls = []

    async def source():
        polls.append(clock.t)
        return [make_event(src=LAN_SRC, dst="10.10.50.10", proto="tcp", dport=1000 + i)
                for i in range(20)]

    clock = FakeClock()
    sleeps = []
    monitor = make_monitor(settings, db_path, pipeline, zone_map, source,
                           clock=clock, sleep=None)

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        clock.t += seconds
        if clock.t >= 400:
            monitor.stop()

    monitor.sleep = fake_sleep
    await monitor.run()
    # sleep interval → poll every poll_sec for the duration → close
    assert sleeps == [300] + [10] * 6 + [300]
    assert polls == [300, 310, 320, 330, 340, 350, 360]
    windows = await db.fetchall("SELECT * FROM windows", db_path=db_path)
    assert len(windows) == 1 and windows[0]["mode"] == "sample"


async def test_monitor_source_error_recovery_with_backoff(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline(poll_sec=10, window_sec=60)
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})
    attempts = []

    async def source():
        attempts.append(clock.t)
        if len(attempts) <= 2:
            raise UnreachableError("OPNsense unreachable")
        return [make_event(src=LAN_SRC, dst="10.10.50.10", proto="tcp", dport=1000 + i)
                for i in range(20)]

    clock = FakeClock()
    sleeps = []
    monitor = make_monitor(settings, db_path, pipeline, zone_map, source,
                           clock=clock, sleep=None)

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        clock.t += seconds
        if clock.t >= 65:
            monitor.stop()

    monitor.sleep = fake_sleep
    await monitor.run()  # the loop must survive the source errors
    assert attempts == [0, 20, 60]        # backoff 10*2, then 10*4
    assert sleeps == [20, 40, 10]
    windows = await db.fetchall("SELECT * FROM windows", db_path=db_path)
    assert len(windows) == 1
    assert json.loads(windows[0]["digest_json"])["totals"]["block"] == 20


async def test_monitor_context_refresh_keeps_accumulated_events(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline(
        poll_sec=10, window_sec=60, context_refresh_sec=30
    )
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})
    context_calls = []

    async def source():
        return [make_event()]

    async def context_source():
        context_calls.append(clock.t)
        return zone_map

    clock = FakeClock()
    monitor = Monitor(settings, db_path, source, context_source, pipeline,
                      clock=clock, sleep=None)
    condensers = []

    async def fake_sleep(seconds):
        clock.t += seconds
        condensers.append(monitor.condenser)
        if clock.t >= 65:
            monitor.stop()

    monitor.sleep = fake_sleep
    await monitor.run()
    assert context_calls == [0, 30, 60]  # refreshed every context_refresh_sec
    assert len(set(id(c) for c in condensers)) == 1  # events not lost on refresh
    windows = await db.fetchall("SELECT * FROM windows", db_path=db_path)
    assert json.loads(windows[0]["digest_json"])["totals"]["block"] == 7


async def test_monitor_event_gap_note(make_pipeline, zone_map, make_event, db_path):
    settings, pipeline, _ = make_pipeline()

    async def source():
        return [make_event()]

    opn = types.SimpleNamespace(last_fetch_gap=True)
    monitor = make_monitor(settings, db_path, pipeline, zone_map, source, opn=opn)
    await monitor.tick()
    await monitor.close_and_process()
    windows = await db.fetchall("SELECT * FROM windows", db_path=db_path)
    assert json.loads(windows[0]["digest_json"])["notes"] == ["event_gap"]
    assert opn.last_fetch_gap is False  # consumed
    await monitor.tick()
    await monitor.close_and_process()
    windows = await db.fetchall("SELECT * FROM windows ORDER BY id", db_path=db_path)
    assert json.loads(windows[1]["digest_json"])["notes"] == []


# ---- incident dedup ----

async def test_incident_dedup_repeat_scan_bumps_hit_count(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, notifier = make_pipeline()
    MockRegistry.register("opnsense-fast", FAST_BASE)  # medium, no deep
    for _ in range(5):
        digest, candidates = scan_window(settings, zone_map, make_event)
        await pipeline.process_window(digest, candidates, CONTEXT)
    incidents = await db.fetchall("SELECT * FROM incidents", db_path=db_path)
    assert len(incidents) == 1
    assert incidents[0]["hit_count"] == 5
    assert incidents[0]["last_seen"] >= incidents[0]["created_at"]
    usage = await db.fetchall("SELECT * FROM llm_usage", db_path=db_path)
    assert len(usage) == 1          # LLM called exactly once
    assert len(notifier.sent) == 1  # Discord sent exactly once
    assert len(await db.fetchall("SELECT * FROM windows", db_path=db_path)) == 5


async def test_incident_dedup_window_expiry_creates_new_incident(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline(incident_dedup_sec=600)
    MockRegistry.register("opnsense-fast", FAST_BASE)
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    await db.execute(
        "UPDATE incidents SET created_at = ? WHERE id = ?",
        (time.time() - 601, ids[0]), db_path=db_path,
    )
    digest2, candidates2 = scan_window(settings, zone_map, make_event)
    ids2 = await pipeline.process_window(digest2, candidates2, CONTEXT)
    assert len(ids2) == 1 and ids2[0] != ids[0]
    incidents = await db.fetchall("SELECT * FROM incidents ORDER BY id", db_path=db_path)
    assert len(incidents) == 2
    assert incidents[0]["hit_count"] == 1 and incidents[1]["hit_count"] == 1
    assert len(await db.fetchall("SELECT * FROM llm_usage", db_path=db_path)) == 2


async def test_unknown_incidents_not_deduped(
    make_pipeline, zone_map, make_event, db_path
):
    # No mock registered → LLMMockMiss → severity unknown, fast_json NULL.
    settings, pipeline, _ = make_pipeline()
    for _ in range(2):
        digest, candidates = scan_window(settings, zone_map, make_event)
        await pipeline.process_window(digest, candidates, CONTEXT)
    incidents = await db.fetchall("SELECT * FROM incidents", db_path=db_path)
    assert len(incidents) == 2  # re-evaluated, not deduped
    assert all(i["severity"] == "unknown" and i["hit_count"] == 1 for i in incidents)


async def test_dedup_ignores_benign_incidents(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline(benign_reeval_sec=0)  # no benign cooldown
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})
    for _ in range(2):
        digest, candidates = scan_window(settings, zone_map, make_event)
        await pipeline.process_window(digest, candidates, CONTEXT)
    incidents = await db.fetchall("SELECT * FROM incidents", db_path=db_path)
    # benign rows are never dedup targets: both evaluations stored plainly
    assert len(incidents) == 2
    assert all(i["severity"] == "benign" and i["hit_count"] == 1 for i in incidents)


# ---- title fallback & token budgets ----

async def test_empty_fast_title_falls_back(make_pipeline, zone_map, make_event, db_path):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline()
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "title": ""})
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    incident = await db.fetchone(
        "SELECT title FROM incidents WHERE id = ?", (ids[0],), db_path=db_path
    )
    assert incident["title"] == f"port_scan: {LAN_SRC}"


async def test_pipeline_uses_configurable_token_budgets(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline(
        fast_max_tokens=1234, deep_max_tokens=8888, deep_timeout_sec=177
    )
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "critical"})
    MockRegistry.register("opnsense-deep", DEEP)
    calls = {}
    original = pipeline.lem.chat_json

    async def spy(alias, system, user, schema, **kw):
        calls[alias] = kw
        return await original(alias, system, user, schema, **kw)

    pipeline.lem.chat_json = spy
    digest, candidates = scan_window(settings, zone_map, make_event)
    await pipeline.process_window(digest, candidates, CONTEXT)
    assert calls["opnsense-fast"] == {
        "max_tokens": 1234, "timeout": 30, "reasoning_effort": "low",
    }
    assert calls["opnsense-deep"] == {
        "max_tokens": 8888, "timeout": 177, "reasoning_effort": "low",
    }


# ---- Monitor context resilience ----

async def test_monitor_context_failure_at_start_then_recovers(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline(
        poll_sec=10, window_sec=60, context_refresh_sec=300
    )
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})
    context_calls = []
    polls = []

    async def context_source():
        context_calls.append(clock.t)
        if len(context_calls) <= 2:
            raise UnreachableError("OPNsense unreachable")
        return zone_map

    async def source():
        polls.append(clock.t)
        return [make_event(src=LAN_SRC, dst="10.10.50.10", proto="tcp", dport=1000 + i)
                for i in range(20)]

    clock = FakeClock()
    sleeps = []
    monitor = Monitor(settings, db_path, source, context_source, pipeline,
                      clock=clock, sleep=None)

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        clock.t += seconds
        if clock.t >= 65:
            monitor.stop()

    monitor.sleep = fake_sleep
    await monitor.run()  # startup context failure must NOT kill the loop
    assert context_calls == [0, 0, 40]  # failures at start, recovery after backoff
    assert polls == [40, 50, 60]        # no polls before a zone map exists
    assert sleeps == [40, 10, 10, 10]   # context failures counted toward backoff
    windows = await db.fetchall("SELECT * FROM windows", db_path=db_path)
    assert len(windows) == 1
    assert json.loads(windows[0]["digest_json"])["totals"]["block"] == 60


async def test_monitor_context_refresh_failure_keeps_map_and_events(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline(
        poll_sec=10, window_sec=60, context_refresh_sec=30
    )
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})
    context_calls = []

    async def context_source():
        context_calls.append(clock.t)
        if len(context_calls) == 2:  # the refresh at t=30 fails
            raise UnreachableError("OPNsense unreachable")
        return zone_map

    async def source():
        return [make_event()]

    clock = FakeClock()
    monitor = Monitor(settings, db_path, source, context_source, pipeline,
                      clock=clock, sleep=None)
    condensers = []

    async def fake_sleep(seconds):
        clock.t += seconds
        condensers.append(monitor.condenser)
        if clock.t >= 65:
            monitor.stop()

    monitor.sleep = fake_sleep
    await monitor.run()
    assert context_calls == [0, 30, 40]  # failed refresh retried on the next tick
    assert monitor.zone_map is zone_map  # old map retained through the failure
    assert len(set(id(c) for c in condensers)) == 1  # accumulated events survive
    windows = await db.fetchall("SELECT * FROM windows", db_path=db_path)
    assert len(windows) == 1
    assert json.loads(windows[0]["digest_json"])["totals"]["block"] == 7  # nothing lost


async def test_monitor_without_context_skips_gracefully(
    make_pipeline, zone_map, db_path
):
    settings, pipeline, _ = make_pipeline()

    async def context_source():
        raise UnreachableError("OPNsense unreachable")

    async def source():
        raise AssertionError("source must not be polled without a zone map")

    monitor = Monitor(settings, db_path, source, context_source, pipeline)
    await monitor.tick()               # must not raise
    assert await monitor.close_and_process() == []  # no window closed
    assert monitor._failures == 2      # both attempts count toward backoff
    assert await db.fetchall("SELECT * FROM windows", db_path=db_path) == []


# ---- poll-gap windows (§15: catch-up after an OPNsense outage) ----

async def test_monitor_poll_gap_window_suppresses_anomaly_and_baseline(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline()
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})
    attempts = []

    async def source():
        attempts.append(1)
        if len(attempts) == 1:
            raise UnreachableError("OPNsense unreachable")
        # catch-up batch: 60 blocks vs baseline mean 10 → would be an anomaly
        return [
            make_event(src=LAN_SRC, dst="10.10.50.10", proto="tcp", dport=1000 + i)
            for i in range(20)
            for _ in range(3)
        ]

    monitor = make_monitor(settings, db_path, pipeline, zone_map, source)
    for _ in range(10):
        monitor.baseline.update(10)

    await monitor.tick()  # failed poll → gap marked
    await monitor.tick()  # catch-up events ingested
    await monitor.close_and_process()
    windows = await db.fetchall("SELECT * FROM windows ORDER BY id", db_path=db_path)
    assert len(windows) == 1  # window rows still stored
    digest_json = json.loads(windows[0]["digest_json"])
    assert digest_json["notes"] == ["poll_gap"]
    assert digest_json["totals"]["block"] == 60
    flags = json.loads(windows[0]["flags_json"])
    assert "port_scan" in flags                      # other flags still work
    assert "block_count_anomaly" not in flags        # anomaly suppressed
    assert list(monitor.baseline._samples) == [10] * 10  # baseline NOT updated

    # the following normal window evaluates normally (anomaly back on)
    await monitor.tick()
    await monitor.close_and_process()
    windows = await db.fetchall("SELECT * FROM windows ORDER BY id", db_path=db_path)
    digest_json2 = json.loads(windows[1]["digest_json"])
    assert digest_json2["notes"] == []
    flags2 = json.loads(windows[1]["flags_json"])
    assert "block_count_anomaly" in flags2
    assert list(monitor.baseline._samples) == [10] * 10 + [60]


# ---- re-evaluate unknown incidents (§15) ----

async def _unknown_incident(pipeline, settings, zone_map, make_event):
    """LLM down (no mock registered) → unknown incident with Stage 1 flags."""
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    assert len(ids) == 1
    return ids[0], candidates[0]


async def test_reevaluate_updates_same_row_with_live_payload(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry
    from app.prompts import build_fast_user

    settings, pipeline, notifier = make_pipeline()
    incident_id, live_candidate = await _unknown_incident(
        pipeline, settings, zone_map, make_event
    )
    captured = {}

    def fast_matcher(alias, messages):
        if alias != "opnsense-fast":
            return False
        captured["messages"] = messages
        return True

    MockRegistry.register(fast_matcher, FAST_BASE)  # medium, no escalation
    verdict = await pipeline.reevaluate(incident_id)
    assert verdict.severity == "medium"

    rows = await db.fetchall("SELECT * FROM incidents", db_path=db_path)
    assert len(rows) == 1 and rows[0]["id"] == incident_id  # SAME row, no new one
    row = rows[0]
    assert row["severity"] == "medium" and row["category"] == "port_scan"
    assert row["confidence"] == 0.9
    assert row["title"] == FAST_BASE["title"] and row["summary"] == FAST_BASE["summary"]
    assert json.loads(row["fast_json"])["severity"] == "medium"
    assert row["deep_json"] is None  # medium without escalation
    # the Stage 2A payload equals the live path's byte-for-byte (same builder)
    assert captured["messages"][1]["content"] == build_fast_user(live_candidate, CONTEXT)
    payload = json.loads(captured["messages"][1]["content"])
    assert {f["src"] for f in payload["flows"]} == {LAN_SRC}
    assert payload["target_actor"]["src"] == LAN_SRC
    # Discord follow-up ran with the UPDATED severity
    assert notifier.sent[-1]["severity"] == "medium"
    assert notifier.sent[-1]["flags"] == live_candidate.flags


async def test_reevaluate_benign_upserts_suppression(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, notifier = make_pipeline()
    incident_id, candidate = await _unknown_incident(
        pipeline, settings, zone_map, make_event
    )
    sent_before = len(notifier.sent)
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "severity": "benign"})
    verdict = await pipeline.reevaluate(incident_id)
    assert verdict.severity == "benign"
    row = await db.fetchone(
        "SELECT severity FROM incidents WHERE id = ?", (incident_id,), db_path=db_path
    )
    assert row["severity"] == "benign"
    suppression = await db.fetchone("SELECT * FROM benign_suppression", db_path=db_path)
    assert suppression["signature"] == candidate.signature
    assert suppression["last_count"] == candidate.count
    assert len(notifier.sent) == sent_before  # benign: no notification
    assert len(await db.fetchall("SELECT * FROM incidents", db_path=db_path)) == 1


async def test_reevaluate_high_auto_deep_dive(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, notifier = make_pipeline()
    incident_id, _ = await _unknown_incident(pipeline, settings, zone_map, make_event)
    MockRegistry.register(
        "opnsense-fast", {**FAST_BASE, "severity": "high", "escalate_to_deep": False}
    )
    MockRegistry.register("opnsense-deep", DEEP)
    await pipeline.reevaluate(incident_id)
    row = await db.fetchone(
        "SELECT * FROM incidents WHERE id = ?", (incident_id,), db_path=db_path
    )
    assert row["severity"] == "high"
    assert row["deep_json"] is not None and row["deep_at"] is not None
    assert notifier.sent[-1]["severity"] == "high"


async def test_reevaluate_escalate_to_deep_flag(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import MockRegistry

    settings, pipeline, _ = make_pipeline()
    incident_id, _ = await _unknown_incident(pipeline, settings, zone_map, make_event)
    MockRegistry.register("opnsense-fast", {**FAST_BASE, "escalate_to_deep": True})
    MockRegistry.register("opnsense-deep", DEEP)
    await pipeline.reevaluate(incident_id)
    row = await db.fetchone(
        "SELECT deep_json FROM incidents WHERE id = ?", (incident_id,), db_path=db_path
    )
    assert row["deep_json"] is not None


async def test_reevaluate_rejects_non_unknown(make_pipeline, zone_map, make_event, db_path):
    from app.lemonade import MockRegistry
    from app.pipeline import NotUnknownError

    settings, pipeline, _ = make_pipeline()
    MockRegistry.register("opnsense-fast", FAST_BASE)
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)  # medium
    with pytest.raises(NotUnknownError):
        await pipeline.reevaluate(ids[0])


async def test_reevaluate_missing_incident_and_digest(
    make_pipeline, zone_map, make_event, db_path
):
    from app.pipeline import DigestMissingError

    settings, pipeline, _ = make_pipeline()
    with pytest.raises(ValueError):
        await pipeline.reevaluate(99999)
    incident_id, _ = await _unknown_incident(pipeline, settings, zone_map, make_event)
    await db.execute(
        "UPDATE windows SET digest_json = NULL WHERE id = (SELECT window_id FROM"
        " incidents WHERE id = ?)",
        (incident_id,), db_path=db_path,
    )
    with pytest.raises(DigestMissingError):
        await pipeline.reevaluate(incident_id)


async def test_reevaluate_llm_failure_leaves_row_untouched(
    make_pipeline, zone_map, make_event, db_path
):
    from app.lemonade import LLMMockMiss

    settings, pipeline, _ = make_pipeline()
    incident_id, _ = await _unknown_incident(pipeline, settings, zone_map, make_event)
    with pytest.raises(LLMMockMiss):  # still no mock registered
        await pipeline.reevaluate(incident_id)
    row = await db.fetchone(
        "SELECT severity, fast_json FROM incidents WHERE id = ?",
        (incident_id,), db_path=db_path,
    )
    assert row["severity"] == "unknown" and row["fast_json"] is None


# ---- one fast-model retry ----

async def test_fast_model_retries_once_and_recovers(
    make_pipeline, zone_map, make_event, db_path, monkeypatch, caplog
):
    monkeypatch.setattr(pipeline_mod, "FAST_RETRY_DELAY_SEC", 0)
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise httpx.ConnectError("https://secret-lem/api refused", request=request)
        return httpx.Response(200, json=completion(json.dumps(FAST_BASE)))

    settings, pipeline, notifier = make_pipeline(handler=handler, llm_mode="live")
    digest, candidates = scan_window(settings, zone_map, make_event)
    with caplog.at_level(logging.WARNING):
        ids = await pipeline.process_window(digest, candidates, CONTEXT)

    assert calls == 2
    assert len(ids) == 1
    incident = await db.fetchone(
        "SELECT severity, fast_json FROM incidents WHERE id = ?",
        (ids[0],), db_path=db_path,
    )
    assert incident["severity"] == "medium"
    assert incident["fast_json"] is not None
    assert len(notifier.sent) == 1 and notifier.sent[0]["severity"] == "medium"
    assert any(
        "LemonadeError" in rec.message and "secret-lem" not in rec.message
        for rec in caplog.records
    )


async def test_fast_model_both_fail_creates_unknown_incident(
    make_pipeline, zone_map, make_event, db_path, monkeypatch
):
    monkeypatch.setattr(pipeline_mod, "FAST_RETRY_DELAY_SEC", 0)
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="upstream down")

    settings, pipeline, notifier = make_pipeline(handler=handler, llm_mode="live")
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    assert calls == 2
    await _assert_unknown_incident(db_path, ids, notifier, "LemonadeError")


async def test_fast_model_no_retry_on_budget_or_mock_miss(
    make_pipeline, zone_map, make_event, db_path, monkeypatch
):
    from app.lemonade import LLMBudgetExceeded, LLMMockMiss

    sleeps = []

    async def fake_sleep(sec):
        sleeps.append(sec)

    monkeypatch.setattr(pipeline_mod.asyncio, "sleep", fake_sleep)

    # 1) LLMBudgetExceeded -> no retry, no sleep
    settings, pipeline, notifier = make_pipeline(llm_mode="live", llm_max_calls_per_hour=1)
    await db.record_llm_usage(
        "opnsense-fast", 10, 5, 100.0, cached=False, ts=time.time(), db_path=db_path
    )
    calls_budget = 0
    orig_chat = pipeline.lem.chat_json

    async def spy_budget(*args, **kwargs):
        nonlocal calls_budget
        calls_budget += 1
        return await orig_chat(*args, **kwargs)

    pipeline.lem.chat_json = spy_budget
    digest, candidates = scan_window(settings, zone_map, make_event)
    ids = await pipeline.process_window(digest, candidates, CONTEXT)
    assert calls_budget == 1 and sleeps == []
    await _assert_unknown_incident(db_path, ids, notifier, LLMBudgetExceeded.__name__)

    # 2) LLMMockMiss in mock mode -> no retry, no sleep
    settings2, pipeline2, notifier2 = make_pipeline(llm_mode="mock")
    calls_mock = 0
    orig_mock_chat = pipeline2.lem.chat_json

    async def spy_mock(*args, **kwargs):
        nonlocal calls_mock
        calls_mock += 1
        return await orig_mock_chat(*args, **kwargs)

    pipeline2.lem.chat_json = spy_mock
    digest2, candidates2 = scan_window(settings2, zone_map, make_event)
    ids2 = await pipeline2.process_window(digest2, candidates2, CONTEXT)
    assert calls_mock == 1 and sleeps == []
    await _assert_unknown_incident(db_path, ids2, notifier2, LLMMockMiss.__name__)


async def test_reevaluate_retries_once_and_skips_budget_or_mock_miss(
    make_pipeline, zone_map, make_event, db_path, monkeypatch
):
    from app.lemonade import LemonadeError, LLMBudgetExceeded, LLMMockMiss

    monkeypatch.setattr(pipeline_mod, "FAST_RETRY_DELAY_SEC", 0)

    # Create an unknown incident first in mock mode
    settings, pipeline, _ = make_pipeline(llm_mode="mock")
    incident_id, _ = await _unknown_incident(pipeline, settings, zone_map, make_event)

    # LLMMockMiss during reevaluate -> 1 call only (no retry)
    calls_mock = 0
    orig_mock = pipeline.lem.chat_json

    async def spy_mock(*args, **kwargs):
        nonlocal calls_mock
        calls_mock += 1
        return await orig_mock(*args, **kwargs)

    pipeline.lem.chat_json = spy_mock
    with pytest.raises(LLMMockMiss):
        await pipeline.reevaluate(incident_id)
    assert calls_mock == 1

    # Switch to live handler: fail once, then succeed -> 2 calls, incident updated
    calls_live = 0

    def recover_handler(request):
        nonlocal calls_live
        calls_live += 1
        if calls_live == 1:
            return httpx.Response(503, text="busy")
        return httpx.Response(200, json=completion(json.dumps(FAST_BASE)))

    live_settings, live_pipeline, _ = make_pipeline(handler=recover_handler, llm_mode="live")
    verdict = await live_pipeline.reevaluate(incident_id)
    assert calls_live == 2 and verdict.severity == "medium"
    row = await db.fetchone(
        "SELECT severity, fast_json FROM incidents WHERE id = ?",
        (incident_id,), db_path=db_path,
    )
    assert row["severity"] == "medium" and row["fast_json"] is not None

    # Second unknown incident (different src so dedup does not bump incident_id):
    digest2, candidates2 = scan_window(
        settings, zone_map, make_event, src="192.168.1.51"
    )
    inc2 = (await pipeline.process_window(digest2, candidates2, CONTEXT))[0]
    calls_fail = 0

    def fail_handler(request):
        nonlocal calls_fail
        calls_fail += 1
        return httpx.Response(503, text="still down")

    _, fail_pipeline, _ = make_pipeline(handler=fail_handler, llm_mode="live")
    with pytest.raises(LemonadeError):
        await fail_pipeline.reevaluate(inc2)
    assert calls_fail == 2

    # LLMBudgetExceeded on reevaluate -> 1 attempt only
    _, budget_pipeline, _ = make_pipeline(
        handler=fail_handler, llm_mode="live", llm_max_calls_per_hour=1
    )
    await db.record_llm_usage(
        "opnsense-fast", 10, 5, 100.0, cached=False, ts=time.time(), db_path=db_path
    )
    calls_b = 0
    orig_b = budget_pipeline.lem.chat_json

    async def spy_b(*args, **kwargs):
        nonlocal calls_b
        calls_b += 1
        return await orig_b(*args, **kwargs)

    budget_pipeline.lem.chat_json = spy_b
    with pytest.raises(LLMBudgetExceeded):
        await budget_pipeline.reevaluate(inc2)
    assert calls_b == 1