"""Edge-case matrix (offline): source failures, hostile input, a 10 000-event
window, concurrency, shutdown with work in flight,
config.xml guards, the budget banner and API input bounds."""

import asyncio
import json
import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app import db
from app.auditor import (
    MAX_CONFIG_BYTES,
    ConfigParseError,
    ConfigTooLarge,
    scrub_config,
)
from app.condenser import Condenser, RollingBaseline, gatekeeper
from app.lemonade import MockRegistry
from app.main import create_app
from app.opnsense import (
    ArpEntry,
    AuthError,
    BadPayload,
    InterfaceInfo,
    OpnsenseClient,
    UnreachableError,
    build_zone_map,
)
from app.security import BODY_TOO_LARGE, MAX_BODY_BYTES

START = datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)
END = START + timedelta(seconds=60)
LAN_SRC = "192.168.1.50"

FAST = {
    "severity": "medium", "category": "port_scan", "confidence": 0.9,
    "escalate_to_deep": False, "title": "LAN port scan", "summary": "scan",
}
REVIEW = {
    "overall_risk": "high", "narrative": "review", "prioritized_fixes": [],
    "additional_risks": [],
}
HOSTILE = [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    "' OR 1=1 --",
    "x" * 5000,
    "مرحبا بالعالم ‮rtl-override‬",
    "日本語ホスト\\n\\r injected",
]


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(start_background=False, **settings_kw):
        return create_app(
            make_settings(db_path=db_path, **settings_kw),
            start_background=start_background,
        )

    return _make


def wait_for(predicate, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def scan_digest(settings, zone_map, make_event, src=LAN_SRC, n_ports=20, **event_kw):
    condenser = Condenser(settings, zone_map)
    condenser.ingest([
        make_event(src=src, dst="10.10.50.10", proto="tcp", dport=1000 + i, **event_kw)
        for i in range(n_ports)
    ])
    baseline = RollingBaseline(30, 10)
    digest = condenser.close_window(START, END, baseline, "window")
    return digest, gatekeeper(digest, settings, zone_map, baseline)


# ---- 1. OPNsense failures during monitoring ----

@pytest.mark.parametrize("error_class", [AuthError, UnreachableError, BadPayload])
def test_monitor_survives_opnsense_errors_and_recovers(
    make_app, zone_map, make_event, error_class
):
    app = make_app(start_background=True, autostart=True, poll_sec=1, window_sec=1)
    ctx = app.state.ctx
    calls = []

    async def source():
        calls.append(1)
        if len(calls) <= 2:
            raise error_class("failed for https://fw.secret with OPNSEC-42")
        return [make_event()]

    async def context_source():
        return zone_map

    ctx.monitor_source = source
    ctx.monitor_context_source = context_source
    with TestClient(app) as client:
        assert wait_for(
            lambda: client.get("/healthz").json()["monitor"]["last_error_class"]
            == error_class.__name__
        ), "error class never reported"
        health = client.get("/healthz")
        assert "fw.secret" not in health.text and "OPNSEC-42" not in health.text
        status = client.get("/partials/status")
        assert status.status_code == 200
        assert f"last error: {error_class.__name__}" in status.text
        # the loop keeps running and recovers once the source does
        assert wait_for(
            lambda: client.get("/healthz").json()["monitor"]["windows_processed"] >= 1
        ), "monitor never recovered"
        assert client.get("/healthz").json()["monitor"]["running"] is True


def test_context_source_failure_reported_and_survived(make_app, zone_map, make_event):
    app = make_app(start_background=True, autostart=True, poll_sec=1, window_sec=1)
    ctx = app.state.ctx
    calls = []

    async def context_source():
        calls.append(1)
        if len(calls) <= 2:
            raise UnreachableError("interfaces unreachable")
        return zone_map

    async def source():
        return [make_event()]

    ctx.monitor_source = source
    ctx.monitor_context_source = context_source
    with TestClient(app) as client:
        assert wait_for(
            lambda: client.get("/healthz").json()["monitor"]["last_error_class"]
            == "UnreachableError"
        )
        assert wait_for(
            lambda: client.get("/healthz").json()["monitor"]["windows_processed"] >= 1
        )


# ---- 2. hostile strings in log / ARP / alias / rule fields ----

def test_non_numeric_port_is_bad_payload_not_a_crash(make_settings):
    row = {
        "__digest__": "d1", "__timestamp__": "2026-12-01T09:00:00", "interface": "em0",
        "action": "block", "dir": "in", "protoname": "tcp", "src": "10.0.0.1",
        "dst": "10.0.0.2", "srcport": "not-a-port", "dstport": 22,
    }
    with pytest.raises(BadPayload):
        OpnsenseClient._parse_fw_events([row])
    # None / empty ports are legal (ICMP) and stay None
    row["srcport"] = None
    row["dstport"] = ""
    events = OpnsenseClient._parse_fw_events([row])
    assert events[0].srcport is None and events[0].dstport is None


@pytest.mark.parametrize("payload", HOSTILE)
def test_hostile_log_and_arp_fields_reach_the_ui_escaped(
    make_app, make_event, make_settings, db_path, payload
):
    interfaces = [
        InterfaceInfo(device="em0", identifier="wan", ipv4=["10.10.100.67/16"]),
        InterfaceInfo(device="em1", identifier="lan", ipv4=["192.168.1.1/24"]),
    ]
    arp = [ArpEntry(ip=LAN_SRC, hostname=payload, manufacturer=payload)]
    zone_map = build_zone_map(interfaces, arp)
    app = make_app()
    ctx = app.state.ctx
    MockRegistry.register("opnsense-fast", {
        **FAST, "title": payload, "summary": payload,
    })
    digest, candidates = scan_digest(
        ctx.settings, zone_map, make_event, label=payload, iface=payload
    )
    assert candidates, "hostile fields must not break detection"
    with TestClient(app) as client:
        ids = client.portal.call(ctx.pipeline.process_window, digest, candidates, {})
        assert len(ids) == 1
        for path in ("/partials/incidents", f"/partials/incidents/{ids[0]}", "/"):
            response = client.get(path)
            assert response.status_code == 200, path
            assert "<script>alert(1)</script>" not in response.text
            assert "<img src=x" not in response.text
        detail = client.get(f"/partials/incidents/{ids[0]}").text
        if payload.startswith("<"):
            assert "&lt;" in detail            # escaped, not dropped
        assert "unescaped" not in detail


def test_hostile_source_ip_and_none_ports_do_not_crash_the_pipeline(
    make_app, make_event, zone_map
):
    app = make_app()
    ctx = app.state.ctx
    MockRegistry.register("opnsense-fast", FAST)
    condenser = Condenser(ctx.settings, zone_map)
    condenser.ingest([
        make_event(src='<script>alert("x")</script>', dst="10.10.50.10",
                   proto="tcp", dport=1000 + i, sport=None, label="‮rtl")
        for i in range(20)
    ])
    baseline = RollingBaseline(30, 10)
    digest = condenser.close_window(START, END, baseline, "window")
    candidates = gatekeeper(digest, ctx.settings, zone_map, baseline)
    with TestClient(app) as client:
        ids = client.portal.call(ctx.pipeline.process_window, digest, candidates, {})
        assert ids
        response = client.get(f"/partials/incidents/{ids[0]}")
        assert response.status_code == 200
        assert "<script>alert(" not in response.text


@pytest.mark.parametrize("payload", ['<script>alert(1)</script>', "x" * 3000, "‮rtl_ALIAS"])
def test_hostile_alias_and_rule_fields_in_audit(make_app, payload):
    escaped = payload.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    xml = (
        "<opnsense><system><hostname>fw</hostname></system>"
        "<OPNsense><Firewall><Alias><aliases>"
        f'<alias uuid="u1"><name>{escaped}</name><type>host</type>'
        "<content></content><enabled>1</enabled></alias>"
        "</aliases></Alias></Firewall><Filter><rules>"
        f'<rule uuid="r1"><enabled>1</enabled><action>pass</action><interface>wan</interface>'
        f"<source_net>any</source_net><destination_net>any</destination_net>"
        f"<description>{escaped}</description></rule>"
        "</rules></Filter></OPNsense></opnsense>"
    )

    class Opn:
        async def download_config(self):
            return xml

        async def firmware_status(self):
            return {"status": "ok"}

        async def aclose(self):
            pass

    app = make_app()
    app.state.ctx.opn = Opn()
    MockRegistry.register("opnsense-deep", REVIEW)
    with TestClient(app) as client:
        response = client.post("/api/audit", json={})
        assert response.status_code == 200
        audit_id = response.json()["audit_id"]
        for path in (f"/partials/audit/{audit_id}", "/audit"):
            page = client.get(path)
            assert page.status_code == 200
            assert "<script>alert(1)</script>" not in page.text


def test_missing_optional_fields_are_tolerated(make_settings, zone_map, make_event):
    """None-ish ARP/interface fields must not blow up the zone map."""
    interfaces = [InterfaceInfo(device="em2", identifier="", description="", ipv4=[])]
    arp = [ArpEntry(ip="192.168.1.9", hostname="", manufacturer="")]
    zm = build_zone_map(interfaces, arp)
    assert zm.zone_of("192.168.1.9") == "UNKNOWN"
    assert zm.host_of("192.168.1.9") is None
    assert zm.zone_of("not-an-ip") == "UNKNOWN"
    assert zm.is_broadcast("not-an-ip") is False


# ---- 3. large window ----

def test_ten_thousand_event_window_is_fast_and_bounded(make_settings, make_event):
    settings = make_settings(top_flows=25, max_candidates=3)
    zone_map = build_zone_map([
        InterfaceInfo(device="em0", identifier="wan", ipv4=["10.10.100.67/16"]),
        InterfaceInfo(device="em1", identifier="lan", ipv4=["192.168.1.1/24"]),
    ])
    events = [
        make_event(src=f"192.168.1.{i % 5}", dst="203.0.113.7", proto="tcp",
                   dport=1000 + i % 3000, label="x" * 50)
        for i in range(10_000)
    ]
    condenser = Condenser(settings, zone_map)
    baseline = RollingBaseline(30, 10)
    started = time.perf_counter()
    condenser.ingest(events)
    digest = condenser.close_window(START, END, baseline, "window")
    candidates = gatekeeper(digest, settings, zone_map, baseline)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"10k-event window took {elapsed:.2f}s"
    assert digest.totals.block_count == 10_000
    assert len(digest.flows) <= settings.top_flows + 1        # + rolled-up "other"
    assert len(candidates) <= settings.max_candidates
    assert len(digest.samples) <= settings.attach_raw_lines
    payload = digest.model_dump_json(by_alias=True)
    assert len(payload) < 20_000, len(payload)               # token-bounded
    assert "all_flows" not in json.loads(payload)            # never serialized
    for candidate in candidates:
        assert len(candidate.digest.flows) <= settings.top_flows
        assert len(candidate.digest.model_dump_json()) < 20_000


# ---- 4. concurrency: pipeline writes while the API reads / writes settings ----

def test_concurrent_processing_reads_and_settings_posts(make_app, zone_map, make_event):
    app = make_app()
    ctx = app.state.ctx
    MockRegistry.register("opnsense-fast", FAST)

    async def broken_telemetry():
        raise RuntimeError("offline")

    ctx.lem.telemetry = broken_telemetry
    digests = [scan_digest(ctx.settings, zone_map, make_event)[0] for _ in range(12)]
    candidate_sets = [
        gatekeeper(d, ctx.settings, zone_map, RollingBaseline(30, 10)) for d in digests
    ]

    with TestClient(app) as client:
        async def worker():
            for digest, candidates in zip(digests, candidate_sets, strict=True):
                await ctx.pipeline.process_window(digest, candidates, {})

        # wrap in a list: portal.call would otherwise await the task itself
        # and the API calls below would run after it, not alongside it
        task = client.portal.call(lambda: [asyncio.create_task(worker())])[0]
        responses = []
        for i in range(12):
            responses.append(client.get("/api/incidents"))
            responses.append(client.get("/api/telemetry"))
            responses.append(client.get("/partials/incidents"))
            responses.append(client.post("/api/settings", json={"window_sec": 60 + i}))
        async def join():
            await asyncio.wait_for(task, timeout=30)

        client.portal.call(join)
        for response in responses:
            assert response.status_code < 500, response.text
            assert "database is locked" not in response.text
        rows = client.get("/api/incidents").json()
        assert rows                       # the writes landed
        assert client.get("/healthz").status_code == 200


# ---- 5. shutdown with an LLM call in flight ----

def test_shutdown_with_monitor_mid_llm_call(make_app, zone_map, make_event, caplog):
    app = make_app(start_background=True, autostart=True, poll_sec=1, window_sec=1)
    ctx = app.state.ctx
    in_flight = []

    async def source():
        return [
            make_event(src=LAN_SRC, dst="10.10.50.10", proto="tcp", dport=1000 + i)
            for i in range(20)
        ]

    async def context_source():
        return zone_map

    async def slow_chat(*args, **kwargs):
        in_flight.append(1)
        await asyncio.sleep(30)

    ctx.monitor_source = source
    ctx.monitor_context_source = context_source
    ctx.pipeline.lem.chat_json = slow_chat
    loop_errors = []
    with TestClient(app) as client:
        client.portal.call(
            lambda: asyncio.get_running_loop().set_exception_handler(
                lambda _loop, context: loop_errors.append(context)
            )
        )
        assert wait_for(lambda: bool(in_flight))
    assert loop_errors == []
    assert ctx.monitor_task is None and ctx.monitor is None
    assert ctx.retention_task is None
    assert "Task was destroyed" not in caplog.text


# ---- 6. settings restart mid-window ----

def test_settings_restart_mid_window_loses_no_events(make_app, zone_map, make_event):
    # ingest_backlog=on so the first batch is monitored rather than primed away
    app = make_app(
        start_background=True, autostart=True, poll_sec=3600, window_sec=3600,
        ingest_backlog=True
    )
    ctx = app.state.ctx
    batches = [
        [make_event(digest=f"a{i}", src=LAN_SRC) for i in range(5)],
        [make_event(digest=f"b{i}", src=LAN_SRC) for i in range(3)],
    ]

    async def source():
        return batches.pop(0) if batches else []

    async def context_source():
        return zone_map

    ctx.monitor_source = source
    ctx.monitor_context_source = context_source
    with TestClient(app) as client:
        assert wait_for(lambda: ctx.monitor is not None and ctx.monitor.condenser is not None)
        assert wait_for(lambda: len(ctx.monitor.condenser._events) == 5)
        assert client.post("/api/settings", json={"window_sec": 120}).status_code == 200
        # the in-flight window was flushed, not dropped
        assert wait_for(lambda: ctx.monitor is not None and ctx.monitor.condenser is not None)
        assert wait_for(lambda: len(ctx.monitor.condenser._events) == 3)
        client.portal.call(ctx.monitor.close_and_process)

        async def read_windows():
            return await db.fetchall(
                "SELECT digest_json FROM windows ORDER BY id", db_path=ctx.db_path
            )

        windows = client.portal.call(read_windows)
        counts = [json.loads(w["digest_json"])["totals"]["block"] for w in windows]
        assert counts == [5, 3]           # no loss, no duplication


# ---- 7. config.xml guards ----

BILLION_LAUGHS = (
    '<?xml version="1.0"?>\n<!DOCTYPE lolz [\n<!ENTITY lol "lol">\n'
    + "".join(
        f'<!ENTITY lol{i} "' + f"&lol{i - 1};" * 10 + '">\n' for i in range(1, 8)
    )
    + "]>\n<opnsense>&lol7;</opnsense>"
)


@pytest.mark.parametrize("xml", [
    '<!DOCTYPE opnsense SYSTEM "file:///etc/passwd"><opnsense/>',
    '<!doctype opnsense [<!ENTITY x "y">]><opnsense>&x;</opnsense>',
    '<opnsense><!ENTITY x "y"></opnsense>',
    # rejected by the DTD guard BEFORE the parser ever sees the broken XML
    '<!DOCTYPE x [<!ENTITY a "b">]><not-xml',
])
def test_dtd_and_entity_declarations_rejected(xml):
    with pytest.raises(ConfigParseError) as exc:
        scrub_config(xml)
    assert "DTD" in str(exc.value)


def test_billion_laughs_rejected_quickly():
    started = time.perf_counter()
    with pytest.raises(ConfigParseError):
        scrub_config(BILLION_LAUGHS)
    assert time.perf_counter() - started < 0.5


def test_oversized_config_rejected():
    xml = "<opnsense><pad>" + "a" * MAX_CONFIG_BYTES + "</pad></opnsense>"
    with pytest.raises(ConfigTooLarge):
        scrub_config(xml)
    assert issubclass(ConfigTooLarge, ConfigParseError)
    # just under the cap is still parsed normally
    ok = "<opnsense><pad>" + "a" * 100 + "</pad></opnsense>"
    scrubbed, _report = scrub_config(ok)
    assert "<opnsense>" in scrubbed


@pytest.mark.parametrize("route", ["/api/audit", "/partials/audit/run"])
def test_oversized_download_returns_413(make_app, route):
    xml = "<opnsense><pad>" + "a" * MAX_CONFIG_BYTES + "</pad></opnsense>"

    class Opn:
        async def download_config(self):
            return xml

        async def firmware_status(self):
            return {"status": "ok"}

        async def aclose(self):
            pass

    app = make_app()
    app.state.ctx.opn = Opn()
    with TestClient(app) as client:
        if route == "/api/audit":
            response = client.post(route, json={})
            assert response.status_code == 413
            assert "5 MB" in response.text
        else:
            start = client.post(route, data={})
            assert start.status_code == 200
            deadline = time.time() + 5.0
            while time.time() < deadline:
                status = client.get("/partials/audit/status")
                assert status.status_code == 200
                if 'id="audit-status"' not in status.text:
                    assert "5 MB" in status.text
                    break
                time.sleep(0.02)
            else:
                raise AssertionError("audit did not finish in time")


def test_dtd_download_returns_422(make_app):
    class Opn:
        async def download_config(self):
            return BILLION_LAUGHS

        async def firmware_status(self):
            return {"status": "ok"}

        async def aclose(self):
            pass

    app = make_app()
    app.state.ctx.opn = Opn()
    with TestClient(app) as client:
        assert client.post("/api/audit", json={}).status_code == 422
        assert client.get("/api/audit").json() == []      # nothing stored


# ---- 8. LLM budget banner ----

BANNER = "LLM budget reached"
BANNER_TAIL = "with Stage 1 flags"


def seed_usage(db_path, n, tokens=0):
    async def _seed():
        for _ in range(n):
            await db.record_llm_usage(
                "opnsense-fast", tokens, 0, 1.0, cached=False, ts=time.time(),
                db_path=db_path,
            )
    asyncio.run(_seed())


def test_budget_banner_appears_and_disappears(make_app, db_path):
    app = make_app(llm_max_calls_per_hour=3, llm_daily_token_budget=1000)
    with TestClient(app) as client:
        page = client.get("/").text
        assert 'id="budget-banner"' in page          # slot in the base layout
        status = client.get("/partials/status").text
        assert BANNER not in status
        seed_usage(db_path, 3)                        # hourly cap hit
        status = client.get("/partials/status").text
        assert BANNER in status and BANNER_TAIL in status
        assert "bg-red-600" in status
        assert 'id="budget-banner" hx-swap-oob="true"' in status
        assert client.get("/api/telemetry").json()["budget"]["exhausted"] is True

        async def clear():
            await db.execute("DELETE FROM llm_usage", db_path=db_path)

        client.portal.call(clear)                     # back under budget
        status = client.get("/partials/status").text
        assert BANNER not in status
        assert 'id="budget-banner" hx-swap-oob="true"' in status   # clears the slot
        assert client.get("/api/telemetry").json()["budget"]["exhausted"] is False


def test_daily_token_budget_alone_triggers_the_banner(make_app, db_path):
    app = make_app(llm_max_calls_per_hour=1000, llm_daily_token_budget=500)
    seed_usage(db_path, 1, tokens=500)
    with TestClient(app) as client:
        assert BANNER in client.get("/partials/status").text


def test_cached_calls_do_not_trigger_the_banner(make_app, db_path):
    app = make_app(llm_max_calls_per_hour=1, llm_daily_token_budget=10)

    async def seed_cached():
        for _ in range(5):
            await db.record_llm_usage(
                "opnsense-fast", 100, 100, 0.0, cached=True, db_path=db_path
            )

    asyncio.run(seed_cached())
    with TestClient(app) as client:
        assert BANNER not in client.get("/partials/status").text


# ---- 9. API input bounds ----

@pytest.mark.parametrize("params", [
    {"limit": 0}, {"limit": -1}, {"limit": 501}, {"limit": 10**30},
    {"limit": "abc"}, {"offset": -1}, {"offset": 10**30}, {"offset": "abc"},
])
def test_incident_list_bounds(make_app, params):
    app = make_app()
    with TestClient(app) as client:
        assert client.get("/api/incidents", params=params).status_code == 422


@pytest.mark.parametrize("value", ["-1", "0", "abc", "1.5", str(10**30), "-" + str(10**30)])
def test_incident_id_bounds(make_app, value):
    app = make_app()
    with TestClient(app) as client:
        for path in (f"/api/incidents/{value}", f"/partials/incidents/{value}"):
            assert client.get(path).status_code in (404, 422), path
        for path in (f"/api/incidents/{value}/deep", f"/partials/incidents/{value}/deep"):
            assert client.post(path).status_code in (404, 422), path


@pytest.mark.parametrize("value", ["-5", "abc", str(10**30)])
def test_audit_id_and_diff_bounds(make_app, value):
    app = make_app()
    with TestClient(app) as client:
        assert client.get(f"/api/audit/{value}").status_code in (404, 422)
        assert client.get(f"/partials/audit/{value}").status_code in (404, 422)
        assert client.get(
            "/api/audit/diff", params={"a": value, "b": 1}
        ).status_code in (404, 422)
        assert client.get(
            "/partials/audit/diff", params={"a": 1, "b": value}
        ).status_code in (404, 422)
        assert client.get("/api/audit", params={"limit": 10**30}).status_code == 422


def test_valid_extreme_ids_are_404_not_500(make_app):
    app = make_app()
    with TestClient(app) as client:
        assert client.get(f"/api/incidents/{2**63 - 1}").status_code == 404
        assert client.get("/api/incidents", params={"offset": 1_000_000}).json() == []


def test_oversized_json_body_rejected(make_app):
    app = make_app()
    body = json.dumps({"pad": "x" * (MAX_BODY_BYTES + 10)})
    with TestClient(app) as client:
        response = client.post(
            "/api/settings", content=body,
            headers={"content-type": "application/json"},
        )
        assert response.status_code == 413
        assert response.text == BODY_TOO_LARGE
        # a normal-sized body still works
        assert client.post("/api/settings", json={"window_sec": 90}).status_code == 200


def test_oversized_chunked_body_rejected(make_app):
    app = make_app()

    def chunks():
        for _ in range(3):
            yield b"x" * (MAX_BODY_BYTES // 2)

    with TestClient(app) as client:
        response = client.post(
            "/api/settings", content=chunks(),
            headers={"content-type": "application/json"},
        )
        assert response.status_code == 413
        assert response.text == BODY_TOO_LARGE


def test_oversized_form_body_rejected(make_app):
    app = make_app()
    with TestClient(app) as client:
        response = client.post("/partials/settings", data={"window_sec": "x" * MAX_BODY_BYTES})
        assert response.status_code == 413


def test_small_chunked_body_is_accepted(make_app):
    app = make_app()

    def chunks():
        yield b'{"window_'
        yield b'sec": 95}'

    with TestClient(app) as client:
        response = client.post(
            "/api/settings", content=chunks(),
            headers={"content-type": "application/json"},
        )
        assert response.status_code == 200
        assert app.state.ctx.settings.window_sec == 95


def test_invalid_content_length_is_400_not_500(make_app):
    app = make_app()
    with TestClient(app) as client:
        response = client.post(
            "/api/settings", content=b"{}",
            headers={"content-type": "application/json", "content-length": "not-a-number"},
        )
        assert response.status_code in (400, 413)