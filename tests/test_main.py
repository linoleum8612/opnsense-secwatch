"""App factory, lifespan, every /api/* route: happy paths, error paths,
secret hygiene, runtime-settings persistence. Fully offline:
TestClient + temp DB + MockRegistry / httpx.MockTransport."""

import asyncio
import json
import time
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app import db
from app.condenser import Condenser, RollingBaseline, gatekeeper
from app.lemonade import (
    LemonadeError,
    LLMBudgetExceeded,
    MockRegistry,
)
from app.main import create_app
from app.opnsense import OpnsenseError, UnreachableError

FIXTURES = Path(__file__).resolve().parent / "fixtures"

REVIEW = {
    "overall_risk": "high",
    "narrative": "Synthetic review.",
    "prioritized_fixes": [],
    "additional_risks": [],
}
NARRATION = {
    "summary": "Rules changed between the two snapshots.",
    "security_impact": "mixed",
    "notable_changes": [{"change": "rule tightened", "risk": "low"}],
}
DEEP = {
    "root_cause": "Compromised host",
    "attack_stage": "recon",
    "affected_assets": ["192.168.50.23"],
    "evidence": ["port scan"],
    "risk": "Reconnaissance",
    "manual_remediation": [
        {"step": 1, "where": "Firewall → Rules → LAN", "action": "Isolate host"}
    ],
    "false_positive_likelihood": "low",
}


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(start_background=False, **settings_kw):
        settings = make_settings(db_path=db_path, **settings_kw)
        return create_app(settings, start_background=start_background)

    return _make


def seed(db_path, sql, params=()):
    """Sync-friendly DB seeding (own short-lived loop, sqlite is per-call)."""
    return asyncio.run(db.execute(sql, params, db_path=db_path))


def seed_incident(db_path, severity="high", *, fast=True, hit_count=1):
    window_id = seed(
        db_path,
        "INSERT INTO windows (start, end, mode, digest_json, flags_json, status)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        ("2026-01-01T00:00:00", "2026-01-01T00:01:00", "window",
         None, json.dumps(["port_scan"]), "evaluated"),
    )
    now = time.time()
    return seed(
        db_path,
        "INSERT INTO incidents (window_id, signature, src_ip, severity, category,"
        " confidence, title, summary, fast_json, created_at, hit_count, last_seen)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (window_id, f"sig-{severity}", "192.168.50.23", severity, "port_scan",
         0.9, f"{severity} incident", "summary",
         json.dumps({"severity": severity, "category": "port_scan",
                     "confidence": 0.9, "escalate_to_deep": False,
                     "title": "t", "summary": "s"}) if fast else None,
         now, hit_count, now),
    )


# ---- lifespan / monitor ----

def test_lifespan_monitor_disabled_without_creds(make_app):
    app = make_app(autostart=True, opnsense_api_key="", opnsense_api_secret="")
    with TestClient(app) as client:
        body = client.get("/healthz").json()
        assert body["status"] == "ok"
        assert body["llm_mode"] == "mock"
        assert body["monitor"]["enabled"] is False
        assert body["monitor"]["running"] is False
        assert "not configured" in body["monitor"]["disabled_reason"]
    assert app.state.ctx.monitor_task is None


def test_lifespan_monitor_disabled_without_background(make_app):
    app = make_app(autostart=True)  # creds present, start_background=False
    with TestClient(app) as client:
        monitor = client.get("/healthz").json()["monitor"]
        assert monitor["enabled"] is False
        assert "background" in monitor["disabled_reason"]


def test_monitor_starts_with_fake_source_and_stops(make_app, make_event, zone_map):
    app = make_app(start_background=True, autostart=True, window_sec=1, poll_sec=1)
    ctx = app.state.ctx

    async def fake_source():
        return [make_event()]  # one quiet WAN default-deny block per poll

    async def fake_context():
        return zone_map

    ctx.monitor_source = fake_source
    ctx.monitor_context_source = fake_context
    with TestClient(app) as client:
        deadline = time.time() + 8
        processed = 0
        while time.time() < deadline:
            monitor = client.get("/healthz").json()["monitor"]
            assert monitor["enabled"] is True and monitor["running"] is True
            processed = monitor["windows_processed"]
            if processed >= 1:
                break
            time.sleep(0.2)
        assert processed >= 1
        assert monitor["last_window_at"] is not None
        assert monitor["disabled_reason"] is None
    # clean shutdown
    assert ctx.monitor is None and ctx.monitor_task is None


def test_monitor_last_error_class_reported(make_app, zone_map):
    app = make_app(start_background=True, autostart=True, window_sec=1, poll_sec=1)
    ctx = app.state.ctx

    async def failing_source():
        raise ValueError("boom with https://secret.internal and KEY-123")

    async def fake_context():
        return zone_map

    ctx.monitor_source = failing_source
    ctx.monitor_context_source = fake_context
    with TestClient(app) as client:
        deadline = time.time() + 8
        while time.time() < deadline:
            body = client.get("/healthz")
            if body.json()["monitor"]["last_error_class"]:
                break
            time.sleep(0.2)
        text = body.text
        assert body.json()["monitor"]["last_error_class"] == "ValueError"
        assert "secret.internal" not in text and "KEY-123" not in text


def test_monitor_last_error_clears_on_recovery(make_app, zone_map, make_event):
    """§15: fail → error shown → success → cleared (healthz AND status partial)."""
    app = make_app(start_background=True, autostart=True, window_sec=3600, poll_sec=0)
    ctx = app.state.ctx
    failed = asyncio.Event()
    allow_recover = asyncio.Event()
    recovered = asyncio.Event()
    calls = 0

    async def flaky_source():
        nonlocal calls
        calls += 1
        if calls <= 2:  # prime + first tick fail; gate keeps the error visible
            if calls == 2:
                failed.set()
            raise UnreachableError("OPNsense unreachable")
        if calls == 3:
            await allow_recover.wait()
            return [make_event()]
        recovered.set()
        await asyncio.sleep(0.05)
        return [make_event()]

    async def fake_context():
        return zone_map

    ctx.monitor_source = flaky_source
    ctx.monitor_context_source = fake_context
    with TestClient(app) as client:
        client.portal.call(asyncio.wait_for, failed.wait(), 10.0)
        monitor = client.get("/healthz").json()["monitor"]
        assert monitor["last_error_class"] == "UnreachableError"
        assert "last error: UnreachableError" in client.get("/partials/status").text

        client.portal.call(allow_recover.set)
        client.portal.call(asyncio.wait_for, recovered.wait(), 10.0)
        monitor = client.get("/healthz").json()["monitor"]
        assert monitor["last_error_class"] is None
        assert "last error" not in client.get("/partials/status").text
        assert monitor["running"] is True


def test_settings_change_restarts_running_monitor(make_app, zone_map):
    app = make_app(start_background=True, autostart=True, poll_sec=3600)
    ctx = app.state.ctx

    async def fake_source():
        return []

    async def fake_context():
        return zone_map

    ctx.monitor_source = fake_source
    ctx.monitor_context_source = fake_context
    with TestClient(app) as client:
        first = ctx.monitor
        assert first is not None
        response = client.post("/api/settings", json={"window_sec": 120})
        assert response.status_code == 200
        assert ctx.monitor is not None and ctx.monitor is not first
        assert ctx.settings.window_sec == 120
        assert client.get("/healthz").json()["monitor"]["running"] is True


# ---- incidents ----

def test_incidents_filters_and_shape(make_app, db_path):
    benign = seed_incident(db_path, "benign")
    high = seed_incident(db_path, "high", hit_count=4)
    medium = seed_incident(db_path, "medium", fast=False)
    app = make_app()
    with TestClient(app) as client:
        rows = client.get("/api/incidents").json()
        ids = [r["id"] for r in rows]
        assert benign not in ids and {high, medium} <= set(ids)
        # newest first
        assert ids == sorted(ids, reverse=True)

        rows = client.get("/api/incidents", params={"include_benign": True}).json()
        assert {benign, high, medium} <= {r["id"] for r in rows}

        rows = client.get("/api/incidents", params={"severity": "high"}).json()
        assert [r["id"] for r in rows] == [high]

        item = client.get(f"/api/incidents/{high}").json()
        assert item["fast"]["severity"] == "high"      # parsed object
        assert item["deep"] is None
        assert item["flags"] == ["port_scan"]          # from the window row
        assert item["hit_count"] == 4 and item["last_seen"] is not None
        assert "fast_json" not in item and "deep_json" not in item

        item = client.get(f"/api/incidents/{medium}").json()
        assert item["fast"] is None

        assert client.get("/api/incidents/99999").status_code == 404

        rows = client.get(
            "/api/incidents",
            params={"include_benign": True, "limit": 1, "offset": 1},
        ).json()
        assert len(rows) == 1 and rows[0]["id"] == high


def test_deep_dive_route_success_and_errors(make_app, db_path):
    incident_id = seed_incident(db_path)
    incident_id_2 = seed_incident(db_path)
    app = make_app()
    MockRegistry.register("opnsense-deep", DEEP)
    with TestClient(app) as client:
        response = client.post(f"/api/incidents/{incident_id}/deep")
        assert response.status_code == 200
        assert response.json()["deep"]["root_cause"] == "Compromised host"

        # Already has a deep-dive report → 409
        repeat = client.post(f"/api/incidents/{incident_id}/deep")
        assert repeat.status_code == 409
        assert "deep-dive report already exists" in repeat.json()["detail"]

        assert client.post("/api/incidents/99999/deep").status_code == 404

        async def over_budget(_id):
            raise LLMBudgetExceeded("cap reached")

        async def broken(_id):
            raise LemonadeError("failed calling https://lemonade.internal KEY-XYZ")

        original = app.state.ctx.pipeline.deep_dive
        app.state.ctx.pipeline.deep_dive = over_budget
        response = client.post(f"/api/incidents/{incident_id_2}/deep")
        assert response.status_code == 429
        assert response.json()["detail"] == "LLMBudgetExceeded"

        app.state.ctx.pipeline.deep_dive = broken
        response = client.post(f"/api/incidents/{incident_id_2}/deep")
        assert response.status_code == 502
        assert response.json()["detail"] == "LemonadeError"  # class name only
        assert "lemonade.internal" not in response.text
        assert "KEY-XYZ" not in response.text
        app.state.ctx.pipeline.deep_dive = original


# ---- re-evaluate (unknown incidents, §15) ----

FAST_VERDICT = {
    "severity": "medium", "category": "port_scan", "confidence": 0.9,
    "escalate_to_deep": False, "title": "LAN port scan", "summary": "scan",
}


def _seed_unknown_via_pipeline(client, ctx, zone_map, make_event):
    """A real unknown incident: LLM down (no mock) during a scan window."""
    start = datetime(2026, 12, 1, 9, 0, 0)
    condenser = Condenser(ctx.settings, zone_map)
    condenser.ingest([
        make_event(src="192.168.1.50", dst="10.10.50.10", proto="tcp", dport=1000 + i)
        for i in range(20)
    ])
    baseline = RollingBaseline(30, 10)
    digest = condenser.close_window(start, start + timedelta(seconds=60), baseline, "window")
    candidates = gatekeeper(digest, ctx.settings, zone_map, baseline)
    ids = client.portal.call(ctx.pipeline.process_window, digest, candidates, {})
    assert len(ids) == 1
    return ids[0]


def test_reevaluate_route_success_and_error_mapping(
    make_app, db_path, zone_map, make_event
):
    app = make_app()
    ctx = app.state.ctx
    with TestClient(app) as client:
        incident_id = _seed_unknown_via_pipeline(client, ctx, zone_map, make_event)

        assert client.post("/api/incidents/99999/reevaluate").status_code == 404

        # LLM still down (no mock) → 502, class name only, row untouched
        response = client.post(f"/api/incidents/{incident_id}/reevaluate")
        assert response.status_code == 502
        assert response.json()["detail"] == "LLMMockMiss"
        assert client.get(f"/api/incidents/{incident_id}").json()["severity"] == "unknown"

        # success: same row updated, no new incident
        MockRegistry.register("opnsense-fast", FAST_VERDICT)
        response = client.post(f"/api/incidents/{incident_id}/reevaluate")
        assert response.status_code == 200
        body = response.json()
        assert body["id"] == incident_id
        assert body["severity"] == "medium"
        assert body["fast"]["severity"] == "medium"
        assert len(client.get("/api/incidents", params={"include_benign": True}).json()) == 1

        # non-unknown → 409
        assert client.post(f"/api/incidents/{incident_id}/reevaluate").status_code == 409

        # budget exceeded → 429
        async def over_budget(_id):
            raise LLMBudgetExceeded("cap reached")

        original = ctx.pipeline.reevaluate
        ctx.pipeline.reevaluate = over_budget
        response = client.post(f"/api/incidents/{incident_id}/reevaluate")
        assert response.status_code == 429
        assert response.json()["detail"] == "LLMBudgetExceeded"

        async def broken(_id):
            raise LemonadeError("failed calling https://lemonade.internal KEY-XYZ")

        ctx.pipeline.reevaluate = broken
        response = client.post(f"/api/incidents/{incident_id}/reevaluate")
        assert response.status_code == 502
        assert response.json()["detail"] == "LemonadeError"
        assert "lemonade.internal" not in response.text and "KEY-XYZ" not in response.text
        ctx.pipeline.reevaluate = original

        # window digest gone (retention) → 422
        seed(db_path, "UPDATE incidents SET severity = 'unknown' WHERE id = ?",
             (incident_id,))
        seed(db_path, "UPDATE windows SET digest_json = NULL WHERE id ="
             " (SELECT window_id FROM incidents WHERE id = ?)", (incident_id,))
        response = client.post(f"/api/incidents/{incident_id}/reevaluate")
        assert response.status_code == 422


@pytest.mark.parametrize("path_tpl", [
    "/api/incidents/1/reevaluate", "/partials/incidents/1/reevaluate",
])
def test_reevaluate_posts_enforce_same_origin(make_app, path_tpl):
    app = make_app()
    with TestClient(app) as client:
        response = client.post(path_tpl, headers={"Origin": "https://evil.test"})
        assert response.status_code == 403
        assert "Cross-origin" in response.text
        response = client.post(path_tpl, headers={"Sec-Fetch-Site": "cross-site"})
        assert response.status_code == 403


# ---- audit ----

def test_audit_v1_v2_and_diff(make_app):
    app = make_app()
    app.state.ctx.opn = _OpnStub((FIXTURES / "config_v1.xml").read_text(encoding="utf-8"))
    MockRegistry.register("opnsense-deep", REVIEW)
    MockRegistry.register("opnsense-fast", NARRATION)
    with TestClient(app) as client:
        first = client.post("/api/audit", json={})
        assert first.status_code == 200
        id1 = first.json()["audit_id"]
        app.state.ctx.opn = _OpnStub((FIXTURES / "config_v2.xml").read_text(encoding="utf-8"))
        second = client.post("/api/audit", json={})
        assert second.status_code == 200
        id2 = second.json()["audit_id"]
        assert id2 != id1

        audits = client.get("/api/audit").json()
        assert [a["id"] for a in audits] == [id2, id1]
        assert audits[0]["findings_json"]  # deterministic findings present

        one = client.get(f"/api/audit/{id1}").json()
        assert one["review_json"]["overall_risk"]
        assert one["firmware_json"]["status"] == "update"

        diff = client.get("/api/audit/diff", params={"a": id1, "b": id2})
        assert diff.status_code == 200
        body = diff.json()
        assert body["a_id"] == id1 and body["b_id"] == id2
        assert not (
            body["diff"]["rules"] == {"added": [], "removed": [], "changed": []}
            and not body["diff"]["findings"]["added"]
            and not body["diff"]["findings"]["resolved"]
        )  # v1→v2 actually changed something
        assert body["narration"]

        assert client.get("/api/audit/99999").status_code == 404
        assert client.get(
            "/api/audit/diff", params={"a": 99999, "b": id2}
        ).status_code == 404
        assert client.get(
            "/api/audit/diff", params={"a": "x", "b": id2}
        ).status_code == 422
        assert client.post("/api/audit", json={"unknown": "v9"}).status_code == 422


def test_audit_conflict_when_already_running(make_app):
    app = make_app()
    app.state.ctx.opn = _OpnStub((FIXTURES / "config_v1.xml").read_text(encoding="utf-8"))
    MockRegistry.register("opnsense-deep", REVIEW)
    with TestClient(app) as client:
        lock = app.state.ctx.audit_lock
        client.portal.call(lock.acquire)
        try:
            response = client.post("/api/audit", json={})
            assert response.status_code == 409
        finally:
            client.portal.call(lock.release)


class _OpnStub:
    def __init__(self, xml, firmware_error=False):
        self._xml = xml
        self._firmware_error = firmware_error

    async def download_config(self):
        return self._xml

    async def firmware_check(self):
        return await self.firmware_status()

    async def firmware_status(self):
        if self._firmware_error:
            raise OpnsenseError("HTTP 500")
        return json.loads(
            (FIXTURES / "firmware_pending.json").read_text(encoding="utf-8")
        )

    async def aclose(self):
        pass


def test_live_audit_no_creds_400(make_app):
    app = make_app(opnsense_api_key="", opnsense_api_secret="")
    with TestClient(app) as client:
        response = client.post("/api/audit", json={})
        assert response.status_code == 400


def test_live_audit_opnsense_error_502_class_only(make_app):
    app = make_app()

    class BrokenOpn:
        async def download_config(self):
            raise UnreachableError("connect to https://fw.secret KEY-ABC failed")

        async def aclose(self):
            pass

    app.state.ctx.opn = BrokenOpn()
    with TestClient(app) as client:
        response = client.post("/api/audit", json={})
        assert response.status_code == 502
        assert response.json()["detail"] == "UnreachableError"
        assert "fw.secret" not in response.text and "KEY-ABC" not in response.text


def test_live_audit_firmware_failure_continues(make_app):
    app = make_app()
    xml = (FIXTURES / "config_v1.xml").read_text(encoding="utf-8")
    app.state.ctx.opn = _OpnStub(xml, firmware_error=True)
    MockRegistry.register("opnsense-deep", REVIEW)
    with TestClient(app) as client:
        response = client.post("/api/audit", json={})
        assert response.status_code == 200
        audit = client.get(f"/api/audit/{response.json()['audit_id']}").json()
        assert audit["firmware_json"] is None
        assert audit["findings_json"]


def test_live_audit_config_parse_error_422(make_app):
    app = make_app()
    app.state.ctx.opn = _OpnStub("this is not < xml")
    with TestClient(app) as client:
        response = client.post("/api/audit", json={})
        assert response.status_code == 422


# ---- telemetry ----

def test_telemetry_merges_lemonade_measured_budget(make_app, db_path, load_fixture):
    app = make_app()
    routes = {
        "/system-info": load_fixture("lemonade_system-info.json"),
        "/models": load_fixture("lemonade_models.json"),
        "/stats": load_fixture("lemonade_stats.json"),
        "/health": load_fixture("lemonade_health.json"),
        "/internal/aliases": load_fixture("lemonade_aliases.json"),
    }

    def handler(request):
        return httpx.Response(
            200, json=routes[request.url.path.removeprefix("/api/v1")]
        )

    app.state.ctx.lem._http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    )
    seed(
        db_path,
        "INSERT INTO llm_usage (ts, model, prompt_tokens, completion_tokens,"
        " latency_ms, cached, ok) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (time.time(), "opnsense-fast", 100, 50, 1000.0, 0, 1),
    )
    with TestClient(app) as client:
        body = client.get("/api/telemetry").json()
        assert body["lemonade"]["reachable"] is True
        assert body["measured"]["opnsense-fast"]["calls"] == 1
        assert body["measured"]["opnsense-fast"]["avg_latency_ms"] == 1000.0
        assert body["budget"]["calls_last_hour"] == 1
        assert body["budget"]["tokens_last_24h"] == 150
        assert body["flags"] == {"llm_mode": "mock"}


def test_telemetry_degrades_when_lemonade_down(make_app):
    app = make_app()

    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    app.state.ctx.lem._http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    )
    with TestClient(app) as client:
        response = client.get("/api/telemetry")
        assert response.status_code == 200  # never raises
        body = response.json()
        assert body["lemonade"]["reachable"] is False
        assert body["budget"]["calls_last_hour"] == 0


# ---- settings & secrets ----

PLANTED = {
    "lemonade_api_key": "sk-PLANTED-LLM-42",
    "opnsense_api_key": "OPNKEY-PLANTED-42",
    "opnsense_api_secret": "OPNSEC-PLANTED-42",
    "discord_webhook_url": "https://discord.test/api/webhooks/42/PLANTED-WEBHOOK-42",
}


def test_secrets_never_in_any_response(make_app):
    app = make_app(**PLANTED)
    with TestClient(app) as client:
        for path in ("/healthz", "/api/settings", "/api/incidents", "/api/audit"):
            response = client.get(path)
            assert response.status_code == 200
            for secret in PLANTED.values():
                assert secret not in response.text
        settings = client.get("/api/settings").json()
        for key in PLANTED:
            assert settings[key] == {"set": True}
        # error bodies too
        response = client.post("/api/incidents/99999/deep")
        assert response.status_code == 404
        for secret in PLANTED.values():
            assert secret not in response.text


def test_settings_validation_and_persistence(make_app, db_path):
    app = make_app()
    with TestClient(app) as client:
        assert client.post(
            "/api/settings", json={"window_sec": 5}
        ).status_code == 422
        assert client.post(
            "/api/settings", json={"sample_interval_sec": 10}
        ).status_code == 422
        assert client.post(
            "/api/settings", json={"attach_raw_lines": 21}
        ).status_code == 422
        assert client.post(
            "/api/settings", json={"discord_min_severity": "loud"}
        ).status_code == 422
        assert client.post(
            "/api/settings", json={"definitely_unknown": 1}
        ).status_code == 422

        response = client.post("/api/settings", json={
            "window_sec": 120, "attach_raw_lines": 3, "always_evaluate": True,
            "discord_min_severity": "medium", "condense_mode": "sample",
        })
        assert response.status_code == 200
        runtime = response.json()["runtime"]
        assert runtime["window_sec"] == 120
        assert runtime["always_evaluate"] is True
        assert app.state.ctx.settings.window_sec == 120  # shared instance

    # restart on the same DB: persisted overrides are re-applied
    app2 = make_app()
    with TestClient(app2) as client:
        runtime = client.get("/api/settings").json()["runtime"]
        assert runtime["window_sec"] == 120
        assert runtime["condense_mode"] == "sample"
        assert runtime["discord_min_severity"] == "medium"
        assert app2.state.ctx.settings.attach_raw_lines == 3


# ---- discord ----

def test_discord_test_no_webhook(make_app):
    app = make_app()
    with TestClient(app) as client:
        response = client.post("/api/discord/test")
        assert response.status_code == 200
        assert response.json() == {"ok": False, "detail": "no webhook configured"}


def test_discord_test_with_webhook(make_app):
    app = make_app(discord_webhook_url=PLANTED["discord_webhook_url"])
    statuses = iter([204, 500])

    def handler(request):
        assert "PLANTED-WEBHOOK-42" in str(request.url)
        return httpx.Response(next(statuses))

    app.state.ctx.notifier._http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    )
    with TestClient(app) as client:
        assert client.post("/api/discord/test").json() == {"ok": True, "detail": "sent"}
        body = client.post("/api/discord/test").json()
        assert body["ok"] is False
        assert "PLANTED" not in json.dumps(body)  # URL never leaks into detail


# ---- factory contract ----

def test_create_app_no_settings_uses_env(make_settings):
    app = create_app(start_background=False)
    assert app.state.ctx.settings.llm_mode == "mock"  # env from conftest


# ---- Incidents rework API & concurrency ----

def test_count_incidents_and_api_contract_unchanged(make_app, db_path):
    from app.main import count_incidents

    seed_incident(db_path, "benign")
    seed_incident(db_path, "high")
    seed_incident(db_path, "low")
    app = make_app()
    with TestClient(app) as client:
        ctx = app.state.ctx
        assert asyncio.run(count_incidents(ctx)) == 2
        assert asyncio.run(count_incidents(ctx, include_benign=True)) == 3
        assert asyncio.run(count_incidents(ctx, severity="high")) == 1

        rows = client.get("/api/incidents").json()
        assert len(rows) == 2
        for row in rows:
            assert "busy" not in row
            assert "src_flows" not in row
            assert "fast" in row and "deep" in row and "flags" in row


def test_incident_busy_guard_and_disconnect_survival(
    make_app, db_path, zone_map, make_event
):
    from app.main import perform_deep_dive, perform_reevaluate

    app = make_app()
    ctx = app.state.ctx
    MockRegistry.register("opnsense-deep", DEEP)
    with TestClient(app) as client:
        unknown_id = _seed_unknown_via_pipeline(client, ctx, zone_map, make_event)
        started = asyncio.Event()
        release = asyncio.Event()
        calls = []

        async def slow_deep(incident_id):
            calls.append(incident_id)
            started.set()
            await release.wait()
            await db.execute(
                "UPDATE incidents SET deep_json = ?, deep_at = ? WHERE id = ?",
                (json.dumps(DEEP), time.time(), incident_id),
                db_path=db_path,
            )

        ctx.pipeline.deep_dive = slow_deep

        async def scenario_disconnect_and_conflict():
            # Outer request task gets cancelled mid-flight (browser disconnects).
            outer = asyncio.create_task(perform_deep_dive(ctx, unknown_id))
            await started.wait()
            assert ctx.incident_busy.get(unknown_id) == "deep"

            # Second call of either kind fails immediately with 409.
            with pytest.raises(Exception) as exc1:
                await perform_deep_dive(ctx, unknown_id)
            assert exc1.value.status_code == 409
            assert "analysis already running" in exc1.value.detail

            with pytest.raises(Exception) as exc2:
                await perform_reevaluate(ctx, unknown_id)
            assert exc2.value.status_code == 409
            assert "analysis already running" in exc2.value.detail

            outer.cancel()
            with pytest.raises(asyncio.CancelledError):
                await outer
            # Underlying task stays alive and busy until released.
            assert ctx.incident_busy.get(unknown_id) == "deep"
            task = ctx.incident_tasks[unknown_id]
            release.set()
            await task
            assert unknown_id not in ctx.incident_busy

        client.portal.call(scenario_disconnect_and_conflict)
        assert calls == [unknown_id]
        row = client.get(f"/api/incidents/{unknown_id}").json()
        assert row["deep"]["root_cause"] == "Compromised host"

        # Busy flag is also cleared after an LLM failure.
        failing_id = seed_incident(db_path, "high")

        async def broken_deep(_id):
            raise LemonadeError("down")

        ctx.pipeline.deep_dive = broken_deep
        assert client.post(f"/api/incidents/{failing_id}/deep").status_code == 502
        assert failing_id not in ctx.incident_busy


def test_dismiss_api_and_recurrence_after_dismiss(
    make_app, db_path, zone_map, make_event
):
    app = make_app()
    ctx = app.state.ctx
    MockRegistry.register("opnsense-fast", FAST_VERDICT)
    start = datetime(2026, 12, 1, 9, 0, 0)
    condenser = Condenser(ctx.settings, zone_map)
    condenser.ingest([
        make_event(src="192.168.1.50", dst="10.10.50.10", proto="tcp", dport=1000 + i)
        for i in range(20)
    ])
    baseline = RollingBaseline(30, 10)
    digest = condenser.close_window(start, start + timedelta(seconds=60), baseline, "window")
    candidates = gatekeeper(digest, ctx.settings, zone_map, baseline)

    with TestClient(app) as client:
        ids1 = client.portal.call(ctx.pipeline.process_window, digest, candidates, {})
        assert len(ids1) == 1
        first_id = ids1[0]

        # Normal repeat within dedup window bumps hit_count instead of creating a new row.
        ids_dup = client.portal.call(ctx.pipeline.process_window, digest, candidates, {})
        assert ids_dup == []
        assert client.get(f"/api/incidents/{first_id}").json()["hit_count"] == 2

        # Busy incident cannot be dismissed (409).
        ctx.incident_busy[first_id] = "deep"
        assert client.delete(f"/api/incidents/{first_id}").status_code == 409
        ctx.incident_busy.pop(first_id, None)

        # Dismiss deletes only the incident row; window remains intact.
        res = client.delete(f"/api/incidents/{first_id}")
        assert res.status_code == 200
        assert res.json() == {"ok": True, "deleted": first_id}
        assert client.get(f"/api/incidents/{first_id}").status_code == 404
        assert client.delete(f"/api/incidents/{first_id}").status_code == 404
        assert asyncio.run(db.fetchall("SELECT id FROM windows", db_path=db_path))

        # Next window with the same signature creates a brand new incident.
        ids2 = client.portal.call(ctx.pipeline.process_window, digest, candidates, {})
        assert len(ids2) == 1 and ids2[0] != first_id
        assert client.get(f"/api/incidents/{ids2[0]}").json()["hit_count"] == 1


def test_clear_api_scoping_expected_guard_and_busy_skip(make_app, db_path):
    now = time.time()
    s1 = asyncio.run(db.create_session(now - 1000, db_path=db_path))
    asyncio.run(db.close_session(s1, now - 500, db_path=db_path))
    s2 = asyncio.run(db.create_session(now - 200, db_path=db_path))
    # 105 high incidents in s2 (> 100 cap!), 2 low in s2, 1 benign in s2, 2 high in s1.
    for i in range(105):
        seed(
            db_path,
            "INSERT INTO incidents (signature, src_ip, severity, title, created_at,"
            " last_seen, session_id) VALUES (?, '1.2.3.4', 'high', ?, ?, ?, ?)",
            (f"sig-s2-h-{i}", f"h-{i}", now + i, now + i, s2),
        )
    s2_low_1 = seed(
        db_path,
        "INSERT INTO incidents (signature, src_ip, severity, title, created_at,"
        " last_seen, session_id) VALUES ('sig-low-1', '1.2.3.4', 'low', 'l1', ?, ?, ?)",
        (now, now, s2),
    )
    s2_low_2 = seed(
        db_path,
        "INSERT INTO incidents (signature, src_ip, severity, title, created_at,"
        " last_seen, session_id) VALUES ('sig-low-2', '1.2.3.4', 'low', 'l2', ?, ?, ?)",
        (now, now, s2),
    )
    seed(
        db_path,
        "INSERT INTO incidents (signature, src_ip, severity, title, created_at,"
        " last_seen, session_id) VALUES ('sig-ben', '1.2.3.4', 'benign', 'b', ?, ?, ?)",
        (now, now, s2),
    )
    seed(
        db_path,
        "INSERT INTO incidents (signature, src_ip, severity, title, created_at,"
        " last_seen, session_id) VALUES ('sig-s1-h', '1.2.3.4', 'high', 's1h', ?, ?, ?)",
        (now, now, s1),
    )

    app = make_app()
    with TestClient(app) as client:
        # Expected mismatch → 409, deletes nothing.
        mismatch = client.post(
            "/api/incidents/clear", params={"severity": "high", "expected": 100}
        )
        assert mismatch.status_code == 409
        assert "list changed, review again" in mismatch.json()["detail"]

        # Clear all 105 high incidents in current session (s2) beyond the 100 UI cap.
        res = client.post(
            "/api/incidents/clear", params={"severity": "high", "expected": 105}
        )
        assert res.status_code == 200
        assert res.json() == {"deleted": 105, "skipped": 0}

        # Busy incident in scope is skipped and reported.
        app.state.ctx.incident_busy[s2_low_1] = "deep"
        res_busy = client.post("/api/incidents/clear", params={"expected": 2})
        app.state.ctx.incident_busy.pop(s2_low_1, None)
        assert res_busy.status_code == 200
        assert res_busy.json() == {"deleted": 1, "skipped": 1}

        # s2_low_1 (busy), s2 benign (excluded), and s1 high (other session) still exist.
        remaining = client.get(
            "/api/incidents", params={"session": "all", "include_benign": True, "limit": 500}
        ).json()
        remaining_ids = {r["id"] for r in remaining}
        assert s2_low_1 in remaining_ids and s2_low_2 not in remaining_ids
        assert len(remaining) == 3