"""A3 (§14): the INFO/DEBUG lines operators need, and proof that prompts, LLM
text, config XML, secrets, webhook URLs and raw log lines never reach a log
record at ANY level — across a full monitor + audit + failure run."""

import asyncio
import json
import logging
import re
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app import db
from app.lemonade import MockRegistry
from app.main import LOG_FORMAT, QuietPollFilter, configure_logging, create_app
from app.opnsense import AuthError
from app.prompts import STAGE2A_SYSTEM

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

PLANTED = {
    "lemonade_api_key": "sk-PLANTED-LLM-42",
    "opnsense_api_key": "OPNKEY-PLANTED-42",
    "opnsense_api_secret": "OPNSEC-PLANTED-42",
    "discord_webhook_url": "https://discord.test/api/webhooks/42/PLANTED-WEBHOOK-42",
}
REVIEW = {
    "overall_risk": "high",
    "narrative": "PLANTED-NARRATIVE-42 synthetic review.",
    "prioritized_fixes": [],
    "additional_risks": [],
}
VERDICT = {
    "severity": "high", "category": "port_scan", "confidence": 0.9,
    "escalate_to_deep": True, "title": "PLANTED-TITLE-42",
    "summary": "PLANTED-SUMMARY-42 scan detected",
}
DEEP = {
    "root_cause": "PLANTED-ROOTCAUSE-42",
    "attack_stage": "recon",
    "affected_assets": ["192.168.50.23"],
    "evidence": ["PLANTED-EVIDENCE-42"],
    "risk": "PLANTED-RISK-42",
    "manual_remediation": [
        {"step": 1, "where": "Firewall → Rules → LAN", "action": "PLANTED-ACTION-42"}
    ],
    "false_positive_likelihood": "low",
}


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(start_background=False, **settings_kw):
        return create_app(
            make_settings(db_path=db_path, **settings_kw),
            start_background=start_background,
        )

    return _make


class _OpnStub:
    def __init__(self):
        self._xml = (FIXTURES_DIR / "config_v1.xml").read_text(encoding="utf-8")
        self._firmware = json.loads(
            (FIXTURES_DIR / "firmware_pending.json").read_text(encoding="utf-8")
        )

    async def download_config(self):
        return self._xml

    async def firmware_check(self):
        return self._firmware

    async def firmware_status(self):
        return self._firmware

    async def aclose(self):
        pass


# ---- configuration ----

def test_configure_logging_once_format_and_level():
    configure_logging("info")
    configure_logging("debug")
    root = logging.getLogger()
    handlers = [h for h in root.handlers if getattr(h, "_secwatch", False)]
    assert len(handlers) == 1                      # idempotent
    assert handlers[0].formatter._fmt == LOG_FORMAT
    assert root.level == logging.DEBUG
    configure_logging("info")
    assert root.level == logging.INFO


def test_configure_logging_unknown_level_falls_back_to_info():
    configure_logging("loud")
    assert logging.getLogger().level == logging.INFO
    configure_logging("info")


def test_httpx_request_urls_are_never_logged_at_info():
    configure_logging("info")
    # httpx logs "HTTP Request: POST <url>" at INFO — that leaks webhook URLs.
    assert logging.getLogger("httpx").level >= logging.WARNING
    assert logging.getLogger("httpcore").level >= logging.WARNING


# ---- access-log filter ----

def _access_record(path):
    return logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:1234", "GET", path, "1.1", 200), None,
    )


@pytest.mark.parametrize("path", ["/partials/status", "/partials/incidents?severity=high",
                                  "/healthz"])
def test_access_filter_drops_ui_polls_at_info(path):
    configure_logging("info")
    assert QuietPollFilter().filter(_access_record(path)) is False


@pytest.mark.parametrize("path", ["/partials/status", "/healthz"])
def test_access_filter_keeps_ui_polls_at_debug(path):
    configure_logging("debug")
    try:
        assert QuietPollFilter().filter(_access_record(path)) is True
    finally:
        configure_logging("info")


def test_access_filter_keeps_real_pages_and_api():
    configure_logging("info")
    for path in ("/", "/audit", "/api/incidents", "/api/audit"):
        assert QuietPollFilter().filter(_access_record(path)) is True


def test_access_filter_installed_on_uvicorn_access_logger(caplog):
    configure_logging("info")
    access = logging.getLogger("uvicorn.access")
    assert any(isinstance(f, QuietPollFilter) for f in access.filters)
    with caplog.at_level(logging.INFO, logger="uvicorn.access"):
        access.info('%s - "%s %s HTTP/%s" %d', "c", "GET", "/partials/status", "1.1", 200)
        access.info('%s - "%s %s HTTP/%s" %d', "c", "GET", "/healthz", "1.1", 200)
        access.info('%s - "%s %s HTTP/%s" %d', "c", "GET", "/api/incidents", "1.1", 200)
    assert "/partials/status" not in caplog.text
    assert "/healthz" not in caplog.text
    assert "/api/incidents" in caplog.text


# ---- expected INFO lines ----

def test_info_lines_for_monitor_window_incident_dedup_and_deep(
    make_app, zone_map, make_event, caplog
):
    app = make_app(start_background=True, autostart=True, poll_sec=3600, window_sec=3600)
    ctx = app.state.ctx
    MockRegistry.register("opnsense-fast", VERDICT)
    MockRegistry.register("opnsense-deep", DEEP)

    async def source():
        return [
            make_event(src="192.168.1.50", dst="10.10.50.10", proto="tcp", dport=1000 + i)
            for i in range(20)
        ]

    async def context_source():
        return zone_map

    ctx.monitor_source = source
    ctx.monitor_context_source = context_source
    with TestClient(app) as client, caplog.at_level(logging.INFO):
        client.portal.call(ctx.monitor.tick)
        client.portal.call(ctx.monitor.close_and_process)   # incident + auto deep dive
        client.portal.call(ctx.monitor.tick)
        client.portal.call(ctx.monitor.close_and_process)   # dedup bump
    text = caplog.text
    assert "monitor started mode=window" in text
    assert "window_sec=3600" in text and "poll_sec=3600" in text
    assert "monitor stopped mode=window" in text
    assert "window closed" in text and "events=20" in text
    assert "candidates=1" in text and "port_scan" in text and "flags=" in text
    assert "status=evaluated" in text and "elapsed_ms=" in text
    assert "incident created id=" in text and "severity=high" in text
    assert "category=port_scan" in text and "src_ip=192.168.1.50" in text
    assert "signature=" in text
    assert "incident dedup bump id=" in text and "hit_count=2" in text
    assert "deep dive finished id=" in text and "ms=" in text


def test_info_lines_for_audit_and_settings(make_app, caplog):
    app = make_app()
    app.state.ctx.opn = _OpnStub()
    MockRegistry.register("opnsense-deep", REVIEW)
    with TestClient(app) as client, caplog.at_level(logging.INFO):
        assert client.post("/api/audit", json={}).status_code == 200
        assert client.post(
            "/api/settings", json={"discord_min_severity": "medium"}
        ).status_code == 200
    text = caplog.text
    assert "audit finished id=" in text
    assert "findings=" in text and "review=ok" in text
    # the review risk is floored at the highest deterministic finding severity
    assert re.search(r"overall_risk=(low|medium|high|critical)", text)
    assert "runtime settings changed keys=discord_min_severity" in text
    assert "keys=discord_min_severity medium" not in text  # key names only


def test_quiet_window_line_has_quiet_status(make_app, zone_map, make_event, caplog):
    app = make_app()
    ctx = app.state.ctx
    from datetime import datetime, timedelta

    from app.condenser import Condenser, RollingBaseline, gatekeeper

    start = datetime(2026, 12, 1, 9, 0, 0)
    condenser = Condenser(ctx.settings, zone_map)
    condenser.ingest([make_event()])
    baseline = RollingBaseline(30, 10)
    digest = condenser.close_window(start, start + timedelta(seconds=60), baseline, "window")
    candidates = gatekeeper(digest, ctx.settings, zone_map, baseline)
    with TestClient(app) as client, caplog.at_level(logging.INFO):
        client.portal.call(ctx.pipeline.process_window, digest, candidates, {})
    assert "status=quiet" in caplog.text
    assert "candidates=0" in caplog.text and "flags=-" in caplog.text


def test_debug_llm_call_summary(make_app, caplog):
    app = make_app()
    app.state.ctx.opn = _OpnStub()
    MockRegistry.register("opnsense-deep", REVIEW)
    with TestClient(app) as client, caplog.at_level(logging.DEBUG):
        client.post("/api/audit", json={})
    assert "llm call alias=opnsense-deep" in caplog.text
    assert "cached=" in caplog.text and "latency_ms=" in caplog.text
    assert "prompt_tokens=" in caplog.text and "completion_tokens=" in caplog.text


def test_llm_debug_summary_absent_at_info(make_app, caplog):
    app = make_app()
    app.state.ctx.opn = _OpnStub()
    MockRegistry.register("opnsense-deep", REVIEW)
    with TestClient(app) as client, caplog.at_level(logging.INFO):
        client.post("/api/audit", json={})
    assert "llm call alias=" not in caplog.text


# ---- leakage: nothing sensitive at ANY level ----

def test_no_prompt_llm_text_xml_secret_or_raw_line_in_logs(
    make_app, caplog, db_path, zone_map, make_event
):
    app = make_app(start_background=True, autostart=True, poll_sec=3600, window_sec=3600,
                   **PLANTED)
    ctx = app.state.ctx
    ctx.opn = _OpnStub()
    MockRegistry.register("opnsense-fast", {**VERDICT, "escalate_to_deep": False})
    MockRegistry.register("opnsense-deep", REVIEW)

    async def source():
        return [
            make_event(
                src="192.168.1.50", dst="10.10.50.10", proto="tcp", dport=1000 + i,
                label="RAW-LOG-SENTINEL-LINE",
            )
            for i in range(20)
        ]

    async def context_source():
        return zone_map

    ctx.monitor_source = source
    ctx.monitor_context_source = context_source

    def webhook_handler(request):
        raise httpx.ConnectError(
            f"connect to {PLANTED['discord_webhook_url']} failed", request=request
        )

    ctx.notifier._http = httpx.AsyncClient(transport=httpx.MockTransport(webhook_handler))

    async def broken_download():
        raise AuthError(f"401 for {PLANTED['opnsense_api_key']}")

    with TestClient(app) as client, caplog.at_level(logging.DEBUG):
        client.portal.call(ctx.monitor.tick)
        client.portal.call(ctx.monitor.close_and_process)
        assert client.post("/api/audit", json={}).status_code == 200
        # failure run: Discord webhook down, deep dive fails, live audit fails
        client.post("/partials/discord-test")
        MockRegistry.clear()

        async def seed_incident():
            return await db.execute(
                "INSERT INTO incidents (window_id, signature, src_ip, severity, title,"
                " summary, created_at, last_seen) VALUES (0, 'sig', '192.168.50.23',"
                " 'high', 'PLANTED-TITLE-42', 'PLANTED-SUMMARY-42', ?, ?)",
                (time.time(), time.time()), db_path=db_path,
            )

        incident_id = client.portal.call(seed_incident)
        assert client.post(f"/api/incidents/{incident_id}/deep").status_code == 502
        ctx.opn = type("Broken", (), {
            "download_config": staticmethod(broken_download),
            "aclose": staticmethod(lambda: asyncio.sleep(0)),
        })()
        assert client.post("/api/audit", json={}).status_code == 502

    text = caplog.text
    assert text, "expected log output"
    forbidden = list(PLANTED.values()) + [
        "PLANTED-WEBHOOK-42", "discord.test",
        "PLANTED-NARRATIVE-42", "PLANTED-TITLE-42", "PLANTED-SUMMARY-42",
        STAGE2A_SYSTEM[:60],                       # prompt text
        "network security triage engine",          # prompt text
        "RAW-LOG-SENTINEL-LINE",                   # raw firewall log line
        "<opnsense>", "<?xml",                     # config XML
        "respond with one json",                   # prompt text (lowercased)
    ]
    lowered = text.lower()
    for marker in forbidden:
        assert marker.lower() not in lowered, marker
    # failures are reported by exception CLASS
    assert "AuthError" in text


def test_monitor_failure_logs_class_only(make_app, caplog, zone_map):
    app = make_app(start_background=True, autostart=True, poll_sec=3600)
    ctx = app.state.ctx

    async def broken():
        raise AuthError("401 from https://fw.secret with OPNSEC-PLANTED-42")

    async def context_source():
        return zone_map

    ctx.monitor_source = broken
    ctx.monitor_context_source = context_source
    with TestClient(app) as client, caplog.at_level(logging.DEBUG):
        client.portal.call(ctx.monitor.tick)
        assert client.get("/healthz").json()["monitor"]["last_error_class"] == "AuthError"
    assert "AuthError" in caplog.text
    assert "fw.secret" not in caplog.text
    assert "OPNSEC-PLANTED-42" not in caplog.text


def test_audit_review_failure_logs_error_class(make_app, caplog):
    app = make_app()  # no deep mock → LLMMockMiss
    app.state.ctx.opn = _OpnStub()
    with TestClient(app) as client, caplog.at_level(logging.INFO):
        assert client.post("/api/audit", json={}).status_code == 200
    assert "audit review failed (LLMMockMiss)" in caplog.text
    assert "review=LLMMockMiss" in caplog.text


def test_log_level_setting_is_honoured(make_settings, db_path):
    app = create_app(make_settings(db_path=db_path, log_level="warning"),
                     start_background=False)
    assert logging.getLogger().level == logging.WARNING
    assert app.state.ctx.settings.log_level == "warning"
    configure_logging("info")


def test_json_logging_never_includes_secret_settings(make_app, caplog):
    app = make_app(**PLANTED)
    with TestClient(app) as client, caplog.at_level(logging.DEBUG):
        body = client.get("/api/settings").json()
    assert json.dumps(body)
    for secret in PLANTED.values():
        assert secret not in caplog.text