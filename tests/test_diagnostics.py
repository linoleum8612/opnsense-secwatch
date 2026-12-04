"""Read-only connection diagnostics.

Every check in ok/warn/fail/skipped variants, exact 403 privilege hints, secret
hygiene (no planted key/secret/webhook/config XML anywhere), config-body
discard, the 5 s timeout, the opt-in LLM smoke test, route shapes, same-origin
enforcement and the Settings partial. Fully offline: httpx.MockTransport +
fake telemetry + MockRegistry.
"""

import asyncio
import json
import logging
import re
import time
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from app import db, diagnostics
from app.diagnostics import Check, privilege_hint, run_diagnostics, run_llm_smoke
from app.lemonade import LemonadeError, LLMBudgetExceeded
from app.main import create_app
from app.opnsense import OpnsenseClient

PLANTED = {
    "lemonade_api_key": "sk-PLANTED-LLM-42",
    "opnsense_api_key": "OPNKEY-PLANTED-42",
    "opnsense_api_secret": "OPNSEC-PLANTED-42",
    "discord_webhook_url": "https://discord.test/api/webhooks/42/PLANTED-WEBHOOK-42",
}
CONFIG_MARKER = "PLANTED-CONFIG-SECRET-42"
CONFIG_XML = f"<opnsense><system><password>{CONFIG_MARKER}</password></system></opnsense>"

ENDPOINTS = {
    "/api/diagnostics/firewall/stats": "stats",
    "/api/diagnostics/firewall/log": "log",
    "/api/diagnostics/interface/search_arp": "arp",
    "/api/interfaces/overview/interfacesInfo": "interfaces",
    "/api/core/firmware/status": "firmware",
    "/api/core/backup/download/this": "config",
}
# check id → the URL path it exercises
CHECK_PATH = {
    "reachable_auth": "/api/diagnostics/firewall/stats",
    "firewall_log": "/api/diagnostics/firewall/log",
    "arp": "/api/diagnostics/interface/search_arp",
    "interfaces": "/api/interfaces/overview/interfacesInfo",
    "firmware": "/api/core/firmware/status",
    "config_download": "/api/core/backup/download/this",
}


@pytest.fixture
def make_app(make_settings, db_path, load_fixture):
    """Every app starts with an OFFLINE OPNsense transport and fake telemetry,
    so no test can reach a real host by accident (individual tests override)."""
    def _make(**settings_kw):
        app = create_app(make_settings(db_path=db_path, **settings_kw),
                         start_background=False)
        if app.state.ctx.opn is not None:
            install_opnsense(app.state.ctx, opnsense_handler(load_fixture))
        install_telemetry(app.state.ctx, telemetry_payload(load_fixture))
        return app

    return _make


_CLIENTS: list[httpx.AsyncClient] = []


@pytest.fixture(autouse=True)
def _close_mock_clients():
    yield
    while _CLIENTS:
        asyncio.run(_CLIENTS.pop().aclose())


def opnsense_handler(load_fixture, *, code_for=(), events=None, payload_for=None,
                     delay_for=(), raises=False):
    """MockTransport handler for the six read endpoints the diagnostics use."""
    log_events = load_fixture("firewall_log.json") if events is None else events

    async def handler(request):
        path = request.url.path
        name = ENDPOINTS.get(path)
        if raises:
            raise httpx.ConnectError("connection refused")
        if name in delay_for:
            await asyncio.sleep(1)
        if name in code_for:
            return httpx.Response(403 if name != "auth401" else 401, text="denied")
        if payload_for and name in payload_for:
            return payload_for[name]
        if name == "log":
            return httpx.Response(200, json=log_events[: int(
                request.url.params.get("limit", len(log_events))
            )])
        if name == "arp":
            return httpx.Response(200, json=load_fixture("search_arp.json"))
        if name == "interfaces":
            return httpx.Response(200, json=load_fixture("interfaces_info.json"))
        if name == "firmware":
            return httpx.Response(200, json=load_fixture("firmware_status.json"))
        if name == "config":
            return httpx.Response(200, text=CONFIG_XML)
        return httpx.Response(200, json=load_fixture("firewall_stats.json"))

    return handler


def install_opnsense(ctx, handler):
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler),
                             base_url="https://opnsense.test/api/")
    _CLIENTS.append(http)
    ctx.opn = OpnsenseClient(ctx.settings, http)
    return http


def telemetry_payload(load_fixture, *, aliases=("opnsense-fast", "opnsense-deep"),
                      reachable=True, errors=None, providers=True):
    entries = {
        row["alias"]: {"target": row["target"], "recipe": row["recipe"],
                       "downloaded": row["downloaded"]}
        for row in load_fixture("lemonade_aliases.json")["aliases"]
    }
    system_info = load_fixture("lemonade_system-info.json")
    if not providers:
        system_info = {**system_info, "cloud": {"providers": []}}
    return {
        "system_info": system_info,
        "models": [],
        "aliases": {alias: entries.get(alias) for alias in aliases},
        "stats": load_fixture("lemonade_stats.json"),
        "health": load_fixture("lemonade_health.json"),
        "reachable": reachable,
        "errors": errors or {},
    }


def install_telemetry(ctx, payload):
    async def fake():
        return payload

    ctx.lem.telemetry = fake


def by_id(checks):
    return {check.id: check for check in checks}


async def add_calls(db_path, n, tokens=100):
    for _ in range(n):
        await db.record_llm_usage("opnsense-fast", tokens // 2, tokens // 2,
                                  1000.0, cached=False, db_path=db_path)


# ---- happy path ----

async def test_all_ok_with_pass_logging(make_app, load_fixture):
    events = load_fixture("firewall_log.json")
    passed = dict(events[0], action="pass")
    app = make_app(llm_mode="live")
    ctx = app.state.ctx
    http = install_opnsense(ctx, opnsense_handler(load_fixture, events=[passed, *events]))
    install_telemetry(ctx, telemetry_payload(load_fixture))
    try:
        checks = by_id(await run_diagnostics(ctx))
        assert checks["reachable_auth"].status == "ok"
        for cid in ("firewall_log", "arp", "interfaces", "firmware", "config_download"):
            assert checks[cid].status == "ok", cid
        assert checks["rule_logging"].status == "ok"
        assert "passed" in checks["rule_logging"].detail
        assert checks["reachable"].status == "ok"
        assert checks["api_key"].status == "ok"
        assert checks["version"].status == "ok"
        assert "2026.48.3" in checks["version"].detail
        assert checks["aliases"].status == "ok"
        assert "examplecloud." in checks["aliases"].detail
        assert checks["cloud_provider"].status == "ok"
        assert "30 models discovered" in checks["cloud_provider"].detail
        assert checks["discord"].status == "skipped"
        assert checks["llm_mode"].status == "ok"
        assert checks["budget"].status == "ok"
        assert checks["database"].status == "ok"
        assert diagnostics.summarize(list(checks.values()))["fail"] == 0
    finally:
        await http.aclose()


# ---- OPNsense failure variants ----

async def test_missing_credentials_single_fail(make_app):
    app = make_app(opnsense_api_key="", opnsense_api_secret="")
    checks = [c for c in await run_diagnostics(app.state.ctx) if c.group == "OPNsense"]
    assert len(checks) == 1
    assert checks[0].status == "fail"
    assert checks[0].detail == "credentials not set"
    assert checks[0].hint == "set OPNSENSE_API_KEY/SECRET"


async def test_401_rejected_key(make_app, load_fixture):
    """§15: only the FIRST OPNsense row fails; the rest are skipped with an
    explanatory detail instead of six identical 'rejected' rows."""
    app = make_app()
    ctx = app.state.ctx
    seen = []

    async def handler(request):
        seen.append(request.url.path)
        return httpx.Response(401, text="bad key")

    http = install_opnsense(ctx, handler)
    try:
        checks = by_id(await run_diagnostics(ctx))
        assert checks["reachable_auth"].status == "fail"
        assert checks["reachable_auth"].detail == "API key/secret rejected"
        assert "OPNSENSE_API_KEY" in checks["reachable_auth"].hint
        for cid in ("firewall_log", "arp", "interfaces", "firmware",
                    "config_download", "rule_logging"):
            assert checks[cid].status == "skipped", cid
            assert checks[cid].detail == diagnostics.OPN_AUTH_SKIP_DETAIL
        opn_checks = [c for c in checks.values() if c.group == "OPNsense"]
        assert sum(c.status == "fail" for c in opn_checks) == 1
        # the skipped rows never touched the network
        assert seen == ["/api/diagnostics/firewall/stats"]
    finally:
        await http.aclose()


@pytest.mark.parametrize("check_id", sorted(CHECK_PATH))
async def test_403_maps_to_exact_privilege_hint(make_app, load_fixture, check_id):
    """One endpoint returns 403: that check fails with the exact privilege
    hint, the others stay ok."""
    app = make_app()
    ctx = app.state.ctx
    forbidden = ENDPOINTS[CHECK_PATH[check_id]]

    async def handler(request):
        if ENDPOINTS.get(request.url.path) == forbidden:
            return httpx.Response(403, text="denied")
        return await opnsense_handler(load_fixture)(request)

    http = install_opnsense(ctx, handler)
    try:
        checks = by_id(await run_diagnostics(ctx))
        assert checks[check_id].status == "fail"
        assert "403" in checks[check_id].detail
        endpoint = "firewall_log" if check_id == "reachable_auth" else check_id
        assert checks[check_id].hint == privilege_hint(endpoint)
        assert checks[check_id].hint.endswith("— see docs/SETUP.md §1")
        for other in CHECK_PATH:
            if other != check_id:
                assert checks[other].status == "ok", other
    finally:
        await http.aclose()


async def test_unreachable_is_plain_sentence(make_app, load_fixture):
    app = make_app(**PLANTED)
    ctx = app.state.ctx
    http = install_opnsense(ctx, opnsense_handler(load_fixture, raises=True))
    try:
        checks = by_id(await run_diagnostics(ctx))
        assert checks["reachable_auth"].status == "fail"
        assert "did not respond" in checks["reachable_auth"].detail
        assert "UnreachableError" not in checks["reachable_auth"].detail
        assert "connection refused" not in checks["reachable_auth"].detail
        assert checks["config_download"].status == "fail"
        for check in checks.values():
            assert "opnsense.test" not in (check.detail + (check.hint or ""))
    finally:
        await http.aclose()


async def test_bad_payload_fails_with_plain_sentence(make_app, load_fixture):
    app = make_app()
    ctx = app.state.ctx
    http = install_opnsense(ctx, opnsense_handler(
        load_fixture,
        payload_for={
            "log": httpx.Response(200, json={"not": "a list"}),
            "firmware": httpx.Response(200, json=["nope"]),
            "config": httpx.Response(200, text="login page, not XML"),
        },
    ))
    try:
        checks = by_id(await run_diagnostics(ctx))
        assert checks["firewall_log"].status == "fail"
        expected = "server returned an unexpected response"
        assert checks["firewall_log"].detail == expected
        assert checks["firmware"].detail == expected
        assert checks["config_download"].detail == expected
        # rule_logging can never FAIL — missing data is advice.
        assert checks["rule_logging"].status == "warn"
        assert checks["rule_logging"].detail == expected
    finally:
        await http.aclose()


async def test_zero_pass_events_warns_about_rule_logging(make_app, load_fixture):
    app = make_app()
    ctx = app.state.ctx
    blocked = [dict(e, action="block") for e in load_fixture("firewall_log.json")]
    http = install_opnsense(ctx, opnsense_handler(load_fixture, events=blocked))
    try:
        check = by_id(await run_diagnostics(ctx))["rule_logging"]
        assert check.status == "warn"
        assert check.detail == diagnostics.RULE_LOG_DETAIL
        assert "docs/SETUP.md §5" in check.detail
        assert "exposed-service" in check.detail
    finally:
        await http.aclose()


async def test_empty_firewall_log_still_warns(make_app, load_fixture):
    app = make_app()
    ctx = app.state.ctx
    http = install_opnsense(ctx, opnsense_handler(load_fixture, events=[]))
    try:
        checks = by_id(await run_diagnostics(ctx))
        assert checks["firewall_log"].status == "ok"
        assert checks["rule_logging"].status == "warn"
    finally:
        await http.aclose()


async def test_every_check_has_a_five_second_timeout(make_app, load_fixture, monkeypatch):
    monkeypatch.setattr(diagnostics, "CHECK_TIMEOUT_SEC", 0.05)
    app = make_app()
    ctx = app.state.ctx
    http = install_opnsense(ctx, opnsense_handler(
        load_fixture, delay_for=set(ENDPOINTS.values()),
    ))

    async def slow_telemetry():
        await asyncio.sleep(1)
        return {}

    ctx.lem.telemetry = slow_telemetry
    try:
        checks = by_id(await run_diagnostics(ctx))
        for cid in CHECK_PATH:
            assert checks[cid].status == "fail", cid
            assert "timed out" in checks[cid].detail
        assert checks["rule_logging"].status == "warn"  # never fail
        assert checks["reachable"].status == "fail"
        assert "timed out" in checks["reachable"].detail
    finally:
        await http.aclose()
    assert diagnostics.CHECK_TIMEOUT_SEC == 0.05  # constant used, not a literal


def test_check_timeout_constant_is_five_seconds():
    assert diagnostics.CHECK_TIMEOUT_SEC == 5.0


# ---- config body is fetched, verified and discarded ----

async def test_config_body_discarded_never_logged_or_returned(
    make_app, load_fixture, caplog
):
    app = make_app(**PLANTED)
    ctx = app.state.ctx
    http = install_opnsense(ctx, opnsense_handler(load_fixture))
    install_telemetry(ctx, telemetry_payload(load_fixture))
    caplog.set_level(logging.DEBUG)
    try:
        with TestClient(app) as client:
            body = client.get("/api/diagnostics").text
        assert CONFIG_MARKER not in body
        assert CONFIG_MARKER not in caplog.text
        for secret in PLANTED.values():
            assert secret not in body and secret not in caplog.text
        checks = by_id(await run_diagnostics(ctx))
        assert checks["config_download"].status == "ok"
        assert "discarded" in checks["config_download"].detail
        assert "bytes" in checks["config_download"].detail
        assert CONFIG_MARKER not in json.dumps([c.as_dict() for c in checks.values()])
        assert CONFIG_MARKER not in caplog.text
    finally:
        await http.aclose()


async def test_sanitize_scrubs_a_secret_echoed_by_a_hostile_check(make_app):
    """Defence in depth: even if a detail somehow carried a secret, the
    sanitizer replaces it."""
    app = make_app(**PLANTED)
    ctx = app.state.ctx
    checks = [
        Check("x", "App", "hostile", "fail", PLANTED["opnsense_api_key"]),
        Check("y", "App", "hostile", "fail", "ok", PLANTED["discord_webhook_url"]),
        Check("z", "App", "long", "ok", "x" * 5000),
    ]
    cleaned = diagnostics._sanitize(checks, ctx)
    assert cleaned[0].detail == "[redacted]"
    assert cleaned[1].hint == "[redacted]"
    assert len(cleaned[2].detail) == diagnostics.DETAIL_MAX


async def test_short_placeholder_credentials_do_not_mangle_the_report(make_app):
    """A 1-character stand-in ('k'/'s') must not be blanket-replaced: the report
    would become unreadable while protecting nothing."""
    app = make_app(opnsense_api_key="k", opnsense_api_secret="s")
    checks = [Check("x", "App", "s", "ok", "server responded", "set LEMONADE_API_KEY")]
    cleaned = diagnostics._sanitize(checks, app.state.ctx)
    assert cleaned[0].detail == "server responded"
    assert cleaned[0].hint == "set LEMONADE_API_KEY"
    assert diagnostics.MIN_REDACT_LEN > 2


async def test_diagnostics_are_read_only_and_never_call_the_llm(make_app, load_fixture):
    """Every request is a GET or an allowlisted read POST; not one LLM call."""
    app = make_app(llm_mode="live")
    ctx = app.state.ctx
    seen = []
    inner = opnsense_handler(load_fixture)

    async def recorder(request):
        seen.append((request.method, request.url.path))
        return await inner(request)

    async def no_llm(*args, **kwargs):
        raise AssertionError("run_diagnostics must never call the LLM")

    ctx.lem.chat_json = no_llm
    http = install_opnsense(ctx, recorder)
    try:
        await run_diagnostics(ctx)
    finally:
        await http.aclose()
    assert seen, "the checks must actually probe the endpoints"
    read_posts = {
        "/api/diagnostics/interface/search_arp",
        "/api/interfaces/overview/interfacesInfo",
    }
    for method, path in seen:
        assert method == "GET" or (method == "POST" and path in read_posts), (method, path)
    assert {p for _m, p in seen} == set(CHECK_PATH.values())


# ---- Lemonade variants ----

@pytest.mark.parametrize("errors,expected", [
    ({"system_info": "LemonadeError: HTTP 401"}, "fail"),
    ({}, "ok"),
])
async def test_lemonade_api_key_variants(make_app, load_fixture, errors, expected):
    app = make_app(lemonade_api_key="")
    ctx = app.state.ctx
    install_telemetry(ctx, telemetry_payload(load_fixture, errors=errors))
    check = by_id(await run_diagnostics(ctx))["api_key"]
    assert check.status == expected
    if expected == "fail":
        assert check.detail == diagnostics.LEMONADE_KEY_DETAIL
        assert "LEMONADE_API_KEY" in check.hint
        assert check.detail != check.hint  # §15: actionable, not a duplicate


async def test_lemonade_unreachable(make_app, load_fixture):
    app = make_app(**PLANTED)
    ctx = app.state.ctx

    async def broken():
        raise LemonadeError(f"cannot reach {ctx.settings.lemonade_base_url}")

    ctx.lem.telemetry = broken
    checks = by_id(await run_diagnostics(ctx))
    assert checks["reachable"].status == "fail"
    assert "did not respond" in checks["reachable"].detail
    assert "LemonadeError" not in checks["reachable"].detail
    assert checks["reachable"].hint == diagnostics.LEMONADE_HINT
    assert "13305" not in checks["reachable"].detail
    for cid in ("api_key", "version", "aliases", "cloud_provider"):
        assert checks[cid].status == "skipped"


async def test_lemonade_not_reachable_flag(make_app, load_fixture):
    app = make_app()
    ctx = app.state.ctx
    install_telemetry(ctx, telemetry_payload(load_fixture, reachable=False))
    checks = by_id(await run_diagnostics(ctx))
    assert checks["reachable"].status == "fail"
    # Nothing was accepted, so nothing may claim it was.
    for cid in ("api_key", "version", "aliases", "cloud_provider"):
        assert checks[cid].status == "skipped", cid
        assert checks[cid].detail == "server unreachable"


async def test_key_protected_server_reports_401_as_key_problem(
    make_app, load_fixture
):
    """§15: every endpoint 401s → the server ANSWERED. Reachable must be ok
    ('server responded (HTTP 401)'), the key check fails with an actionable
    hint, dependent rows are skipped with an explanatory detail."""
    app = make_app()
    ctx = app.state.ctx
    install_telemetry(ctx, telemetry_payload(
        load_fixture, reachable=False,
        errors={"system_info": "LemonadeError: HTTP 401", "health": "LemonadeError: HTTP 401"},
    ))
    checks = by_id(await run_diagnostics(ctx))
    assert checks["reachable"].status == "ok"
    assert checks["reachable"].detail == "server responded (HTTP 401)"
    assert checks["api_key"].status == "fail"
    assert checks["api_key"].detail == "API key missing or rejected (HTTP 401)"
    assert checks["api_key"].hint == diagnostics.LEMONADE_KEY_HINT
    assert "docs/SETUP.md §2" in checks["api_key"].hint
    assert checks["api_key"].detail != checks["api_key"].hint
    for cid in ("version", "aliases", "cloud_provider"):
        assert checks[cid].status == "skipped", cid
        assert "API key rejected" in checks[cid].detail


@pytest.mark.parametrize("aliases", [
    (),                              # both missing
    ("opnsense-fast",),              # partial: deep missing
    ("opnsense-deep",),              # partial: fast missing
])
async def test_lemonade_missing_aliases(make_app, load_fixture, aliases):
    app = make_app()
    ctx = app.state.ctx
    install_telemetry(ctx, telemetry_payload(load_fixture, aliases=aliases))
    check = by_id(await run_diagnostics(ctx))["aliases"]
    assert check.status == "fail"
    assert check.hint == diagnostics.ALIAS_HINT
    missing = {"opnsense-fast", "opnsense-deep"} - set(aliases)
    for alias in missing:
        assert alias in check.detail


async def test_cloud_provider_absent_is_skipped(make_app, load_fixture):
    app = make_app()
    ctx = app.state.ctx
    install_telemetry(ctx, telemetry_payload(load_fixture, providers=False))
    check = by_id(await run_diagnostics(ctx))["cloud_provider"]
    assert check.status == "skipped"


async def test_discord_configured_is_ok_without_sending(make_app, load_fixture):
    app = make_app(**PLANTED)
    ctx = app.state.ctx

    async def no_send(*args, **kwargs):  # would raise if anything tried to send
        raise AssertionError("diagnostics must never send a notification")

    ctx.notifier.send_test = no_send
    ctx.notifier.notify = no_send
    check = by_id(await run_diagnostics(ctx))["discord"]
    assert check.status == "ok"
    assert check.detail == "webhook configured"
    assert "PLANTED" not in json.dumps(check.as_dict())


# ---- app checks ----

async def test_llm_mode_warns_when_not_live(make_app):
    app = make_app()  # mock (conftest)
    check = by_id(await run_diagnostics(app.state.ctx))["llm_mode"]
    assert check.status == "warn"
    assert "mock" in check.detail


@pytest.mark.parametrize("calls,status", [(0, "ok"), (8, "warn"), (10, "fail")])
async def test_budget_thresholds(make_app, calls, status):
    app = make_app(llm_max_calls_per_hour=10, llm_daily_token_budget=1000)
    await add_calls(app.state.ctx.db_path, calls)
    check = by_id(await run_diagnostics(app.state.ctx))["budget"]
    assert check.status == status
    assert f"{calls} / 10 calls" in check.detail


async def test_token_budget_exhausted_fails(make_app):
    app = make_app(llm_max_calls_per_hour=1000, llm_daily_token_budget=100)
    await add_calls(app.state.ctx.db_path, 1, tokens=200)
    assert by_id(await run_diagnostics(app.state.ctx))["budget"].status == "fail"


async def test_database_check_ok_and_unwritable(make_app, tmp_path):
    app = make_app()
    ctx = app.state.ctx
    assert by_id(await run_diagnostics(ctx))["database"].status == "ok"
    # A directory is not a database file: the probe must fail, not raise.
    blocked = tmp_path / "not-a-db"
    blocked.mkdir()
    ctx.db_path = str(blocked)
    check = by_id(await run_diagnostics(ctx))["database"]
    assert check.status == "fail"
    assert not re.search(r"\b\w+(Error|Exception)\b", check.detail)
    assert check.detail  # a plain sentence, never empty
    assert "writable" in check.hint


@pytest.mark.parametrize("state,expected", [
    ("running", "ok"), ("disabled", "warn"), ("error", "fail"),
])
async def test_monitor_states(make_app, state, expected):
    app = make_app()
    ctx = app.state.ctx
    if state == "running":
        ctx.monitor = SimpleNamespace(
            windows_processed=4, last_window_at=time.time(),
            baseline=SimpleNamespace(count=4, ready=False),
        )
        ctx.monitor_task = SimpleNamespace(done=lambda: False)
    elif state == "error":
        ctx.disabled_reason = None
        ctx.last_error_class = "UnreachableError"
    check = by_id(await run_diagnostics(ctx))["monitor"]
    assert check.status == expected
    if state == "running":
        assert "4 windows evaluated" in check.detail
    if state == "error":
        assert "UnreachableError" not in check.detail  # §15: plain sentence
        assert "did not respond" in check.detail


async def test_diagnostics_never_raises_on_a_broken_context(make_app):
    app = make_app()
    ctx = app.state.ctx
    ctx.opn = object()  # every attribute access explodes

    async def broken():
        raise RuntimeError("boom")

    ctx.lem.telemetry = broken
    checks = await run_diagnostics(ctx)  # must not raise
    assert any(c.status == "fail" for c in checks)
    assert "boom" not in json.dumps([c.as_dict() for c in checks])


# ---- opt-in LLM smoke ----

async def test_llm_smoke_live_reports_latency_and_tokens(make_app):
    app = make_app(llm_mode="live")
    ctx = app.state.ctx
    seen = []

    def handler(request):
        body = json.loads(request.content)
        seen.append(body)
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant", "content": '{"ok": true}'}}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7},
        })

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ctx.lem._http = http
    try:
        checks = await run_llm_smoke(ctx)
        assert [c.status for c in checks] == ["ok", "ok"]
        assert {c.id for c in checks} == {"llm_opnsense-fast", "llm_opnsense-deep"}
        assert "11 in / 7 out tokens" in checks[0].detail
        assert "ms" in checks[0].detail
        assert [b["model"] for b in seen] == ["opnsense-fast", "opnsense-deep"]
        assert all(b["max_tokens"] == diagnostics.SMOKE_MAX_TOKENS for b in seen)
        assert all(b["reasoning_effort"] == "low" for b in seen)
        assert all(b["response_format"] == {"type": "json_object"} for b in seen)
    finally:
        await http.aclose()


async def test_llm_smoke_skipped_outside_live(make_app):
    mode = "mock"
    app = make_app(llm_mode=mode)
    ctx = app.state.ctx

    async def never(*args, **kwargs):
        raise AssertionError("no LLM call may happen outside live mode")

    ctx.lem.chat_json = never
    checks = await run_llm_smoke(ctx)
    assert [c.status for c in checks] == ["skipped", "skipped"]
    assert all(f"LLM_MODE={mode}" in c.detail for c in checks)


async def test_llm_smoke_budget_exceeded_fails(make_app):
    app = make_app(llm_mode="live")

    async def over_budget(*args, **kwargs):
        raise LLMBudgetExceeded("LLM_MAX_CALLS_PER_HOUR (60) reached")

    app.state.ctx.lem.chat_json = over_budget
    checks = await run_llm_smoke(app.state.ctx)
    assert [c.status for c in checks] == ["fail", "fail"]
    assert "budget" in checks[0].detail.lower()
    assert "LLM_MAX_CALLS_PER_HOUR" in checks[0].hint


async def test_llm_smoke_failure_is_plain_sentence(make_app):
    app = make_app(llm_mode="live", **PLANTED)

    async def broken(*args, **kwargs):
        raise LemonadeError("HTTP 500 at http://lemonade.test sk-PLANTED-LLM-42")

    app.state.ctx.lem.chat_json = broken
    checks = await run_llm_smoke(app.state.ctx)
    assert checks[0].detail == "server did not respond or returned an error"
    assert "PLANTED" not in json.dumps([c.as_dict() for c in checks])


async def test_llm_smoke_invalid_json_is_a_fail(make_app):
    app = make_app(llm_mode="live")

    def handler(request):
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant", "content": "not json"}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 5},
        })

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app.state.ctx.lem._http = http
    try:
        checks = await run_llm_smoke(app.state.ctx)
        assert [c.status for c in checks] == ["fail", "fail"]
        assert checks[0].detail == "model did not return valid JSON"
    finally:
        await http.aclose()


# ---- routes ----

def test_json_route_shape_and_summary(make_app, load_fixture):
    app = make_app()
    install_telemetry(app.state.ctx, telemetry_payload(load_fixture))
    with TestClient(app) as client:
        response = client.get("/api/diagnostics")
        assert response.status_code == 200
        body = response.json()
        assert set(body) >= {"checks", "summary"}
        assert set(body["summary"]) == {"ok", "warn", "fail", "skipped"}
        assert sum(body["summary"].values()) == len(body["checks"])
        for check in body["checks"]:
            assert set(check) == {"id", "group", "label", "status", "detail", "hint"}
            assert check["status"] in ("ok", "warn", "fail", "skipped")


def test_llm_route_shape(make_app):
    app = make_app()  # mock → skipped, no tokens spent
    with TestClient(app) as client:
        response = client.post("/api/diagnostics/llm")
        assert response.status_code == 200
        body = response.json()
        assert body["smoke"] is True
        assert body["summary"]["skipped"] == 2


@pytest.mark.parametrize("path", ["/api/diagnostics/llm", "/partials/diagnostics/llm"])
def test_llm_posts_enforce_same_origin(make_app, path):
    app = make_app()
    with TestClient(app) as client:
        response = client.post(path, headers={"Origin": "https://evil.test"})
        assert response.status_code == 403
        assert "Cross-origin" in response.text
        response = client.post(path, headers={"Sec-Fetch-Site": "cross-site"})
        assert response.status_code == 403


def test_diagnostics_partials_render_icons_text_hints_and_summary(make_app):
    app = make_app(opnsense_api_key="", opnsense_api_secret="")
    with TestClient(app) as client:
        text = client.get("/partials/diagnostics").text
        assert 'id="diagnostics-results"' in text
        assert 'aria-live="polite"' in text
        assert "ok ·" in text and "warnings ·" in text and "failed" in text
        assert "✓" in text and "ok</span>" in text.replace("\n", "")
        assert "✗" in text and "failed</span>" in text
        assert "–" in text and "skipped" in text
        assert "set OPNSENSE_API_KEY/SECRET" in text
        assert "⚠" in text and "warning" in text  # llm_mode=mock
        # §15 mobile stacking: label+status flex row, full-width detail below,
        # table layout from sm — no horizontally-scrolled detail column.
        assert "flex flex-wrap sm:table-row" in text
        assert "block sm:table" in text
        assert "w-full sm:w-auto" in text
        assert "min-w-[24rem]" not in text

        smoke = client.post("/partials/diagnostics/llm")
        assert smoke.status_code == 200
        assert 'id="llm-results"' in smoke.text
        assert "LLM_MODE=mock" in smoke.text


def test_diagnostics_partial_escapes_hostile_detail(make_app, monkeypatch):
    payload = '<script>alert(1)</script>'

    async def hostile(_ctx):
        return [Check("x", "OPNsense", payload, "fail", payload, payload)]

    monkeypatch.setattr(diagnostics, "run_diagnostics", hostile)
    app = make_app()
    with TestClient(app) as client:
        text = client.get("/partials/diagnostics").text
        assert "<script>alert" not in text
        assert "&lt;script&gt;" in text
        assert client.get("/api/diagnostics").status_code == 200


# ---- §15: raw exception class names are never user-facing text ----

CLASS_NAME_RE = re.compile(r"\b\w+(Error|Exception)\b")


def _assert_no_class_names(checks):
    for check in checks:
        for text in (check.detail, check.hint or ""):
            assert not CLASS_NAME_RE.search(text), (check.id, text)


@pytest.mark.parametrize("scenario", [
    "auth401", "unreachable", "bad_payload", "lemonade_down", "lemonade_401",
    "monitor_error", "broken_context", "db_unwritable", "smoke_down",
])
async def test_failure_injection_never_shows_class_names(
    make_app, load_fixture, tmp_path, scenario
):
    app = make_app()
    ctx = app.state.ctx
    http = None
    if scenario == "auth401":
        async def handler(request):
            return httpx.Response(401, text="denied")

        http = install_opnsense(ctx, handler)
    elif scenario == "unreachable":
        http = install_opnsense(ctx, opnsense_handler(load_fixture, raises=True))
    elif scenario == "bad_payload":
        http = install_opnsense(ctx, opnsense_handler(
            load_fixture,
            payload_for={
                "log": httpx.Response(200, json={"not": "a list"}),
                "firmware": httpx.Response(200, json=["nope"]),
                "config": httpx.Response(200, text="login page, not XML"),
            },
        ))
    elif scenario == "lemonade_down":
        async def broken():
            raise LemonadeError("connection refused")

        ctx.lem.telemetry = broken
    elif scenario == "lemonade_401":
        install_telemetry(ctx, telemetry_payload(
            load_fixture, reachable=False,
            errors={"system_info": "LemonadeError: HTTP 401"},
        ))
    elif scenario == "monitor_error":
        ctx.disabled_reason = None
        ctx.last_error_class = "UnreachableError"
    elif scenario == "broken_context":
        ctx.opn = object()  # every attribute access explodes

        async def boom():
            raise RuntimeError("boom")

        ctx.lem.telemetry = boom
    elif scenario == "db_unwritable":
        blocked = tmp_path / "not-a-db"
        blocked.mkdir()
        ctx.db_path = str(blocked)

    try:
        if scenario == "smoke_down":
            ctx.settings.llm_mode = "live"

            async def broken_call(*args, **kwargs):
                raise LemonadeError("HTTP 500")

            ctx.lem.chat_json = broken_call
            checks = await run_llm_smoke(ctx)
            assert any(c.status == "fail" for c in checks)
        else:
            checks = await run_diagnostics(ctx)
        _assert_no_class_names(checks)
    finally:
        if http is not None:
            await http.aclose()


def test_settings_page_has_connection_check_card(make_app):
    app = make_app()
    with TestClient(app) as client:
        text = client.get("/settings").text
        assert 'id="connection-check"' in text
        assert "Connection check" in text
        assert 'hx-get="/partials/diagnostics"' in text
        assert "Run checks" in text
        assert "Test models (uses LLM tokens)" in text
        assert "hx-confirm=" in text          # confirm step before spending tokens
        assert "htmx-indicator" in text       # spinner
        # It is the FIRST card on the page.
        assert text.index('id="connection-check"') < text.index("Sampling")
