"""Lemonade client: mock/live modes, JSON repair retry, budget guards,
telemetry. All HTTP via httpx.MockTransport — zero real network calls."""

import json
import time

import httpx
import pytest
from pydantic import BaseModel

from app import db
from app.lemonade import (
    REPAIR_MESSAGE,
    ChatResult,
    LemonadeClient,
    LemonadeError,
    LLMBudgetExceeded,
    LLMInvalidJSON,
    LLMMockMiss,
    MockRegistry,
)


class Ok(BaseModel):
    ok: bool


class Triage(BaseModel):
    severity: str
    title: str = ""


BASE = "http://lemonade.test:13305/api/v1"


def completion(content, usage=None):
    return {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "choices": [
            {"index": 0, "finish_reason": "stop",
             "message": {"role": "assistant", "content": content}}
        ],
        "usage": usage or {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }


def make_client(make_settings, db_path, tmp_path, handler, mode="live", **settings_kw):
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    settings = make_settings(llm_mode=mode, lemonade_base_url=BASE, **settings_kw)
    return LemonadeClient(settings, db_path, http=http)


def no_network(request):
    raise AssertionError(f"unexpected network call: {request.method} {request.url}")


# ---- mock mode ----

async def test_mock_registered_alias(make_settings, db_path, tmp_path):
    MockRegistry.register("opnsense-fast", {"ok": True})
    client = make_client(make_settings, db_path, tmp_path, no_network, mode="mock")
    result = await client.chat_json("opnsense-fast", "sys", "user", Ok)
    assert isinstance(result, ChatResult)
    assert result.parsed.ok is True
    assert result.cached is False
    rows = await db.fetchall("SELECT * FROM llm_usage", db_path=db_path)
    assert len(rows) == 1 and rows[0]["cached"] == 1  # never counts against budgets


async def test_mock_predicate(make_settings, db_path, tmp_path):
    MockRegistry.register(
        lambda alias, messages: "scan" in messages[1]["content"], {"ok": True}
    )
    client = make_client(make_settings, db_path, tmp_path, no_network, mode="mock")
    result = await client.chat_json("any-alias", "sys", "port scan detected", Ok)
    assert result.parsed.ok is True


async def test_mock_miss(make_settings, db_path, tmp_path):
    client = make_client(make_settings, db_path, tmp_path, no_network, mode="mock")
    with pytest.raises(LLMMockMiss):
        await client.chat_json("opnsense-fast", "sys", "user", Ok)


# ---- live mode ----

async def test_live_request_shape_and_bearer(make_settings, db_path, tmp_path):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=completion('{"ok":true}'))

    client = make_client(
        make_settings, db_path, tmp_path, handler,
        mode="live", lemonade_api_key="sk-super-secret",
    )
    result = await client.chat_json("opnsense-fast", "sys", "user", Ok, max_tokens=1500)
    assert result.parsed.ok is True
    assert result.latency_ms >= 0
    assert result.usage["completion_tokens"] == 5
    request = requests[0]
    assert str(request.url) == f"{BASE}/chat/completions"
    assert request.headers["Authorization"] == "Bearer sk-super-secret"
    body = json.loads(request.content)
    assert body["model"] == "opnsense-fast"
    assert body["temperature"] == 0
    assert body["response_format"] == {"type": "json_object"}
    assert body["max_tokens"] == 1500
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    rows = await db.fetchall("SELECT * FROM llm_usage", db_path=db_path)
    assert len(rows) == 1
    assert rows[0]["model"] == "opnsense-fast"
    assert rows[0]["prompt_tokens"] == 10 and rows[0]["completion_tokens"] == 5
    assert rows[0]["cached"] == 0 and rows[0]["ok"] == 1


async def test_live_no_bearer_without_key(make_settings, db_path, tmp_path):
    def handler(request):
        assert "Authorization" not in request.headers
        return httpx.Response(200, json=completion('{"ok":true}'))

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    assert (await client.chat_json("opnsense-fast", "s", "u", Ok)).parsed.ok


async def test_live_fixture_completion(make_settings, db_path, tmp_path, load_fixture):
    fixture = load_fixture("lemonade_chat_completion.json")
    client = make_client(
        make_settings, db_path, tmp_path,
        lambda request: httpx.Response(200, json=fixture), mode="live",
    )
    result = await client.chat_json("opnsense-fast", "s", "u", Ok)
    assert result.parsed.ok is True
    assert result.usage["prompt_tokens"] == 61
    assert result.usage["completion_tokens"] == 38


async def test_empty_content_retry_then_success(make_settings, db_path, tmp_path):
    """Reasoning model burns all tokens -> empty content -> repair retry wins."""
    bodies = []
    responses = [completion(""), completion('{"ok":true}')]

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=responses.pop(0))

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    result = await client.chat_json("opnsense-fast", "sys", "user", Ok)
    assert result.parsed.ok is True
    assert len(bodies) == 2
    retry_messages = bodies[1]["messages"]
    assert retry_messages[-1] == {"role": "user", "content": REPAIR_MESSAGE}
    assert retry_messages[-2]["role"] == "assistant"
    # empty content → repair retry doubles max_tokens (reasoning-token burn)
    assert bodies[0]["max_tokens"] == 1500
    assert bodies[1]["max_tokens"] == 3000
    rows = await db.fetchall("SELECT ok FROM llm_usage ORDER BY id", db_path=db_path)
    assert [r["ok"] for r in rows] == [0, 1]


async def test_empty_content_retry_caps_max_tokens_at_12000(make_settings, db_path, tmp_path):
    bodies = []
    responses = [completion(""), completion('{"ok":true}')]

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=responses.pop(0))

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    result = await client.chat_json("opnsense-fast", "s", "u", Ok, max_tokens=9000)
    assert result.parsed.ok is True
    assert bodies[0]["max_tokens"] == 9000
    assert bodies[1]["max_tokens"] == 12000  # 18000 capped at 12000


# ---- HTTP 500 = exhausted token budget (live finding: GLM content=null) ----

async def test_http_500_retries_once_with_doubled_max_tokens(make_settings, db_path, tmp_path):
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        if len(bodies) == 1:
            return httpx.Response(500, json={"error": "type must be string, but is null"})
        return httpx.Response(200, json=completion('{"ok":true}'))

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    result = await client.chat_json("opnsense-deep", "s", "u", Ok, max_tokens=9000)
    assert result.parsed.ok is True
    assert len(bodies) == 2
    assert bodies[0]["max_tokens"] == 9000
    assert bodies[1]["max_tokens"] == 12000  # doubled, capped
    rows = await db.fetchall("SELECT ok FROM llm_usage ORDER BY id", db_path=db_path)
    assert [r["ok"] for r in rows] == [0, 1]


async def test_http_500_twice_raises_lemonade_error(make_settings, db_path, tmp_path):
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(500, text="boom")

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    with pytest.raises(LemonadeError):
        await client.chat_json("opnsense-deep", "s", "u", Ok, max_tokens=1500)
    assert len(bodies) == 2  # initial + one retry, then give up
    assert bodies[1]["max_tokens"] == 3000


async def test_other_http_errors_still_raise_immediately(make_settings, db_path, tmp_path):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(503, text="unavailable")

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    with pytest.raises(LemonadeError):
        await client.chat_json("opnsense-fast", "s", "u", Ok)
    assert len(calls) == 1  # only 500 gets the token-burn retry


async def test_nonempty_invalid_json_retry_keeps_max_tokens(make_settings, db_path, tmp_path):
    bodies = []
    responses = [completion("not JSON"), completion('{"ok":true}')]

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=responses.pop(0))

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    assert (await client.chat_json("opnsense-fast", "s", "u", Ok)).parsed.ok
    assert bodies[0]["max_tokens"] == bodies[1]["max_tokens"] == 1500


async def test_fenced_json(make_settings, db_path, tmp_path):
    fenced = '```json\n{"severity": "benign", "title": "noise"}\n```'
    client = make_client(
        make_settings, db_path, tmp_path,
        lambda request: httpx.Response(200, json=completion(fenced)), mode="live",
    )
    result = await client.chat_json("opnsense-fast", "s", "u", Triage)
    assert result.parsed.severity == "benign"


async def test_invalid_twice_raises(make_settings, db_path, tmp_path):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=completion("this is not JSON at all"))

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    with pytest.raises(LLMInvalidJSON):
        await client.chat_json("opnsense-fast", "s", "u", Ok)
    assert len(calls) == 2  # initial + exactly one repair retry


async def test_schema_mismatch_twice_raises(make_settings, db_path, tmp_path):
    client = make_client(
        make_settings, db_path, tmp_path,
        lambda request: httpx.Response(200, json=completion('{"wrong_field": 1}')),
        mode="live",
    )
    with pytest.raises(LLMInvalidJSON):
        await client.chat_json("opnsense-fast", "s", "u", Triage)


# ---- budget guards (live only) ----

async def test_hourly_budget_blocks_live_not_mock(make_settings, db_path, tmp_path):
    # one recent live call already used the whole hourly allowance
    await db.record_llm_usage(
        "opnsense-fast", 10, 5, 100.0, cached=False, ts=time.time(), db_path=db_path
    )
    client = make_client(
        make_settings, db_path, tmp_path, no_network,
        mode="live", llm_max_calls_per_hour=1,
    )
    with pytest.raises(LLMBudgetExceeded):
        await client.chat_json("opnsense-fast", "sys", "user", Ok)

    # mock mode still works under the same budget
    MockRegistry.register("opnsense-fast", {"ok": True})
    mock_client = make_client(
        make_settings, db_path, tmp_path, no_network,
        mode="mock", llm_max_calls_per_hour=1,
    )
    result = await mock_client.chat_json("opnsense-fast", "sys", "user", Ok)
    assert result.parsed.ok is True


async def test_cached_calls_do_not_count_toward_budget(make_settings, db_path, tmp_path):
    for _ in range(5):
        await db.record_llm_usage(
            "opnsense-fast", 0, 0, 0.0, cached=True, ts=time.time(), db_path=db_path
        )
    client = make_client(
        make_settings, db_path, tmp_path,
        lambda request: httpx.Response(200, json=completion('{"ok":true}')),
        mode="live", llm_max_calls_per_hour=1,
    )
    assert (await client.chat_json("opnsense-fast", "s", "u", Ok)).parsed.ok


async def test_daily_token_budget_blocks_live(make_settings, db_path, tmp_path):
    await db.record_llm_usage(
        "opnsense-deep", 100_000, 100_000, 1000.0, cached=False, ts=time.time(), db_path=db_path
    )
    client = make_client(
        make_settings, db_path, tmp_path, no_network,
        mode="live", llm_daily_token_budget=200_000,
    )
    with pytest.raises(LLMBudgetExceeded):
        await client.chat_json("opnsense-fast", "s", "u", Ok)


async def test_old_usage_does_not_count(make_settings, db_path, tmp_path):
    old = time.time() - 2 * 86400
    for _ in range(5):
        await db.record_llm_usage("opnsense-fast", 50_000, 50_000, 100.0, ts=old, db_path=db_path)
    client = make_client(
        make_settings, db_path, tmp_path,
        lambda request: httpx.Response(200, json=completion('{"ok":true}')),
        mode="live", llm_max_calls_per_hour=1, llm_daily_token_budget=200_000,
    )
    assert (await client.chat_json("opnsense-fast", "s", "u", Ok)).parsed.ok


# ---- telemetry ----

def telemetry_handler(load_fixture, fail=()):
    routes = {
        "/system-info": load_fixture("lemonade_system-info.json"),
        "/models": load_fixture("lemonade_models.json"),
        "/stats": load_fixture("lemonade_stats.json"),
        "/health": load_fixture("lemonade_health.json"),
        "/internal/aliases": load_fixture("lemonade_aliases.json"),
    }

    def handler(request):
        path = request.url.path.removeprefix("/api/v1")
        if path in fail:
            return httpx.Response(500, text="boom")
        return httpx.Response(200, json=routes[path])

    return handler


async def test_telemetry_fixtures(make_settings, db_path, tmp_path, load_fixture):
    client = make_client(
        make_settings, db_path, tmp_path, telemetry_handler(load_fixture), mode="live"
    )
    t = await client.telemetry()
    assert t["reachable"] is True
    assert t["errors"] == {}
    assert "opnsense-fast" in t["models"] and "opnsense-deep" in t["models"]
    # aliases come from {server_root}/internal/aliases (target/recipe/downloaded)
    assert t["aliases"]["opnsense-fast"] == {
        "target": "examplecloud.deepseek-v4p1-flash", "recipe": "cloud", "downloaded": False,
    }
    assert t["aliases"]["opnsense-deep"] == {
        "target": "examplecloud.glm-5p3", "recipe": "cloud", "downloaded": False,
    }
    # cloud stats nulls are tolerated and passed through
    assert t["stats"]["tokens_per_second"] is None
    assert t["stats"]["time_to_first_token"] is None
    assert t["health"]["version"] == "2026.48.3"
    assert "devices" in t["system_info"]


async def test_telemetry_partial_failure(make_settings, db_path, tmp_path, load_fixture):
    client = make_client(
        make_settings, db_path, tmp_path,
        telemetry_handler(load_fixture, fail=("/stats",)), mode="live",
    )
    t = await client.telemetry()
    assert t["reachable"] is True
    assert t["stats"] is None
    assert "stats" in t["errors"]
    assert t["models"]  # other endpoints unaffected


async def test_telemetry_unreachable_never_raises(make_settings, db_path, tmp_path):
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    t = await client.telemetry()
    assert t["reachable"] is False
    assert set(t["errors"]) == {"system_info", "models", "stats", "health", "aliases"}
    assert t["models"] == []
    assert t["aliases"] == {"opnsense-fast": None, "opnsense-deep": None}


async def test_telemetry_aliases_not_from_default_models_list(
    make_settings, db_path, tmp_path, load_fixture
):
    """Default /models omits aliases whose target isn't downloaded — the
    primary /internal/aliases source must be used instead (observed)."""
    models = load_fixture("lemonade_models.json")
    models["data"] = [
        m for m in models["data"] if m["id"] not in ("opnsense-fast", "opnsense-deep")
    ]
    handler = telemetry_handler(load_fixture)
    seen_paths = []

    def patched(request):
        seen_paths.append(request.url.path)
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json=models)
        return handler(request)

    client = make_client(make_settings, db_path, tmp_path, patched, mode="live")
    t = await client.telemetry()
    assert "/internal/aliases" in seen_paths  # server root, NOT under /api/v1
    assert t["aliases"]["opnsense-fast"]["target"] == "examplecloud.deepseek-v4p1-flash"
    assert t["aliases"]["opnsense-deep"]["target"] == "examplecloud.glm-5p3"
    assert "aliases" not in t["errors"]


async def test_telemetry_aliases_primary_404_falls_back_to_show_all(
    make_settings, db_path, tmp_path, load_fixture
):
    handler = telemetry_handler(load_fixture)
    fallback_params = []

    def patched(request):
        if request.url.path == "/internal/aliases":
            return httpx.Response(404, text="not found")
        if request.url.path.endswith("/models") and "show_all" in request.url.params:
            fallback_params.append(dict(request.url.params))
        return handler(request)

    client = make_client(make_settings, db_path, tmp_path, patched, mode="live")
    t = await client.telemetry()
    assert fallback_params == [{"show_all": "true"}]
    assert (t["aliases"]["opnsense-fast"]["target"]
            == "accounts/examplecloud/models/deepseek-v4p1-flash")
    assert t["aliases"]["opnsense-fast"]["recipe"] == "cloud"
    assert t["aliases"]["opnsense-deep"]["target"] == "accounts/examplecloud/models/glm-5p3"
    assert "aliases" not in t["errors"]


async def test_telemetry_aliases_both_sources_fail(make_settings, db_path, tmp_path, load_fixture):
    client = make_client(
        make_settings, db_path, tmp_path,
        telemetry_handler(load_fixture, fail=("/internal/aliases", "/models")),
        mode="live",
    )
    t = await client.telemetry()
    assert t["aliases"] == {"opnsense-fast": None, "opnsense-deep": None}
    assert "aliases" in t["errors"]
    assert t["reachable"] is True  # other endpoints unaffected
    assert t["health"]["version"] == "2026.48.3"


async def test_telemetry_missing_aliases(make_settings, db_path, tmp_path, load_fixture):
    """Primary down + fallback list missing an alias → None for that alias."""
    models = load_fixture("lemonade_models.json")
    models["data"] = [m for m in models["data"] if m["id"] != "opnsense-deep"]
    handler = telemetry_handler(load_fixture)

    def patched(request):
        if request.url.path == "/internal/aliases":
            return httpx.Response(404, text="not found")
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json=models)
        return handler(request)

    client = make_client(make_settings, db_path, tmp_path, patched, mode="live")
    t = await client.telemetry()
    assert t["aliases"]["opnsense-fast"] is not None
    assert t["aliases"]["opnsense-deep"] is None


# ---- reasoning_effort ----

async def test_reasoning_effort_in_request_body(make_settings, db_path, tmp_path):
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=completion('{"ok":true}'))

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    result = await client.chat_json(
        "opnsense-fast", "s", "u", Ok, reasoning_effort="low"
    )
    assert result.parsed.ok is True
    assert bodies[0]["reasoning_effort"] == "low"


@pytest.mark.parametrize("effort", [None, ""])
async def test_reasoning_effort_omitted_when_empty(make_settings, db_path, tmp_path, effort):
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=completion('{"ok":true}'))

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    await client.chat_json("opnsense-fast", "s", "u", Ok, reasoning_effort=effort)
    assert "reasoning_effort" not in bodies[0]


async def test_effort_http_400_retries_without_and_sticks(make_settings, db_path, tmp_path):
    bodies = []

    def handler(request):
        body = json.loads(request.content)
        bodies.append(body)
        if "reasoning_effort" in body:
            return httpx.Response(400, json={"error": "unknown parameter"})
        return httpx.Response(200, json=completion('{"ok":true}'))

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    result = await client.chat_json(
        "opnsense-fast", "s", "u", Ok, reasoning_effort="low"
    )
    assert result.parsed.ok is True
    assert len(bodies) == 2
    assert bodies[0]["reasoning_effort"] == "low"
    assert "reasoning_effort" not in bodies[1]
    assert client._effort_unsupported is True
    # sticky: the next call never sends the parameter again
    await client.chat_json("opnsense-fast", "s", "u2", Ok, reasoning_effort="low")
    assert len(bodies) == 3
    assert "reasoning_effort" not in bodies[2]
    rows = await db.fetchall("SELECT ok FROM llm_usage ORDER BY id", db_path=db_path)
    assert [r["ok"] for r in rows] == [0, 1, 1]


async def test_effort_http_400_without_effort_still_raises(make_settings, db_path, tmp_path):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(400, text="bad request")

    client = make_client(make_settings, db_path, tmp_path, handler, mode="live")
    with pytest.raises(LemonadeError):
        await client.chat_json("opnsense-fast", "s", "u", Ok)  # no effort sent
    assert len(calls) == 1  # 400 without effort is a real error, not retried


async def test_mock_mode_ignores_reasoning_effort(make_settings, db_path, tmp_path):
    MockRegistry.register("opnsense-fast", {"ok": True})
    client = make_client(make_settings, db_path, tmp_path, no_network, mode="mock")
    result = await client.chat_json(
        "opnsense-fast", "s", "u", Ok, reasoning_effort="low"
    )
    assert result.parsed.ok is True


# ---- API key hygiene ----

@pytest.mark.parametrize("failure", ["http-401", "connect-error"])
async def test_api_key_never_in_exceptions(make_settings, db_path, tmp_path, failure):
    def handler(request):
        if failure == "http-401":
            return httpx.Response(401, json={"error": "unauthorized"})
        raise httpx.ConnectError("refused", request=request)

    client = make_client(
        make_settings, db_path, tmp_path, handler,
        mode="live", lemonade_api_key="sk-super-secret-key",
    )
    with pytest.raises(LemonadeError) as excinfo:
        await client.chat_json("opnsense-fast", "s", "u", Ok)
    assert "sk-super-secret-key" not in str(excinfo.value)
    assert "sk-super-secret-key" not in repr(excinfo.value)