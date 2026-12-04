"""Discord notifier: threshold, cooldown, 429 retry, truncation, URL secrecy."""

import json
import logging
import time

import httpx
import pytest

from app import db
from app.notifier import DiscordNotifier, build_embed

WEBHOOK = "https://discord.test/api/webhooks/123456/TOPSECRET-TOKEN"


def incident(**kw):
    base = {
        "id": None,
        "signature": "sig-1",
        "severity": "high",
        "category": "port_scan",
        "confidence": 0.9,
        "title": "LAN port scan",
        "summary": "192.168.1.50 scanned 20 ports",
        "src_ip": "192.168.1.50",
        "src_zone": "LAN",
        "src_host": None,
        "flags": ["port_scan"],
        "deep_json": None,
    }
    base.update(kw)
    return base


@pytest.fixture
def make_notifier(make_settings, db_path):
    def _make(handler, **settings_kw):
        settings = make_settings(discord_webhook_url=WEBHOOK, **settings_kw)
        http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        return DiscordNotifier(settings, db_path, http=http)

    return _make


def ok_handler(calls):
    def handler(request):
        assert str(request.url) == WEBHOOK
        calls.append(json.loads(request.content))
        return httpx.Response(204)

    return handler


# ---- threshold ----

@pytest.mark.parametrize(
    "severity,expected",
    [("benign", False), ("low", False), ("medium", False), ("high", True), ("critical", True)],
)
async def test_severity_threshold(make_notifier, severity, expected):
    calls = []
    notifier = make_notifier(ok_handler(calls), discord_min_severity="high")
    assert await notifier.maybe_send(incident(severity=severity)) is expected
    assert len(calls) == (1 if expected else 0)


async def test_unknown_with_stage1_flags_treated_as_medium(make_notifier):
    calls = []
    notifier = make_notifier(ok_handler(calls), discord_min_severity="medium")
    # LLM failed, but Stage 1 saw a real detection → medium-equivalent
    assert await notifier.maybe_send(
        incident(severity="unknown", flags=["port_scan"])
    ) is True
    assert calls[0]["embeds"][0]["color"] == 0x95A5A6  # unknown → grey
    # unknown without meaningful flags stays below any threshold
    assert await notifier.maybe_send(
        incident(severity="unknown", flags=[], signature="sig-2")
    ) is False
    # medium-equivalent is still below the default high threshold
    strict = make_notifier(ok_handler(calls), discord_min_severity="high")
    assert await strict.maybe_send(
        incident(severity="unknown", flags=["auth_burst"], signature="sig-3")
    ) is False
    # risky_egress on an unknown-severity incident is also treated as medium
    assert await notifier.maybe_send(
        incident(severity="unknown", flags=["risky_egress"], signature="sig-4")
    ) is True


async def test_empty_webhook_is_noop(make_settings, db_path):
    def explode(request):
        raise AssertionError("network call attempted without a webhook")

    settings = make_settings(discord_webhook_url="")
    notifier = DiscordNotifier(
        settings, db_path, http=httpx.AsyncClient(transport=httpx.MockTransport(explode))
    )
    assert await notifier.maybe_send(incident()) is False
    ok, message = await notifier.send_test()
    assert ok is False and message == "webhook not configured"


# ---- cooldown ----

async def test_cooldown_and_severity_increase_bypass(make_notifier, db_path):
    calls = []
    notifier = make_notifier(ok_handler(calls), discord_cooldown_sec=900)
    assert await notifier.maybe_send(incident(severity="high")) is True
    assert await notifier.maybe_send(incident(severity="high")) is False  # cooldown
    assert len(calls) == 1
    # high → critical bypasses the cooldown
    assert await notifier.maybe_send(incident(severity="critical")) is True
    assert len(calls) == 2
    assert await notifier.maybe_send(incident(severity="critical")) is False
    row = await db.fetchone("SELECT * FROM notif_cooldown", db_path=db_path)
    assert row["signature"] == "sig-1" and row["last_severity"] == "critical"
    # a severity DECREASE does not bypass
    assert await notifier.maybe_send(incident(severity="high")) is False


async def test_cooldown_per_signature_and_expiry(make_notifier, db_path):
    calls = []
    notifier = make_notifier(ok_handler(calls), discord_cooldown_sec=900)
    assert await notifier.maybe_send(incident(signature="a")) is True
    assert await notifier.maybe_send(incident(signature="b")) is True  # independent
    await db.execute(
        "UPDATE notif_cooldown SET last_sent_at = ? WHERE signature = 'a'",
        (time.time() - 901,), db_path=db_path,
    )
    assert await notifier.maybe_send(incident(signature="a")) is True  # expired


async def test_discord_sent_at_recorded(make_notifier, db_path):
    calls = []
    notifier = make_notifier(ok_handler(calls))
    incident_id = await db.execute(
        "INSERT INTO incidents (window_id, signature, src_ip, severity, title, summary)"
        " VALUES (0, 'sig-1', '192.168.1.50', 'high', 't', 's')",
        db_path=db_path,
    )
    assert await notifier.maybe_send(incident(id=incident_id)) is True
    row = await db.fetchone(
        "SELECT discord_sent_at FROM incidents WHERE id = ?", (incident_id,), db_path=db_path
    )
    assert row["discord_sent_at"] is not None


# ---- 429 + failures ----

async def test_429_retried_once_honoring_retry_after(make_notifier, monkeypatch):
    import app.notifier as notifier_mod

    sleeps = []

    async def fake_sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(notifier_mod.asyncio, "sleep", fake_sleep)
    calls = []

    def handler(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(429, json={"retry_after": 0.25})
        return httpx.Response(204)

    notifier = make_notifier(handler)
    assert await notifier.maybe_send(incident()) is True
    assert len(calls) == 2
    assert sleeps == [0.25]


async def test_429_twice_gives_up(make_notifier):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(429, json={"retry_after": 0})

    notifier = make_notifier(handler)
    assert await notifier.maybe_send(incident()) is False
    assert len(calls) == 2  # exactly one retry


async def test_http_failure_returns_false_no_cooldown(make_notifier, db_path, caplog):
    notifier = make_notifier(lambda request: httpx.Response(500, text="boom"))
    with caplog.at_level(logging.WARNING):
        assert await notifier.maybe_send(incident()) is False
    assert await db.fetchall("SELECT * FROM notif_cooldown", db_path=db_path) == []
    assert "HTTP 500" in caplog.text


# ---- webhook URL secrecy ----

async def test_webhook_url_never_in_logs_or_messages(make_notifier, caplog):
    def handler(request):
        # httpx exception text normally contains the full URL
        raise httpx.ConnectError(f"failed to connect to {request.url}", request=request)

    notifier = make_notifier(handler)
    with caplog.at_level(logging.DEBUG):
        assert await notifier.maybe_send(incident()) is False
        ok, message = await notifier.send_test()
    assert ok is False
    assert "TOPSECRET-TOKEN" not in message
    assert "TOPSECRET-TOKEN" not in caplog.text
    assert "ConnectError" in caplog.text  # type name is fine


# ---- embed content / truncation ----

def test_embed_fields_and_colors():
    deep = {
        "root_cause": "Compromised host",
        "manual_remediation": [
            {"step": 1, "where": "Firewall → Rules → LAN", "action": "Block host"}
        ],
    }
    embed = build_embed(incident(severity="critical", src_host="workstation-1",
                                 deep_json=json.dumps(deep)))
    assert embed["color"] == 0xE74C3C
    fields = {f["name"]: f["value"] for f in embed["fields"]}
    assert fields["Severity"] == "critical"
    assert fields["Category"] == "port_scan"
    assert fields["Confidence"] == "0.90"
    assert fields["Source"] == "192.168.1.50 (LAN, workstation-1)"
    assert fields["Flags"] == "port_scan"
    assert fields["Root cause"] == "Compromised host"
    assert fields["First remediation step"] == "Firewall → Rules → LAN: Block host"
    for severity, color in [("low", 0x3498DB), ("medium", 0xF1C40F),
                            ("high", 0xE67E22), ("unknown", 0x95A5A6)]:
        assert build_embed(incident(severity=severity))["color"] == color


def test_embed_truncates_to_discord_limits():
    embed = build_embed(incident(
        title="T" * 500, summary="S" * 5000, flags=["x" * 2000],
        deep_json=json.dumps({"root_cause": "R" * 2000}),
    ))
    assert len(embed["title"]) <= 256
    assert len(embed["description"]) <= 4096
    assert all(len(f["value"]) <= 1024 for f in embed["fields"])


async def test_send_test_success(make_notifier):
    calls = []
    notifier = make_notifier(ok_handler(calls))
    ok, message = await notifier.send_test()
    assert ok is True and message == "sent"
    assert "test notification" in calls[0]["embeds"][0]["title"]