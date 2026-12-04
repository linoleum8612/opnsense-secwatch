"""Live firmware update check (client flow, timeout, read-only
allowlist, cached fallback + note in perform_audit, FW_PENDING logic,
settings plumbing, payload stability). Fully offline."""

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.auditor import ConfigSummary, build_summary, run_checks, scrub_config
from app.config import Settings
from app.main import create_app
from app.opnsense import (
    AuthError,
    FirmwareCheckTimeout,
    OpnsenseClient,
    UnreachableError,
)
from app.prompts import build_audit_user

FIXTURES = Path(__file__).resolve().parent / "fixtures"

FRESH = {
    "status": "update",
    "needs_reboot": "0",
    "last_check": "Tue, 02 Dec 2026 10:00:00 +0000",
    "upgrade_packages": [{"name": "opnsense"}],
    "new_packages": [],
}
CACHED = {"status": "none", "last_check": "Mon, 01 Dec 2026 08:00:00 +0000"}

MIN_XML = (
    "<opnsense><system><webgui><protocol>https</protocol></webgui></system>"
    "<interfaces><wan><blockbogons>1</blockbogons><blockpriv>1</blockpriv></wan>"
    "</interfaces></opnsense>"
)


def make_client(make_settings, handler, **settings_kw):
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="https://opnsense.test/api/",
    )
    return OpnsenseClient(make_settings(**settings_kw), client=http)


# ---- client flow ----

async def test_firmware_check_post_poll_done_status(make_settings, monkeypatch):
    monkeypatch.setattr(OpnsenseClient, "_FIRMWARE_POLL_SEC", 0)
    calls = []
    polls = iter([{"status": "running", "log": "…"},
                  {"status": "running", "log": "…"},
                  {"status": "done", "log": "done"}])

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.url.path.endswith("/core/firmware/check"):
            return httpx.Response(200, json={"status": "ok", "msg_uuid": "u-1"})
        if request.url.path.endswith("/core/firmware/upgradestatus"):
            return httpx.Response(200, json=next(polls))
        if request.url.path.endswith("/core/firmware/status"):
            return httpx.Response(200, json=FRESH)
        raise AssertionError(f"unexpected call {request.url.path}")

    client = make_client(make_settings, handler)
    status = await client.firmware_check()
    assert status == FRESH
    assert calls == [
        ("POST", "/api/core/firmware/check"),
        ("GET", "/api/core/firmware/upgradestatus"),
        ("GET", "/api/core/firmware/upgradestatus"),
        ("GET", "/api/core/firmware/upgradestatus"),
        ("GET", "/api/core/firmware/status"),
    ]
    await client.aclose()


async def test_firmware_check_timeout(make_settings, monkeypatch):
    monkeypatch.setattr(OpnsenseClient, "_FIRMWARE_POLL_SEC", 0)
    calls = []

    def handler(request):
        calls.append(request.url.path)
        if request.url.path.endswith("/upgradestatus"):
            return httpx.Response(200, json={"status": "running"})
        return httpx.Response(200, json={"status": "ok"})

    client = make_client(make_settings, handler, firmware_check_timeout_sec=0)
    with pytest.raises(FirmwareCheckTimeout):
        await client.firmware_check()
    # exactly one poll, then timeout — the status endpoint is never reached
    assert calls == ["/api/core/firmware/check", "/api/core/firmware/upgradestatus"]
    await client.aclose()


async def test_firmware_check_auth_error_propagates(make_settings):
    client = make_client(
        make_settings, lambda request: httpx.Response(403, json={})
    )
    with pytest.raises(AuthError):
        await client.firmware_check()
    await client.aclose()


# ---- perform_audit: fresh status, fallback note, never-fail ----

class OpnStub:
    def __init__(self, *, check=None, check_error=None, cached=None,
                 cached_error=None):
        self.check = check
        self.check_error = check_error
        self.cached = cached
        self.cached_error = cached_error
        self.xml = (FIXTURES / "config_v1.xml").read_text(encoding="utf-8")

    async def download_config(self):
        return self.xml

    async def firmware_check(self):
        if self.check_error is not None:
            raise self.check_error
        return self.check

    async def firmware_status(self):
        if self.cached_error is not None:
            raise self.cached_error
        return self.cached

    async def aclose(self):
        pass


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(**settings_kw):
        settings = make_settings(db_path=db_path, **settings_kw)
        return create_app(settings, start_background=False)

    return _make


def test_audit_uses_fresh_firmware_status(make_app):
    app = make_app()
    app.state.ctx.opn = OpnStub(check=FRESH, cached=CACHED)
    with TestClient(app) as client:
        response = client.post("/api/audit", json={})
        assert response.status_code == 200
        audit = client.get(f"/api/audit/{response.json()['audit_id']}").json()
        assert audit["firmware_json"] == FRESH
        assert "firmware_check" not in audit["review_json"]  # no fallback note
        assert any(f["id"] == "FW_PENDING-firmware"
                   for f in audit["findings_json"])


@pytest.mark.parametrize("error,reason_part", [
    (AuthError("denied", status=403), "refused the update check"),
    (FirmwareCheckTimeout("slow"), "did not finish the update check in time"),
    (UnreachableError("down"), "no internet access"),
    (AttributeError("no firmware_check on this client"), "no internet access"),
])
def test_audit_check_failure_falls_back_with_note(make_app, error, reason_part):
    app = make_app()
    app.state.ctx.opn = OpnStub(check_error=error, cached=CACHED)
    with TestClient(app) as client:
        response = client.post("/api/audit", json={})
        assert response.status_code == 200
        audit = client.get(f"/api/audit/{response.json()['audit_id']}").json()
        assert audit["firmware_json"] == CACHED
        note = audit["review_json"]["firmware_check"]
        assert note["checked_now"] is False
        assert reason_part in note["reason"]
        # the note is a plain sentence — never an exception class or repr
        assert type(error).__name__ not in json.dumps(note)
        assert audit["findings_json"]


def test_audit_both_firmware_calls_fail_still_succeeds(make_app):
    app = make_app()
    app.state.ctx.opn = OpnStub(check_error=UnreachableError("x"),
                                cached_error=UnreachableError("y"))
    with TestClient(app) as client:
        response = client.post("/api/audit", json={})
        assert response.status_code == 200
        audit = client.get(f"/api/audit/{response.json()['audit_id']}").json()
        assert audit["firmware_json"] is None
        assert audit["review_json"]["firmware_check"]["checked_now"] is False


def test_change_audit_also_uses_fresh_status_and_note(make_app):
    app = make_app()
    app.state.ctx.opn = OpnStub(check=FRESH, cached=CACHED)
    with TestClient(app) as client:
        first = client.post("/api/audit", json={})
        assert first.status_code == 200
        app.state.ctx.opn = OpnStub(check_error=FirmwareCheckTimeout("slow"),
                                    cached=CACHED)
        second = client.post("/api/audit", json={"mode": "change"})
        assert second.status_code == 200
        audit = client.get(f"/api/audit/{second.json()['audit_id']}").json()
        assert audit["kind"] == "change"
        assert audit["firmware_json"] == CACHED
        assert audit["review_json"]["firmware_check"]["checked_now"] is False


def test_download_failure_cancels_inflight_check(make_app):
    """A slow firmware check must be cancelled cleanly when the config
    download fails — the route still answers 502 with the class name only."""
    import asyncio

    class SlowCheckOpn(OpnStub):
        async def firmware_check(self):
            await asyncio.sleep(30)
            return FRESH

        async def download_config(self):
            raise UnreachableError("connect failed")

    app = make_app()
    app.state.ctx.opn = SlowCheckOpn()
    with TestClient(app) as client:
        response = client.post("/api/audit", json={})
        assert response.status_code == 502
        assert response.json()["detail"] == "UnreachableError"
        assert client.get("/api/audit").json() == []


# ---- FW_PENDING logic table ----

def _fw_findings(firmware):
    summary = build_summary(scrub_config(MIN_XML)[0], firmware)
    return [f for f in run_checks(summary) if f.id == "FW_PENDING-firmware"]


@pytest.mark.parametrize("firmware,pending", [
    ({"status": "none"}, False),
    ({"status": "ok"}, False),
    ({"status": "update"}, True),
    ({"status": "upgrade"}, True),
    ({"status": "none", "upgrade_packages": [{"name": "php"}]}, True),
    ({"status": "none", "new_packages": [{"name": "os-x"}]}, True),
    ({"status": "none", "upgrade_major_version": "27.1"}, True),
    ({"status": "none", "needs_reboot": "1"}, True),
    ({"status": "none", "needs_reboot": "0",
      "upgrade_packages": [], "new_packages": []}, False),
])
def test_fw_pending_logic_table(firmware, pending):
    assert bool(_fw_findings(firmware)) is pending


def test_fw_pending_detail_counts_and_last_check():
    findings = _fw_findings({
        "status": "update",
        "upgrade_packages": [{"name": "a"}, {"name": "b"}],
        "new_packages": [{"name": "c"}],
        "upgrade_major_version": "27.1",
        "needs_reboot": "1",
        "last_check": "Tue, 02 Dec 2026 10:00:00 +0000",
    })
    detail = findings[0].detail
    assert "2 update(s)" in detail and "1 new package(s)" in detail
    assert "27.1" in detail and "reboot" in detail
    assert "last checked Tue, 02 Dec 2026" in detail


# ---- payload/cache-key stability (excluded fields never reach dumps) ----

def test_new_summary_fields_excluded_from_payloads():
    summary = build_summary(scrub_config(MIN_XML)[0], FRESH)
    fw_dump = summary.firmware.model_dump()
    assert set(fw_dump) == {"status", "needs_reboot", "upgrade_count", "new_packages"}
    assert summary.firmware.last_check == FRESH["last_check"]  # still readable
    # identical payload with and without the new raw facts
    other = build_summary(scrub_config(MIN_XML)[0],
                          {k: v for k, v in FRESH.items() if k != "last_check"})
    assert build_audit_user(summary, []) == build_audit_user(other, [])
    assert set(ConfigSummary.model_validate(summary.model_dump()).model_dump()) == \
        set(summary.model_dump())


def test_alias_dump_unchanged():
    xml = (
        "<opnsense><OPNsense><Firewall><Alias><aliases>"
        '<alias uuid="u1"><name>AdminPorts</name><type>port</type>'
        "<content>22,443</content><enabled>1</enabled></alias>"
        "</aliases></Alias></Firewall></OPNsense></opnsense>"
    )
    summary = build_summary(scrub_config(xml)[0], None)
    alias = summary.aliases[0]
    assert alias.content == "22,443"
    assert "content" not in alias.model_dump()


# ---- settings plumbing ----

def test_firmware_check_timeout_setting(monkeypatch):
    monkeypatch.delenv("FIRMWARE_CHECK_TIMEOUT_SEC", raising=False)
    assert Settings().firmware_check_timeout_sec == 60
    monkeypatch.setenv("FIRMWARE_CHECK_TIMEOUT_SEC", "5")
    assert Settings().firmware_check_timeout_sec == 5