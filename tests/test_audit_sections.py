"""Per-section model review + validation, deterministic
headline, coverage, change audits (mode param, baseline gate, buttons).
Hermetic/offline: mock mode or a stubbed chat_json under LLM_MODE=live."""

import asyncio
import json
import re
import sqlite3
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app import configscan, db
from app.auditor import AuditService, NoBaselineError, scrub_config
from app.lemonade import (
    ChatResult,
    LemonadeClient,
    LemonadeError,
    LLMBudgetExceeded,
    MockRegistry,
)
from app.main import create_app
from app.prompts import (
    AUDIT_REVIEW_SYSTEM,
    AUDIT_SECTION_SYSTEM,
    AuditReview,
    SectionReview,
)

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "config_scan.xml"


def variant_xml() -> str:
    """The three lab-style risky edits + one arbitrary service setting."""
    return (
        FIXTURE.read_text(encoding="utf-8")
        .replace("<session_timeout>240</session_timeout>",
                 "<session_timeout>720</session_timeout>")
        .replace("<disablehttpredirect>0</disablehttpredirect>",
                 "<disablehttpredirect>1</disablehttpredirect>")
        .replace("ops@lab.example", "noc@lab.example")
    )


@pytest.fixture
def scan_xml():
    return FIXTURE.read_text(encoding="utf-8")


def no_network(request):
    raise AssertionError(f"unexpected network call: {request.method} {request.url}")


@pytest.fixture
def make_service(make_settings, db_path, tmp_path):
    def _make(**settings_kw):
        settings = make_settings(db_path=db_path, **settings_kw)
        lem = LemonadeClient(
            settings, db_path,
            http=httpx.AsyncClient(transport=httpx.MockTransport(no_network)),
        )
        return AuditService(settings, db_path, lem)

    return _make


def review_payload(**kw):
    base = {"overall_risk": "high", "narrative": "n", "prioritized_fixes": [],
            "additional_risks": []}
    base.update(kw)
    return base


def stub_sections(service, *, section_response=None, fail=None):
    """Replace chat_json with a recorder (live mode with stubbed transport: no network, no mocks).

    ``section_response(payload) -> SectionReview dict``;
    ``fail(section) -> exception | None``."""
    calls = []

    async def stub(alias, system, user, schema, **kw):
        if system == AUDIT_SECTION_SYSTEM:
            payload = json.loads(user)
            calls.append(payload)
            exc = fail(payload["section"]) if fail else None
            if exc is not None:
                raise exc
            response = (section_response(payload) if section_response
                        else {"observations": []})
            return ChatResult(parsed=SectionReview.model_validate(response),
                              raw_content="{}")
        assert system == AUDIT_REVIEW_SYSTEM
        return ChatResult(parsed=AuditReview.model_validate(review_payload()),
                          raw_content="{}")

    service.lem.chat_json = stub
    return calls


# ---- headline from deterministic findings only ----

async def test_headline_ignores_model_risk_and_mock_sections(make_service, scan_xml):
    service = make_service()
    MockRegistry.register("opnsense-deep", review_payload(overall_risk="critical"))
    audit_id = await service.run_audit(scan_xml)
    audit = await service.get_audit(audit_id)
    review = audit["review_json"]
    assert review["overall_risk"] == "low"            # deterministic: lows only
    assert review["model_overall_risk"] == "critical"  # advisory, not headline
    assert audit["kind"] == "full"
    flat = audit["flat_json"]
    assert flat["system/webgui/session_timeout"] == "240"
    # mock mode: no observations, a note per section, coverage counts
    assert all(s["observations"] == [] for s in review["section_reviews"])
    assert any("mock" in note for note in review["section_notes"])
    coverage = review["coverage"]
    assert coverage["read"] == len(flat)
    assert coverage["reviewed"] == 0
    assert coverage["not_reviewed"] == coverage["read"]
    assert sum(v["read"] for v in coverage["by_section"].values()) == len(flat)


async def test_audit_succeeds_with_no_mock_responses(make_service, scan_xml):
    service = make_service()  # LLMMockMiss everywhere
    audit_id = await service.run_audit(scan_xml)
    audit = await service.get_audit(audit_id)
    assert audit["review_json"]["error"] == "LLMMockMiss"
    assert audit["review_json"]["overall_risk"] == "low"
    assert audit["findings_json"]           # disabled-rule lows survive
    assert audit["review_json"]["coverage"]["read"] > 0


# ---- per-section calls, validation, caps, failures ----

async def test_section_calls_caps_and_validation(make_service, scan_xml):
    service = make_service(llm_mode="live", audit_section_max_entries=8)
    admin_path = "system/webgui/session_timeout"

    def respond(payload):
        if payload["section"] != "administration":
            return {"observations": []}
        supplied = {e["path"] for e in payload["settings"]}
        assert admin_path in supplied  # highest-signal entries first
        obs = [
            {"title": "real", "path": admin_path, "severity": "high",
             "detail": "d", "ui_path": "System → Settings → Administration"},
            {"title": "invented", "path": "system/webgui/made_up",
             "severity": "high", "detail": "d", "ui_path": "u"},
            {"title": "off-enum", "path": admin_path, "severity": "extreme",
             "detail": "d", "ui_path": "u"},
        ]
        obs += [{"title": f"o{i}", "path": admin_path, "severity": "medium",
                 "detail": "T" * 900, "ui_path": "u"} for i in range(10)]
        assert admin_path in supplied
        return {"observations": obs}

    calls = stub_sections(service, section_response=respond)
    audit_id = await service.run_audit(scan_xml)
    review = (await service.get_audit(audit_id))["review_json"]
    # one call per non-empty section, entries capped at 8
    assert len(calls) == len(configscan.section_inventory(
        configscan.flatten(scrub_config(scan_xml)[0])))
    assert all(len(c["settings"]) <= 8 for c in calls)
    assert any("size cap" in n for n in review["section_notes"])
    # users_groups carries names/privileges only
    users_call = next(c for c in calls if c["section"] == "users_groups")
    for entry in users_call["settings"]:
        assert entry["path"].rsplit("/", 1)[-1] in configscan.USERS_ALLOWED_LEAVES
    admin = next(s for s in review["section_reviews"] if s["section"] == "administration")
    # unknown path dropped, off-enum clamped, cap 8, text capped
    assert len(admin["observations"]) == 8
    assert {o["title"] for o in admin["observations"]} != {"invented"}
    assert all(o["path"] == admin_path for o in admin["observations"])
    severities = [o["severity"] for o in admin["observations"]]
    assert severities[0] == "high" and severities[1] == "low"
    assert all(len(o["detail"]) <= 500 for o in admin["observations"])
    # coverage: reviewed = entries actually sent to successful section calls
    coverage = review["coverage"]
    assert coverage["reviewed"] == sum(len(c["settings"]) for c in calls)
    assert coverage["not_reviewed"] == coverage["read"] - coverage["reviewed"]


async def test_disabled_item_observation_forced_low(make_service, scan_xml):
    service = make_service(llm_mode="live", audit_section_max_entries=500)
    disabled_path = ("OPNsense/Firewall/Filter/rules/rule"
                     "[b2c3d4e5-0000-4000-8000-000000000002]/source_net")

    def respond(payload):
        if payload["section"] == "firewall_rules" and disabled_path in {
            e["path"] for e in payload["settings"]
        }:
            return {"observations": [{"title": "t", "path": disabled_path,
                                      "severity": "high", "detail": "d",
                                      "ui_path": "u"}]}
        return {"observations": []}

    stub_sections(service, section_response=respond)
    audit_id = await service.run_audit(scan_xml)
    review = (await service.get_audit(audit_id))["review_json"]
    fw = next(s for s in review["section_reviews"] if s["section"] == "firewall_rules")
    assert fw["observations"][0]["severity"] == "low"


async def test_section_failure_and_budget_yield_notes_not_failure(make_service, scan_xml):
    service = make_service(llm_mode="live")

    def fail(section):
        if section == "administration":
            return LemonadeError("boom")
        if section == "interfaces":
            return LLMBudgetExceeded("cap")
        return None

    stub_sections(service, fail=fail)
    audit_id = await service.run_audit(scan_xml)
    review = (await service.get_audit(audit_id))["review_json"]
    notes = " ".join(review["section_notes"])
    assert "Model review of section 'administration' unavailable: the model call failed." in notes
    assert "Model review of section 'interfaces' unavailable: LLM budget reached." in notes
    failed = {s["section"]: s for s in review["section_reviews"]}
    assert failed["administration"]["observations"] == []
    assert failed["interfaces"]["observations"] == []
    assert review["overall_risk"] == "low"  # audit still succeeds


# ---- change audit ----

async def test_change_requires_baseline(make_service, scan_xml, db_path):
    service = make_service()
    with pytest.raises(NoBaselineError):
        await service.run_audit(scan_xml, mode="change")
    # a legacy audit without a flat snapshot is "no baseline" too
    await db.execute(
        "INSERT INTO audits (created_at, snapshot_json) VALUES (1.0, '{}')",
        db_path=db_path,
    )
    with pytest.raises(NoBaselineError):
        await service.run_audit(scan_xml, mode="change")


async def test_change_audit_flow_and_new_baseline(make_service, scan_xml):
    service = make_service()
    first = await service.run_audit(scan_xml, label="base")
    second = await service.run_audit(variant_xml(), mode="change")
    audit = await service.get_audit(second)
    assert audit["kind"] == "change"
    assert audit["diff_from_id"] == first
    review = audit["review_json"]
    changed = {e["path"] for e in review["flat_changes"]["changed"]}
    assert "system/webgui/session_timeout" in changed
    assert "system/webgui/disablehttpredirect" in changed
    assert "OPNsense/monit/alert[al-1]/recipient" in changed
    introduced = {f["id"] for f in review["findings_diff"]["added"]}
    assert {"SESSION_TIMEOUT_LONG", "HTTP_REDIRECT_OFF"} <= introduced
    assert review["overall_risk"] == "medium"  # deterministic, from the edits
    # existing structured diff + narration kept (unchanged builders)
    assert "diff" in review
    assert audit["diff_text"]
    # the change audit stored its own flat snapshot → it is the next baseline
    third = await service.run_audit(variant_xml(), mode="change")
    third_review = (await service.get_audit(third))["review_json"]
    assert configscan.flat_diff_is_empty(third_review["flat_changes"])
    assert (await service.get_audit(third))["diff_from_id"] == second


async def test_change_one_call_per_changed_section(make_service, scan_xml):
    service = make_service(llm_mode="live")
    calls = stub_sections(service)
    await service.run_audit(scan_xml)
    calls.clear()
    await service.run_audit(variant_xml(), mode="change")
    sections = [c["section"] for c in calls]
    assert sorted(sections) == ["administration", "services"]
    for call in calls:
        assert call["settings"] == []
        assert call["changes"]
        assert all(set(c) == {"path", "old", "new"} for c in call["changes"])


async def test_change_section_cap_six(make_service, scan_xml):
    service = make_service(llm_mode="live")
    calls = stub_sections(service)
    flat = configscan.flatten(scrub_config(scan_xml)[0])
    fabricated = {"added": [], "removed": [], "changed": [
        {"path": f"s{i}/setting", "old": "0", "new": "1", "section": section}
        for i, section in enumerate([
            "administration", "interfaces", "firewall_rules", "aliases",
            "nat", "services", "users_groups", "vpn",
        ])
    ]}
    result = await service._review_sections(
        flat, configscan.disabled_prefixes(flat), changes=fabricated
    )
    assert len(calls) == 6
    assert any("cap 6" in n for n in result["section_notes"])


# ---- routes: mode param, 409, backward compatibility ----

@pytest.fixture
def make_app(make_settings, db_path):
    def _make(**settings_kw):
        settings = make_settings(db_path=db_path, **settings_kw)
        return create_app(settings, start_background=False)

    return _make


class _OpnStub:
    def __init__(self, xml: str):
        self._xml = xml

    async def download_config(self):
        return self._xml

    async def firmware_check(self):
        return {"status": "none"}

    async def firmware_status(self):
        return {"status": "none"}

    async def aclose(self):
        pass


def test_api_audit_mode_and_baseline_409(make_app, scan_xml):
    app = make_app()
    app.state.ctx.opn = _OpnStub(scan_xml)
    with TestClient(app) as client:
        response = client.post("/api/audit", json={"mode": "change"})
        assert response.status_code == 409
        assert response.json()["detail"] == "no baseline: run a full audit first"
        assert client.post("/api/audit", json={}).status_code == 200  # default full
        app.state.ctx.opn = _OpnStub(variant_xml())
        changed = client.post("/api/audit", json={"mode": "change"})
        assert changed.status_code == 200
        audit_id = changed.json()["audit_id"]
        audit = client.get(f"/api/audit/{audit_id}").json()
        assert audit["kind"] == "change"
        assert audit["flat_json"]
        assert audit["review_json"]["flat_changes"]["changed"] or \
            audit["review_json"]["flat_changes"]["added"]
        rows = client.get("/api/audit").json()
        assert [r["kind"] for r in rows] == ["change", "full"]
        assert "flat_json" not in rows[0] and rows[0]["has_flat"] == 1
        assert client.post("/api/audit", json={"mode": "weird"}).status_code == 422


def _poll_audit_status(client, *, timeout: float = 5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get("/partials/audit/status")
        assert response.status_code == 200
        if 'id="audit-status"' not in response.text:
            return response
        time.sleep(0.02)
    raise AssertionError("audit did not finish in time")


def test_partials_buttons_disabled_state(make_app, scan_xml):
    app = make_app()
    app.state.ctx.opn = _OpnStub(scan_xml)
    with TestClient(app) as client:
        page = client.get("/audit").text
        assert "Run full audit" in page and "Run change audit" in page
        assert 'disabled title="no baseline: run a full audit first"' in page
        start = client.post("/partials/audit/run")
        assert start.status_code == 200
        assert 'id="audit-status"' in start.text
        response = _poll_audit_status(client)
        # OOB run-area refresh enables the change button once a baseline exists
        assert 'hx-swap-oob="true"' in response.text
        assert 'disabled title="no baseline' not in response.text
        enabled = client.get("/audit").text
        assert 'disabled title="no baseline' not in enabled
        # mode form field drives a change audit; kind shows in history
        app.state.ctx.opn = _OpnStub(variant_xml())
        assert client.post(
            "/partials/audit/run", data={"mode": "change"}
        ).status_code == 200
        changed = _poll_audit_status(client)
        assert "change audit" in changed.text
        history = client.get("/partials/audit/history").text
        assert ">change</td>" in history and ">full</td>" in history


def test_partials_change_no_baseline_and_invalid_mode(make_app):
    with TestClient(make_app()) as client:
        assert client.post("/partials/audit/run", data={"mode": "change"}).status_code == 200
        response = _poll_audit_status(client)
        assert "no baseline: run a full audit first" in response.text
        invalid = client.post("/partials/audit/run", data={"mode": "weird"})
        assert invalid.status_code == 200
        assert "Invalid audit mode" in invalid.text


def test_change_post_same_origin_still_enforced(make_app):
    with TestClient(make_app()) as client:
        response = client.post(
            "/partials/audit/run", data={"mode": "change"},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert response.status_code == 403


def test_dashboard_card_button_is_run_full_audit(make_app):
    with TestClient(make_app()) as client:
        card = client.get("/partials/dashboard/audit").text
        assert "Run full audit" in card
        assert 'hx-vals=\'{"mode": "full"}\'' in card


# ---- result markup: badge, coverage, inventory, changes, mobile ----

def _seed_audit(db_path, *, kind="full", review=None, flat=None, findings=None):
    return asyncio.run(db.execute(
        "INSERT INTO audits (created_at, snapshot_json, findings_json, review_json,"
        " flat_json, kind) VALUES (?, ?, ?, ?, ?, ?)",
        (1.0, "{}", json.dumps(findings or []),
         json.dumps(review or {}), json.dumps(flat) if flat is not None else None,
         kind),
        db_path=db_path,
    ))


def test_result_markup_badge_coverage_inventory_mobile(make_app, db_path):
    flat = {f"system/tune{i}": "v" for i in range(45)}
    flat["system/webgui/protocol"] = "https"
    review = {
        "overall_risk": "low",
        "section_reviews": [{"section": "administration", "observations": [
            {"title": "Long timeout", "path": "system/webgui/protocol",
             "severity": "high", "detail": "detail", "ui_path": "System → X"},
        ]}],
        "section_notes": ["Model review of section 'nat' skipped (mock mode)."],
        "coverage": {"read": 46, "reviewed": 10, "not_reviewed": 36,
                     "by_section": {}, "truncated": True},
    }
    audit_id = _seed_audit(db_path, review=review, flat=flat)
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        # The observation is merged into the High section, unlabeled
        assert "Long timeout" in text
        assert "1 finding(s)" in text
        assert "model-assisted" not in text
        assert "Model-assisted" not in text
        # displayed header reflects the high observation; stored value is unchanged
        assert "Overall risk" in text
        assert re.search(r"Overall risk</span>\s*<span[^>]*>high</span>", text)
        assert "Rules-based risk" not in text
        assert "Highest model observation" not in text
        assert client.get(f"/api/audit/{audit_id}").json()["review_json"]["overall_risk"] == "low"
        assert "36 settings not analyzed (size cap)." in text
        assert "AUDIT_SECTION_MAX_ENTRIES" in text
        assert "storage cap" in text                  # truncation note
        assert "Settings analyzed" in text
        assert "Settings not analyzed" in text
        assert "not recorded" in text                 # legacy: no stored paths
        assert "+6 more" in text                      # inventory display cap
        assert "flex-col sm:flex-row" in text         # mobile stacking


def test_result_markup_change_sections(make_app, db_path):
    review = {
        "overall_risk": "medium",
        "flat_changes": {"added": [], "removed": [], "changed": [
            {"path": "system/webgui/session_timeout", "old": "240", "new": "720",
             "section": "administration"},
        ]},
        "findings_diff": {
            "added": [{"id": "SESSION_TIMEOUT_LONG", "severity": "medium",
                       "title": "Admin session timeout longer than 4 hours"}],
            "resolved": [{"id": "X", "severity": "low", "title": "Old issue"}],
        },
    }
    audit_id = _seed_audit(db_path, kind="change", review=review, flat={})
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert "Changes since the baseline (by section)" in text
        assert "system/webgui/session_timeout" in text
        assert "240 → 720" in text
        assert "introduced: Admin session timeout" in text
        assert "resolved: Old issue" in text
        assert "change audit" in text


def test_no_demo_text_on_audit_surfaces(make_app):
    with TestClient(make_app()) as client:
        for path in ("/audit", "/partials/dashboard/audit"):
            assert "demo" not in client.get(path).text.lower()


# ---- additive migration on a legacy audits table ----

def test_legacy_db_migration_adds_flat_and_kind(tmp_path):
    path = str(tmp_path / "legacy.db")
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE audits (id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " created_at REAL NOT NULL DEFAULT (unixepoch()), snapshot_json TEXT,"
        " findings_json TEXT, review_json TEXT, firmware_json TEXT,"
        " diff_from_id INTEGER, diff_text TEXT)"
    )
    conn.execute("INSERT INTO audits (created_at, snapshot_json) VALUES (1.0, '{}')")
    conn.commit()
    conn.close()
    db.init_db(path)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    row = dict(conn.execute("SELECT * FROM audits").fetchone())
    conn.close()
    assert row["flat_json"] is None
    assert row["kind"] == "full"