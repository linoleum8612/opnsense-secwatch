"""Report reorganisation — High/Medium/Low merged groups,
deduplication, no source labels, unlabeled fix steps, headline, coverage
hint, collapsed Settings analyzed / not analyzed sections."""

import asyncio
import json
import re
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app import configscan, db
from app.auditor import AuditService
from app.lemonade import LemonadeClient
from app.main import create_app
from app.ui import _audit_summary

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "config_scan.xml"

UUID1 = "aaaaaaaa-1111-4000-8000-000000000001"

FINDINGS = [
    {"id": f"ANY_ANY-{UUID1[:8]}", "severity": "critical",
     "title": "Any-to-any pass rule on WAN", "detail": "wide open",
     "rule_ref": UUID1, "fix_steps": ["Firewall → Rules → WAN: tighten."]},
    {"id": "WAN_MGMT-x", "severity": "high",
     "title": "Management port(s) [22] reachable from WAN", "detail": "exposed",
     "rule_ref": "x", "fix_steps": ["Firewall → Rules → WAN: restrict source."]},
    {"id": "SSH_ROOT-ssh", "severity": "medium",
     "title": "SSH permits direct root login", "detail": "root on",
     "rule_ref": "ssh", "fix_steps": ["System → Settings → Administration: off."]},
    {"id": "ALIAS_EMPTY-Spare", "severity": "low",
     "title": "Alias 'Spare' is empty", "detail": "empty",
     "rule_ref": "Spare", "fix_steps": ["Firewall → Aliases: fill it."]},
    {"id": "SESSION_TIMEOUT_LONG", "severity": "medium",
     "title": "Admin session timeout longer than 4 hours", "detail": "long",
     "rule_ref": "system/webgui/session_timeout",
     "fix_steps": ["System → Settings → Administration: 240."]},
]

HEADLINE_TOOLTIP = (
    'title="Highest severity among the findings and observations listed below"'
)
FORBIDDEN_LABELS = (
    "model-assisted", "Model-assisted", "advisory", "deterministic",
    "Deterministic", "Additional risks", "AI review", "AI #", "AI-identified",
)


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(**settings_kw):
        settings = make_settings(db_path=db_path, **settings_kw)
        return create_app(settings, start_background=False)

    return _make


def seed_audit(db_path, *, review=None, findings=None, firmware=None,
               flat=None, kind="full"):
    return asyncio.run(db.execute(
        "INSERT INTO audits (created_at, snapshot_json, findings_json, review_json,"
        " firmware_json, flat_json, kind) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (1.0, "{}", json.dumps(findings or []), json.dumps(review or {}),
         json.dumps(firmware) if firmware is not None else None,
         json.dumps(flat) if flat is not None else None, kind),
        db_path=db_path,
    ))


def group_headers(text: str) -> list[tuple[str, int]]:
    """(severity, count) of the merged section headers, in render order."""
    return [
        (m.group(1), int(m.group(2)))
        for m in re.finditer(
            r'border-\w+-300">(critical|high|medium|low)</span>\s*'
            r"<span>(\d+) finding\(s\)</span>",
            text,
        )
    ]


def details_tag_before(text: str, heading: str) -> str:
    idx = text.index(heading)
    return text[text.rindex("<details", 0, idx):idx]


def headline_risk_pill(text: str) -> str:
    match = re.search(
        r"Overall risk</span>\s*<span[^>]*>"
        r"(critical|high|medium|low|model unavailable)</span>",
        text,
    )
    assert match is not None, "Overall risk pill not found"
    return match.group(1)


def history_row_pill(history_html: str, audit_id: int) -> str:
    row_match = re.search(
        rf"<tr\b[^>]*>(?:(?!</tr>).)*?"
        rf'hx-get="/partials/audit/{audit_id}"(?:(?!</tr>).)*?</tr>',
        history_html,
        re.S,
    )
    assert row_match is not None, f"history row for audit {audit_id} not found"
    pill_match = re.search(
        r"rounded-full[^>]*>(critical|high|medium|low|model unavailable)</span>",
        row_match.group(0),
    )
    assert pill_match is not None, f"pill missing in history row for audit {audit_id}"
    return pill_match.group(1)


# ---- grouping / ordering ----

def test_groups_high_medium_low_critical_under_high(make_app, db_path):
    audit_id = seed_audit(db_path, findings=FINDINGS,
                          review={"overall_risk": "critical"})
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert group_headers(text) == [("high", 2), ("medium", 2), ("low", 1)]
        # critical row badge lives inside the High section, shown first
        assert ">critical</span>" in text
        assert text.index("Any-to-any pass rule on WAN") < \
            text.index("Management port(s) [22] reachable from WAN")
        # headline rendered plainly with tooltip
        assert "Overall risk" in text
        assert HEADLINE_TOOLTIP in text
        assert headline_risk_pill(text) == "critical"
        assert "Rules-based risk" not in text
        assert "Highest model observation:" not in text
        for label in FORBIDDEN_LABELS:
            assert label not in text, label


# ---- deduplication ----

def _obs(title, path, severity="high"):
    return {"title": title, "path": path, "severity": severity,
            "detail": "obs detail", "ui_path": "System → X"}


def test_observation_dedup_by_uuid_path(make_app, db_path):
    review = {"section_reviews": [{"section": "firewall_rules", "observations": [
        _obs("Model repeats the any-any rule",
             f"OPNsense/Firewall/Filter/rules/rule[{UUID1}]/source_net"),
    ]}]}
    audit_id = seed_audit(db_path, findings=FINDINGS, review=review)
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert "Model repeats the any-any rule" not in text
        assert group_headers(text) == [("high", 2), ("medium", 2), ("low", 1)]


@pytest.mark.parametrize("path", [
    "system/webgui/session_timeout",   # same config key
    "system/webgui",                   # shared key prefix (parent)
    "system/ssh/enabled",              # short ref 'ssh' as path segment
])
def test_observation_dedup_by_config_key(make_app, db_path, path):
    review = {"section_reviews": [{"section": "administration", "observations": [
        _obs("Duplicate key observation", path),
    ]}]}
    audit_id = seed_audit(db_path, findings=FINDINGS, review=review)
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert "Duplicate key observation" not in text


def test_observation_dedup_by_normalised_title(make_app, db_path):
    review = {"section_reviews": [{"section": "aliases", "observations": [
        _obs("ALIAS 'spare' IS EMPTY!!", "totally/other/path", "low"),
    ]}]}
    audit_id = seed_audit(db_path, findings=FINDINGS, review=review)
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert "ALIAS &#39;spare&#39; IS EMPTY!!" not in text
        assert group_headers(text) == [("high", 2), ("medium", 2), ("low", 1)]


def test_new_observation_merged_into_its_severity_group(make_app, db_path):
    review = {"section_reviews": [{"section": "services", "observations": [
        _obs("Resolver allows zone transfers", "OPNsense/unboundplus/advanced/x",
             "medium"),
    ]}]}
    audit_id = seed_audit(db_path, findings=FINDINGS, review=review)
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert "Resolver allows zone transfers" in text
        assert group_headers(text) == [("high", 2), ("medium", 3), ("low", 1)]
        assert "obs detail" in text and "System → X" in text
        # critical finding outranks the medium observation
        assert headline_risk_pill(text) == "critical"
        for label in FORBIDDEN_LABELS:
            assert label not in text, label


# ---- additional risks: stored, never rendered ----

def test_additional_risks_stored_but_not_rendered(make_app, db_path):
    review = {"additional_risks": [
        {"title": "SENTINEL-EXTRA-RISK", "rule_ref": "nat",
         "detail": "d", "ui_path": "u"},
    ]}
    audit_id = seed_audit(db_path, findings=FINDINGS, review=review)
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert "SENTINEL-EXTRA-RISK" not in text
        stored = client.get(f"/api/audit/{audit_id}").json()
        assert stored["review_json"]["additional_risks"][0]["title"] == \
            "SENTINEL-EXTRA-RISK"


# ---- fix steps without labels ----

def test_fix_steps_model_source_and_fallback(make_app, db_path):
    review = {"prioritized_fixes": [
        {"finding_id": "WAN_MGMT-x", "priority": 1,
         "ui_path": "Firewall → Rules → WAN",
         "steps": ["MODEL-STEP: restrict the source"],
         "risk_if_ignored": "MODEL-RISK: brute force"},
    ]}
    audit_id = seed_audit(db_path, findings=FINDINGS, review=review)
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert "MODEL-STEP: restrict the source" in text
        assert "MODEL-RISK: brute force" in text
        # the review's steps REPLACE the finding's own for that row
        assert "Firewall → Rules → WAN: restrict source." not in text
        # finding without a review entry falls back to its own steps,
        # risk-if-ignored falls back to its title
        assert "System → Settings → Administration: off." in text
        assert "If ignored:</span> SSH permits direct root login" in text
        assert "Fix steps" in text
        for label in FORBIDDEN_LABELS:
            assert label not in text, label


# ---- coverage hint ----

def test_coverage_hint_only_when_not_reviewed(make_app, db_path):
    coverage = {"read": 100, "reviewed": 80, "not_reviewed": 20,
                "by_section": {}, "truncated": False}
    capped = seed_audit(db_path, findings=[], review={"coverage": coverage})
    full = seed_audit(db_path, findings=[], review={"coverage": {
        **coverage, "reviewed": 100, "not_reviewed": 0}})
    legacy = seed_audit(db_path, findings=[], review={})
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{capped}").text
        assert "20 settings not analyzed (size cap)." in text
        assert "raise AUDIT_SECTION_MAX_ENTRIES in .env (default 120)" in text
        assert "docs/CONFIGURATION.md" in text
        for other in (full, legacy):
            text = client.get(f"/partials/audit/{other}").text
            assert "settings not analyzed (size cap)" not in text
            assert "AUDIT_SECTION_MAX_ENTRIES" not in text


# ---- collapsed inventories at the bottom ----

def test_collapsed_sections_closed_by_default(make_app, db_path):
    flat = {"system/webgui/protocol": "https", "nat/outbound/mode": "advanced"}
    audit_id = seed_audit(db_path, findings=[], flat=flat, review={
        "not_analyzed": {"paths": ["system/tune0", "nat/rule1"], "more": 0},
    })
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        for heading in ("Settings analyzed", "Settings not analyzed"):
            assert heading in text
            assert " open" not in details_tag_before(text, heading)
        assert "Settings read" not in text
        assert text.index("Settings analyzed") > text.index("Overall risk")
        # not-analyzed paths grouped by section, values NOT included
        assert "system/tune0" in text and "nat/rule1" in text


def test_not_analyzed_legacy_shows_not_recorded(make_app, db_path):
    audit_id = seed_audit(db_path, findings=[], flat={}, review={})
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert "Settings not analyzed" in text
        assert "not recorded" in text


def test_not_analyzed_absent_for_change_audits(make_app, db_path):
    audit_id = seed_audit(db_path, findings=[], flat={}, review={}, kind="change")
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert "Settings not analyzed" not in text


# ---- not-analyzed storage from a real (mock-mode) audit ----

def no_network(request):
    raise AssertionError(f"unexpected network call: {request.method}")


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


async def test_audit_stores_not_analyzed_paths(make_service, db_path):
    service = make_service(audit_section_max_entries=2)
    xml = FIXTURE.read_text(encoding="utf-8")
    audit_id = await service.run_audit(xml)
    audit = await service.get_audit(audit_id)
    info = audit["review_json"]["not_analyzed"]
    flat = audit["flat_json"]
    assert info["paths"] and info["more"] == 0
    assert set(info["paths"]) <= set(flat)
    # every stored path was NOT among the capped per-section selections
    for section in configscan.section_inventory(flat):
        sent, _total = configscan.section_settings_for_review(flat, section, 2)
        assert not ({e["path"] for e in sent} & set(info["paths"]))
    # change audits review only changes → no not-analyzed inventory
    second = await service.run_audit(xml, mode="change")
    review = (await service.get_audit(second))["review_json"]
    assert "not_analyzed" not in review


async def test_not_analyzed_storage_capped_at_500(make_service):
    service = make_service(audit_section_max_entries=10)
    flat = {f"system/tune{i}": "1" for i in range(620)}
    result = await service._review_sections(flat, frozenset())
    info = result["not_analyzed"]
    assert len(info["paths"]) == 500
    assert info["more"] == 110


async def test_run_audit_progress_stages_and_default_none(make_service):
    service = make_service(llm_mode="mock")
    xml = FIXTURE.read_text(encoding="utf-8")
    # Default progress=None works identically without callbacks.
    first_id = await service.run_audit(xml)
    assert first_id > 0

    stages: list[str] = []
    second_id = await service.run_audit(xml, progress=stages.append)
    assert second_id > first_id
    assert stages[0] == "Running deterministic checks…"
    assert stages[1] == "Reviewing configuration…"
    section_stages = stages[2:]
    assert len(section_stages) >= 1
    total = len(section_stages)
    assert section_stages == [
        f"Reviewing section {idx} of {total}…" for idx in range(1, total + 1)
    ]


# ---- firmware line in the report ----

@pytest.mark.parametrize("firmware,expected", [
    ({"status": "none"}, "Firmware: up to date"),
    ({"status": "update", "upgrade_packages": [{"name": "a"}, {"name": "b"}],
      "new_packages": [{"name": "c"}]}, "Firmware: 3 updates pending"),
    ({"status": "none", "needs_reboot": "1"}, "Firmware: reboot required"),
    (None, "Firmware: status unknown"),
])
def test_firmware_line_plain(make_app, db_path, firmware, expected):
    audit_id = seed_audit(db_path, findings=[], firmware=firmware)
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert expected in text


def test_firmware_line_checked_time_and_fallback_note(make_app, db_path):
    review = {"firmware_check": {"checked_now": False,
                                 "reason": "the firewall refused the update check"}}
    audit_id = seed_audit(
        db_path, findings=[], review=review,
        firmware={"status": "none", "last_check": "Tue, 02 Dec 2026 10:00:00"},
    )
    with TestClient(make_app()) as client:
        text = client.get(f"/partials/audit/{audit_id}").text
        assert "Firmware: up to date (checked Tue, 02 Dec 2026 10:00:00)" in text
        assert "the firewall refused the update check" in text


# ---- overall risk label: max of rules + displayed observations ----

def test_overall_risk_combines_stored_risk_and_displayed_observations(
    make_app, db_path
):
    higher_id = seed_audit(
        db_path, findings=[],
        review={
            "overall_risk": "low",
            "section_reviews": [{"section": "services", "observations": [
                _obs("Exposed admin UI", "OPNsense/webgui/x", "high"),
            ]}],
        },
    )
    equal_id = seed_audit(
        db_path, findings=[],
        review={
            "overall_risk": "high",
            "section_reviews": [{"section": "services", "observations": [
                _obs("Exposed admin UI", "OPNsense/webgui/x", "high"),
            ]}],
        },
    )
    critical_id = seed_audit(
        db_path, findings=[],
        review={
            "overall_risk": "critical",
            "section_reviews": [{"section": "services", "observations": [
                _obs("Exposed admin UI", "OPNsense/webgui/x", "high"),
            ]}],
        },
    )
    dedup_id = seed_audit(
        db_path,
        findings=[{
            "id": "F1", "severity": "low", "title": "Exposed admin UI",
            "detail": "d", "rule_ref": "x",
        }],
        review={
            "overall_risk": "low",
            "section_reviews": [{"section": "services", "observations": [
                _obs("Exposed admin UI", "totally/other/path", "high"),
            ]}],
        },
    )
    with TestClient(make_app()) as client:
        higher = client.get(f"/partials/audit/{higher_id}").text
        assert "Overall risk" in higher
        assert HEADLINE_TOOLTIP in higher
        assert headline_risk_pill(higher) == "high"
        assert "Rules-based risk" not in higher
        assert "Highest model observation" not in higher
        assert client.get(f"/api/audit/{higher_id}").json()["review_json"]["overall_risk"] == "low"
        history = client.get("/partials/audit/history").text
        assert history_row_pill(history, higher_id) == "high"

        equal = client.get(f"/partials/audit/{equal_id}").text
        assert headline_risk_pill(equal) == "high"
        assert "Highest model observation" not in equal

        critical = client.get(f"/partials/audit/{critical_id}").text
        assert headline_risk_pill(critical) == "critical"

        dedup = client.get(f"/partials/audit/{dedup_id}").text
        assert headline_risk_pill(dedup) == "low"


def test_history_overall_risk_agrees_with_detail_page(make_app, db_path):
    cases = [
        (
            "high",
            seed_audit(
                db_path, findings=[],
                review={
                    "overall_risk": "low",
                    "section_reviews": [{"section": "services", "observations": [
                        _obs("Exposed admin UI", "OPNsense/webgui/x", "high"),
                    ]}],
                },
            ),
            "high",
        ),
        (
            "medium",
            seed_audit(
                db_path,
                findings=[{
                    "id": "F2", "severity": "medium", "title": "Medium rule",
                    "detail": "d", "rule_ref": "r",
                }],
                review={},
            ),
            "medium",
        ),
        (
            "medium",
            seed_audit(db_path, findings=[], review={"overall_risk": "medium"}),
            "medium",
        ),
        (
            "high",
            seed_audit(
                db_path, findings=[], kind="change",
                review={
                    "overall_risk": "low",
                    "section_reviews": [{"section": "services", "observations": [
                        _obs("Risky change", "OPNsense/unbound/x", "high"),
                    ]}],
                },
            ),
            "high",
        ),
        (
            "low",
            seed_audit(
                db_path, findings=[],
                review={
                    "overall_risk": "low",
                    "section_reviews": [{"section": "services", "observations": [
                        _obs("Same obs title", "OPNsense/a/x", "low"),
                        _obs("Same obs title!", "OPNsense/b/y", "high"),
                    ]}],
                },
            ),
            "low",
        ),
        (
            "model unavailable",
            seed_audit(db_path, findings=[], review={}),
            None,
        ),
    ]
    with TestClient(make_app()) as client:
        history = client.get("/partials/audit/history").text
        for expected_pill, audit_id, expected_summary in cases:
            detail = client.get(f"/partials/audit/{audit_id}").text
            assert headline_risk_pill(detail) == expected_pill
            assert history_row_pill(history, audit_id) == expected_pill
            audit_json = client.get(f"/api/audit/{audit_id}").json()
            assert _audit_summary(audit_json)["overall_risk"] == expected_summary