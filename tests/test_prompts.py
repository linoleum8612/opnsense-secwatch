"""System prompts, schema validation, deterministic payloads."""

import json
from datetime import datetime

import pytest
from pydantic import ValidationError

from app.condenser import Condenser, RollingBaseline, gatekeeper
from app.prompts import (
    AUDIT_DIFF_SYSTEM,
    AUDIT_REVIEW_SYSTEM,
    AUDIT_SECTION_SYSTEM,
    STAGE2A_SYSTEM,
    STAGE2B_SYSTEM,
    AuditDiffNarration,
    AuditReview,
    DeepAnalysis,
    FastVerdict,
    build_audit_user,
    build_deep_user,
    build_diff_user,
    build_fast_user,
)

VALID_FAST = {
    "severity": "high",
    "category": "port_scan",
    "confidence": 0.9,
    "escalate_to_deep": True,
    "title": "LAN port scan",
    "summary": "192.168.1.50 scanned 20 ports on 10.10.50.10",
}

VALID_DEEP = {
    "root_cause": "Compromised LAN host performing reconnaissance",
    "attack_stage": "recon",
    "affected_assets": ["192.168.1.50", "10.10.50.10"],
    "evidence": ["20 unique destination ports in 60 s"],
    "risk": "Precursor to lateral movement",
    "manual_remediation": [
        {"step": 1, "where": "Firewall → Rules → LAN", "action": "Add a block rule for the host"}
    ],
    "false_positive_likelihood": "low",
}


# ---- system prompts ----

def test_stage2a_system_defines_schema_and_policy():
    for phrase in (
        "network security triage engine",
        "recon_noise",
        "escalate_to_deep",
        "Never invent hosts, IPs or ports",
        '"severity":"benign|low|medium|high|critical"',
    ):
        assert phrase in STAGE2A_SYSTEM


@pytest.mark.parametrize(
    "constant,keys",
    [
        (AUDIT_REVIEW_SYSTEM,
         ("overall_risk", "prioritized_fixes", "additional_risks", "finding_id")),
        (AUDIT_DIFF_SYSTEM, ("summary", "security_impact", "notable_changes")),
        (AUDIT_SECTION_SYSTEM, ("observations", "title", "path", "severity", "ui_path")),
    ],
)
def test_audit_system_prompts_define_output_keys(constant, keys):
    for key in keys:
        assert f'"{key}"' in constant
    assert "no prose" in constant


def test_stage2b_system_key_phrases():
    for phrase in (
        "senior incident responder",
        "read-only advisor",
        "manual UI instructions only",
        "Firewall → Rules → LAN",
        "Never claim an action was taken",
        "root_cause",
        "manual_remediation",
        "false_positive_likelihood",
    ):
        assert phrase in STAGE2B_SYSTEM


# ---- schemas ----

def test_fast_verdict_accepts_valid():
    verdict = FastVerdict.model_validate(VALID_FAST)
    assert verdict.severity == "high" and verdict.escalate_to_deep is True


def test_fast_verdict_off_enum_category_coerced_to_other():
    """Live finding: models invent categories (e.g. 'lan_scan'); keep the verdict."""
    verdict = FastVerdict.model_validate({**VALID_FAST, "category": "lan_scan"})
    assert verdict.category == "other"


@pytest.mark.parametrize(
    "override",
    [
        {"severity": "severe"},
        {"severity": "unknown"},
        {"confidence": 1.5},
        {"confidence": -0.1},
    ],
)
def test_fast_verdict_rejects_invalid(override):
    with pytest.raises(ValidationError):
        FastVerdict.model_validate({**VALID_FAST, **override})


def test_fast_verdict_truncates_instead_of_failing():
    verdict = FastVerdict.model_validate(
        {**VALID_FAST, "title": "T" * 200, "summary": "S" * 1000}
    )
    assert len(verdict.title) == 80
    assert len(verdict.summary) == 400


def test_deep_analysis_accepts_valid():
    deep = DeepAnalysis.model_validate(VALID_DEEP)
    assert deep.manual_remediation[0].where == "Firewall → Rules → LAN"
    assert deep.attack_stage == "recon"


@pytest.mark.parametrize(
    "override",
    [{"attack_stage": "pwned"}, {"false_positive_likelihood": "certain"}],
)
def test_deep_analysis_rejects_invalid(override):
    with pytest.raises(ValidationError):
        DeepAnalysis.model_validate({**VALID_DEEP, **override})


# ---- payload builders ----

def _candidate(make_settings, zone_map, make_event, src="192.168.1.50"):
    settings = make_settings()
    condenser = Condenser(settings, zone_map)
    condenser.ingest([
        make_event(src=src, dst="10.10.50.10", proto="tcp", dport=1000 + i)
        for i in range(20)
    ])
    baseline = RollingBaseline(30, 10)
    digest = condenser.close_window(
        datetime(2026, 12, 1, 9, 0), datetime(2026, 12, 1, 9, 1), baseline, "window"
    )
    return gatekeeper(digest, settings, zone_map, baseline)[0]


def test_fast_payload_deterministic_and_sorted(make_settings, zone_map, make_event):
    candidate = _candidate(make_settings, zone_map, make_event)
    context = {"topology": zone_map.topology, "known_hosts": zone_map.hosts}
    first = build_fast_user(candidate, context)
    second = build_fast_user(candidate, context)
    assert first == second
    assert first == json.dumps(json.loads(first), sort_keys=True)
    payload = json.loads(first)
    assert payload["target_actor"] == {
        "src": candidate.src, "zone": "LAN",
        "flags": candidate.flags, "count": candidate.count,
    }
    assert payload["totals"]["block"] == 20  # window totals present
    assert payload["context"]["topology"] == {"wan_if": "em0", "lan_ifs": ["em1"]}
    assert payload["window"]["start"] == "2026-12-01T09:00:00"


def test_fast_payload_distinct_per_actor(make_settings, zone_map, make_event):
    a = _candidate(make_settings, zone_map, make_event, src="192.168.1.50")
    b = _candidate(make_settings, zone_map, make_event, src="192.168.1.51")
    context = {"topology": zone_map.topology, "known_hosts": {}}
    user_a = build_fast_user(a, context)
    user_b = build_fast_user(b, context)
    assert user_a != user_b  # two actors never share a prompt payload


def test_deep_payload_caps_samples_and_history(make_settings, zone_map, make_event):
    candidate = _candidate(make_settings, zone_map, make_event)
    incident = {"id": 1, "src_ip": candidate.src, "severity": "high"}
    fast = FastVerdict.model_validate(VALID_FAST)
    history = [{"id": i, "severity": "low"} for i in range(20)]
    user = build_deep_user(
        incident, candidate.digest, fast,
        samples=[f"line{i}" for i in range(10)],
        history=history, context={},
    )
    payload = json.loads(user)
    assert len(payload["samples"]) == 5      # ≤5 raw samples
    assert len(payload["history"]) == 10     # ≤10 rows
    assert payload["fast_verdict"]["severity"] == "high"
    assert payload["incident"]["id"] == 1
    assert user == build_deep_user(
        incident, candidate.digest, fast.model_dump(),
        [f"line{i}" for i in range(10)], history, {},
    )


# ---- auditor schemas & payload builders ----

VALID_REVIEW = {
    "overall_risk": "high",
    "narrative": "The firewall exposes management services to WAN.",
    "prioritized_fixes": [
        {"finding_id": "ANY_ANY-aaaa0001", "priority": 1,
         "ui_path": "Firewall → Rules → WAN",
         "steps": ["Restrict the source"], "risk_if_ignored": "Full exposure"}
    ],
    "additional_risks": [],
}

VALID_NARRATION = {
    "summary": "HTTPS was enabled for the Web GUI; a new RDP rule was added.",
    "security_impact": "mixed",
    "notable_changes": [{"change": "New WAN RDP rule", "risk": "high"}],
}


def test_audit_review_accepts_valid_and_truncates_narrative():
    review = AuditReview.model_validate({**VALID_REVIEW, "narrative": "N" * 2000})
    assert review.overall_risk == "high"
    assert len(review.narrative) == 1200
    assert review.prioritized_fixes[0].ui_path == "Firewall → Rules → WAN"


@pytest.mark.parametrize("override", [{"overall_risk": "severe"}, {"overall_risk": "benign"}])
def test_audit_review_rejects_invalid_risk(override):
    with pytest.raises(ValidationError):
        AuditReview.model_validate({**VALID_REVIEW, **override})


def test_audit_diff_narration_schema():
    narration = AuditDiffNarration.model_validate({**VALID_NARRATION, "summary": "S" * 900})
    assert len(narration.summary) == 600
    assert narration.security_impact == "mixed"
    with pytest.raises(ValidationError):
        AuditDiffNarration.model_validate({**VALID_NARRATION, "security_impact": "unknown"})


def test_build_audit_user_sorted_and_finding_fields_only():
    summary = {"system": {"hostname": "test-fw"}, "rules": [], "aliases": []}
    findings = [
        {"id": "ANY_ANY-aaaa0001", "severity": "critical", "title": "t",
         "detail": "d", "rule_ref": "r", "fix_steps": ["should not be sent"]},
    ]
    user = build_audit_user(summary, findings)
    assert user == build_audit_user(summary, findings)
    assert user == json.dumps(json.loads(user), sort_keys=True)
    payload = json.loads(user)
    assert set(payload) == {"config_summary", "findings"}
    assert set(payload["findings"][0]) == {"id", "severity", "title", "detail", "rule_ref"}
    assert "fix_steps" not in user


def test_build_diff_user_sorted():
    diff = {"rules": {"added": [], "removed": [], "changed": []}, "services": {}}
    user = build_diff_user(diff)
    assert user == json.dumps(json.loads(user), sort_keys=True)
    assert json.loads(user) == {"diff": diff}