"""Auditor: scrubber (incl. LLM payload leak test), allowlisted summary for
both rule trees, deterministic checks, review post-validation, snapshots,
diff + narration. All offline: LLM_MODE=mock / MockTransport, no network."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import httpx
import pytest

from app import db
from app.auditor import (
    AuditService,
    ConfigParseError,
    ConfigSummary,
    build_summary,
    diff_summaries,
    run_checks,
    scrub_config,
    templated_diff_text,
)
from app.lemonade import LemonadeClient, MockRegistry

FIXTURES = Path(__file__).resolve().parent / "fixtures"

R1 = "aaaa0001-0000-4000-8000-000000000001"
R2 = "aaaa0002-0000-4000-8000-000000000002"
R3 = "aaaa0003-0000-4000-8000-000000000003"
R6 = "aaaa0006-0000-4000-8000-000000000006"
R7 = "cccc0007-0000-4000-8000-000000000007"

# firmware/status shape with a pending update (real fixture: status "none")
FW_UPDATE = {
    "status": "update",
    "needs_reboot": "0",
    "upgrade_packages": [{"name": "opnsense"}, {"name": "php"}],
    "new_packages": [{"name": "os-test-plugin"}],
}

B64_BLOB = "U0VDUkVUQkxPQg" * 20  # 280 chars, valid base64 alphabet

# Synthetic secret-laden config: every known secret tag + attribute + PEM +
# long base64 blob, benign allowlist tags, and one MVC rule so run_audit has
# real findings. All sentinels share the SENTINEL prefix for leak assertions.
SECRET_XML = f"""<opnsense>
  <system>
    <hostname>secret-test-fw</hostname>
    <webgui><protocol>https</protocol><port>443</port><interfaces/></webgui>
    <user>
      <name>admin</name>
      <password>SENTINEL-PASSWORD</password>
      <passwd>SENTINEL-PASSWD</passwd>
      <passphrase>SENTINEL-PASSPHRASE</passphrase>
      <bcrypt>SENTINEL-BCRYPT-HASH</bcrypt>
      <hash>SENTINEL-HASH</hash>
      <salt>SENTINEL-SALT</salt>
      <apikeys>SENTINEL-APIKEYS</apikeys>
      <apikey>SENTINEL-APIKEY</apikey>
      <authorizedkeys>SENTINEL-AUTHORIZEDKEYS</authorizedkeys>
      <token>SENTINEL-TOKEN</token>
      <secret>SENTINEL-SECRET</secret>
      <private_key>SENTINEL-PRIVATEKEY</private_key>
    </user>
    <snmp><ro><community>SENTINEL-COMMUNITY</community></ro></snmp>
  </system>
  <interfaces>
    <wan><if>em0</if><ipaddr>203.0.113.20</ipaddr><subnet>24</subnet>
      <blockbogons>1</blockbogons><blockpriv>1</blockpriv></wan>
  </interfaces>
  <ipsec>
    <psk>SENTINEL-PSK</psk>
    <pre-shared-key>SENTINEL-PRESHARED</pre-shared-key>
  </ipsec>
  <cert><crt>SENTINEL-CRT</crt><prv>SENTINEL-PRV</prv></cert>
  <unbound><prefetchkey>SENTINEL-PREFETCHKEY</prefetchkey></unbound>
  <pemdata>-----BEGIN PRIVATE KEY-----
SENTINELPEMBODY
-----END PRIVATE KEY-----</pemdata>
  <blob>{B64_BLOB}</blob>
  <item secret="SENTINEL-ATTR" name="keep-name"/>
  <OPNsense>
    <IPsec><general>
      <passthrough_networks>192.168.77.0/24</passthrough_networks>
      <bypass_rules>KEEP-BYPASS-VALUE</bypass_rules>
    </general></IPsec>
    <Firewall><Filter><rules>
      <rule uuid="{R1}">
        <enabled>1</enabled><sequence>1</sequence><action>pass</action>
        <quick>1</quick><interface>wan</interface><direction>in</direction>
        <ipprotocol>inet</ipprotocol><protocol>any</protocol>
        <source_net>any</source_net><destination_net>any</destination_net>
        <log>0</log><description>any any</description>
      </rule>
    </rules></Filter></Firewall>
  </OPNsense>
  <nat><outbound><mode>automatic</mode></outbound></nat>
</opnsense>"""


@pytest.fixture
def v1_xml():
    return (FIXTURES / "config_v1.xml").read_text(encoding="utf-8")


@pytest.fixture
def v2_xml():
    return (FIXTURES / "config_v2.xml").read_text(encoding="utf-8")


@pytest.fixture
def v1_summary(v1_xml):
    scrubbed, _ = scrub_config(v1_xml)
    return build_summary(scrubbed, FW_UPDATE)


@pytest.fixture
def v2_summary(v2_xml):
    scrubbed, _ = scrub_config(v2_xml)
    return build_summary(scrubbed, FW_UPDATE)


def no_network(request):
    raise AssertionError(f"unexpected network call: {request.method} {request.url}")


@pytest.fixture
def make_audit_service(make_settings, db_path, tmp_path):
    def _make(**settings_kw):
        settings = make_settings(**settings_kw)
        lem = LemonadeClient(
            settings, db_path,
            http=httpx.AsyncClient(transport=httpx.MockTransport(no_network)),
        )
        return AuditService(settings, db_path, lem)

    return _make


def review_payload(**kw):
    base = {
        "overall_risk": "high",
        "narrative": "Several rules expose management services from WAN.",
        "prioritized_fixes": [],
        "additional_risks": [],
    }
    base.update(kw)
    return base


NARRATION = {
    "summary": "HTTPS was enabled and the WAN any-any rule removed, but a new RDP rule appeared.",
    "security_impact": "mixed",
    "notable_changes": [{"change": "New WAN RDP rule", "risk": "high"}],
}


# ---- scrubber ----

def test_scrub_redacts_every_secret_tag_attribute_and_blob():
    scrubbed, report = scrub_config(SECRET_XML)
    assert "SENTINEL" not in scrubbed
    assert B64_BLOB not in scrubbed
    root = ET.fromstring(scrubbed)
    for path in ("system/user/password", "system/user/apikeys",
                 "system/user/authorizedkeys", "system/snmp/ro/community",
                 "ipsec/psk", "ipsec/pre-shared-key", "cert/prv", "cert/crt",
                 "unbound/prefetchkey", "pemdata", "blob"):
        assert root.find(path).text == "[REDACTED]", path
    # attribute redaction, non-secret attribute untouched
    item = root.find("item")
    assert item.get("secret") == "[REDACTED]"
    assert item.get("name") == "keep-name"
    # report carries tag names only, sorted + unique, never values
    assert report.redacted_tags == sorted(set(report.redacted_tags))
    for tag in ("password", "psk", "pre-shared-key", "community", "prefetchkey",
                "prv", "crt", "apikeys", "authorizedkeys", "bcrypt", "pemdata",
                "blob", "secret"):
        assert tag in report.redacted_tags, tag
    assert report.redacted_count >= 18
    assert "SENTINEL" not in report.model_dump_json()


def test_scrub_keeps_benign_allowlist_tags():
    scrubbed, _ = scrub_config(SECRET_XML)
    root = ET.fromstring(scrubbed)
    general = root.find("OPNsense/IPsec/general")
    assert general.find("passthrough_networks").text == "192.168.77.0/24"
    assert general.find("bypass_rules").text == "KEEP-BYPASS-VALUE"


def test_scrub_malformed_xml_raises_and_never_passes_text_onward():
    with pytest.raises(ConfigParseError):
        scrub_config("<opnsense><unclosed>SENTINEL-RAW")
    with pytest.raises(ConfigParseError):
        scrub_config("this is not xml at all")


def test_real_scrubbed_fixture_still_parses(fixture_text):
    xml = fixture_text("config_scrubbed.xml")
    scrubbed, report = scrub_config(xml)
    summary = build_summary(scrubbed, None)
    assert report.redacted_count == 0  # already scrubbed upstream
    assert summary.system.hostname == "OPNsense"
    assert len(summary.rules) == 3
    assert all(r.tree == "mvc" for r in summary.rules)  # real box = MVC tree


def test_scenarios_fake_secrets_scrubbed(v1_xml):
    scrubbed, report = scrub_config(v1_xml)
    assert "TEST-FAKE-PASSWORD-NOT-REAL" not in scrubbed
    assert "password" in report.redacted_tags


# ---- summary parsing (both trees) ----

def test_v1_parses_mvc_and_legacy_trees(v1_summary):
    mvc = [r for r in v1_summary.rules if r.tree == "mvc"]
    legacy = [r for r in v1_summary.rules if r.tree == "legacy"]
    assert len(mvc) == 6 and len(legacy) == 1
    assert legacy[0].ref == "1700000001"  # tracker
    assert legacy[0].source == "any" and legacy[0].destination == "wanip"
    assert legacy[0].destination_port == "3389" and legacy[0].action == "pass"
    r3 = next(r for r in mvc if r.ref == R3)
    assert r3.source == "AdminHosts" and r3.log is True and r3.quick is True
    assert v1_summary.system.webgui.protocol == "http"
    assert v1_summary.system.webgui.port == "8080"
    assert v1_summary.system.ssh.enabled and v1_summary.system.ssh.permitrootlogin
    wan = next(i for i in v1_summary.interfaces if i.id == "wan")
    assert wan.device == "em0" and not wan.blockbogons and not wan.blockpriv
    admin = next(a for a in v1_summary.aliases if a.name == "AdminHosts")
    assert admin.referenced_by == [R3] and admin.content_count == 2
    empty = next(a for a in v1_summary.aliases if a.name == "EmptyList")
    assert empty.empty is True
    assert v1_summary.nat.outbound_mode == "automatic"
    assert v1_summary.firmware.status == "update"
    assert v1_summary.firmware.upgrade_count == 2
    assert v1_summary.firmware.new_packages == ["os-test-plugin"]


def test_summary_caps_strings_at_200(v1_xml):
    xml = v1_xml.replace("LAN allow everything", "D" * 500)
    scrubbed, _ = scrub_config(xml)
    summary = build_summary(scrubbed, None)
    assert all(len(r.descr) <= 200 for r in summary.rules)


# ---- deterministic checks ----

ALL_CHECK_PREFIXES = {
    "ANY_ANY", "WAN_MGMT", "HTTP_WEBGUI", "SSH_ROOT", "WAN_BLOCKBOGONS",
    "WAN_BLOCKPRIV", "ALIAS_EMPTY", "ALIAS_UNUSED", "DUP_RULE", "SHADOWED",
    "FW_PENDING", "WAN_PASS_NOLOG",
}


def test_v1_triggers_every_check(v1_summary):
    findings = run_checks(v1_summary)
    prefixes = {f.id.split("-")[0] for f in findings}
    assert ALL_CHECK_PREFIXES <= prefixes
    by_id = {f.id: f for f in findings}
    # any-any: critical on WAN, high on LAN
    assert by_id[f"ANY_ANY-{R1[:8]}"].severity == "critical"
    assert by_id["ANY_ANY-aaaa0004"].severity == "high"
    # WAN mgmt covers the configured WebGUI port 8080 and legacy-tree RDP
    assert "8080" in by_id[f"WAN_MGMT-{R3[:8]}"].detail
    assert "3389" in by_id["WAN_MGMT-17000000"].title
    # stock logging note (check 9)
    assert "Stock OPNsense does not log" in by_id[f"WAN_PASS_NOLOG-{R1[:8]}"].detail
    # every finding has manual UI fix steps with an exact menu path
    for finding in findings:
        assert finding.fix_steps
        assert any("→" in step for step in finding.fix_steps)


def test_finding_ids_stable_across_runs(v1_summary):
    assert [f.id for f in run_checks(v1_summary)] == [f.id for f in run_checks(v1_summary)]


def test_duplicate_and_shadowed_detection(v1_summary):
    by_id = {f.id: f for f in run_checks(v1_summary)}
    assert f"DUP_RULE-{R6[:8]}" in by_id
    assert "aaaa0005" in by_id[f"DUP_RULE-{R6[:8]}"].title  # copy of the HTTPS-out rule
    shadow = by_id[f"SHADOWED-{R2[:8]}"]
    assert R1 in shadow.title  # covered by the earlier quick any-any rule
    assert f"SHADOWED-{R3[:8]}" in by_id


def test_real_fixture_sensible_findings(fixture_text, load_fixture):
    scrubbed, _ = scrub_config(fixture_text("config_scrubbed.xml"))
    summary = build_summary(scrubbed, load_fixture("firmware_status.json"))
    findings = run_checks(summary)
    by_id = {f.id: f for f in findings}
    # the real box allows WebGUI/API from any on WAN port 443 → flagged
    assert "WAN_MGMT-8c8b6082" in by_id
    # stock LAN default rules are NOT any→any (source is the LAN net)
    assert not any(f.id.startswith("ANY_ANY") for f in findings)
    assert not any(f.id.startswith(("DUP_RULE", "SHADOWED")) for f in findings)
    # fixture firmware status is "none" → no pending-update finding
    assert "FW_PENDING-firmware" not in by_id
    # blockbogons is set, blockpriv is not
    assert "WAN_BLOCKBOGONS-wan" not in by_id
    assert "WAN_BLOCKPRIV-wan" in by_id


def test_firmware_reboot_alone_triggers(v1_summary):
    v1_summary.firmware.status = "none"
    v1_summary.firmware.needs_reboot = True
    assert any(f.id == "FW_PENDING-firmware" for f in run_checks(v1_summary))


# ---- AuditService: review, persistence, post-validation ----

async def test_run_audit_review_post_validation(make_audit_service, v1_xml, v1_summary):
    from app import configscan
    service = make_audit_service()
    # Findings = run_checks + whole-config hardening table (+ disabled rules).
    findings = run_checks(v1_summary) + configscan.run_hardening(
        configscan.flatten(scrub_config(v1_xml)[0])
    )
    kept_id = findings[0].id
    MockRegistry.register("opnsense-deep", review_payload(
        overall_risk="low",  # must be floored at critical
        prioritized_fixes=[
            {"finding_id": kept_id, "priority": 1, "ui_path": "Firewall → Rules → WAN",
             "steps": ["Restrict source"], "risk_if_ignored": "exposure"},
            {"finding_id": "BOGUS-ID", "priority": 2, "ui_path": "x",
             "steps": [], "risk_if_ignored": ""},
        ],
        additional_risks=[
            {"title": "real rule risk", "rule_ref": R1, "detail": "d", "ui_path": "u"},
            {"title": "section risk", "rule_ref": "nat", "detail": "d", "ui_path": "u"},
            {"title": "invented", "rule_ref": "does-not-exist", "detail": "d", "ui_path": "u"},
        ],
    ))
    audit_id = await service.run_audit(v1_xml, FW_UPDATE, label="v1")
    audit = await service.get_audit(audit_id)
    review = audit["review_json"]
    fix_ids = [f["finding_id"] for f in review["prioritized_fixes"]]
    assert "BOGUS-ID" not in fix_ids                       # unknown id dropped
    assert sorted(fix_ids) == sorted(f.id for f in findings)  # omissions backfilled
    assert len(fix_ids) == len(set(fix_ids))
    backfilled = next(f for f in review["prioritized_fixes"]
                      if f["finding_id"] == "HTTP_WEBGUI-webgui")
    assert backfilled["steps"]                             # from Finding.fix_steps
    assert any("Administration" in s for s in backfilled["steps"])
    refs = {r["rule_ref"] for r in review["additional_risks"]}
    assert refs == {R1, "nat"}                             # unknown rule_ref dropped
    # Headline comes from deterministic findings; the model's own
    # risk value is kept as advisory only.
    assert review["overall_risk"] == "critical"
    assert review["model_overall_risk"] == "low"
    assert review["label"] == "v1"
    assert len(audit["findings_json"]) == len(findings)
    assert audit["snapshot_json"]["system"]["hostname"] == "test-fw"
    assert audit["firmware_json"]["status"] == "update"
    assert audit["diff_from_id"] is None                   # first audit: no diff


async def test_run_audit_llm_failure_persists_findings(make_audit_service, v1_xml, v1_summary):
    service = make_audit_service()  # nothing registered → LLMMockMiss
    audit_id = await service.run_audit(v1_xml, FW_UPDATE)
    audit = await service.get_audit(audit_id)
    assert audit["review_json"]["error"] == "LLMMockMiss"
    assert set(audit["review_json"]["scrub"]) == {"redacted_count", "redacted_tags"}
    # run_checks findings survive, plus the whole-config hardening table.
    persisted_ids = {f["id"] for f in audit["findings_json"]}
    assert {f.id for f in run_checks(v1_summary)} <= persisted_ids
    assert len(audit["findings_json"]) >= len(run_checks(v1_summary)) > 0


async def test_audit_uses_configured_token_budget(make_audit_service, v1_xml, db_path):
    service = make_audit_service(audit_max_tokens=7777, deep_timeout_sec=150)
    MockRegistry.register("opnsense-deep", review_payload())
    captured = {}
    original = service.lem.chat_json

    async def spy(alias, system, user, schema, **kw):
        captured.update(kw)
        return await original(alias, system, user, schema, **kw)

    service.lem.chat_json = spy
    await service.run_audit(v1_xml, None)
    assert captured == {"max_tokens": 7777, "timeout": 150, "reasoning_effort": "low"}


# ---- LLM payload leak test ----

async def test_no_secret_ever_reaches_the_llm(make_audit_service, db_path):
    recorded = []

    def recorder_for(want_alias):
        def predicate(alias, messages):
            if alias != want_alias:
                return False
            recorded.append((alias, json.loads(json.dumps(messages))))
            return True
        return predicate

    MockRegistry.register(recorder_for("opnsense-deep"), review_payload())
    MockRegistry.register(recorder_for("opnsense-fast"), NARRATION)
    service = make_audit_service()
    first = await service.run_audit(SECRET_XML, None)
    second = await service.run_audit(SECRET_XML, FW_UPDATE)  # exercises diff narration too
    assert recorded, "expected at least one LLM call"
    for _alias, messages in recorded:
        blob = json.dumps(messages)
        assert "SENTINEL" not in blob          # no planted secret value
        assert B64_BLOB not in blob            # no base64 blob
        for tag in ("<password>", "<prv>", "<crt>", "<psk>", "<opnsense>",
                    "<authorizedkeys>", "<apikeys>", "-----BEGIN"):
            assert tag not in blob, tag        # no raw XML ever
    # persisted snapshot is the scrubbed allowlisted summary as well
    for audit_id in (first, second):
        row = await db.fetchone(
            "SELECT * FROM audits WHERE id = ?", (audit_id,), db_path=db_path
        )
        assert "SENTINEL" not in json.dumps(dict(row))


# ---- diff + narration ----

async def test_diff_v1_v2_audits(make_audit_service, v1_xml, v2_xml):
    service = make_audit_service()
    fast_calls = []

    def fast_matcher(alias, messages):
        if alias != "opnsense-fast":
            return False
        fast_calls.append(messages)
        return True

    MockRegistry.register("opnsense-deep", review_payload())
    MockRegistry.register(fast_matcher, NARRATION)
    a = await service.run_audit(v1_xml, FW_UPDATE, label="v1")
    b = await service.run_audit(v2_xml, FW_UPDATE, label="v2")
    assert len(fast_calls) == 1  # exactly one narration call
    payload = json.loads(fast_calls[0][1]["content"])["diff"]
    assert {r["ref"] for r in payload["rules"]["added"]} == {R7}
    assert {r["ref"] for r in payload["rules"]["removed"]} == {R1, R6}
    changed = payload["rules"]["changed"]
    assert changed[0]["key"] == R3
    assert changed[0]["fields"]["destination_port"] == {"old": "8080", "new": "443"}
    assert {x["name"] for x in payload["aliases"]["added"]} == {"MgmtPorts"}
    assert {x["name"] for x in payload["aliases"]["removed"]} == {"EmptyList"}
    assert payload["aliases"]["changed"][0]["key"] == "AdminHosts"
    assert payload["services"]["webgui.protocol"] == {"old": "http", "new": "https"}
    assert payload["services"]["ssh.interfaces"] == {"old": "lan", "new": "wan"}
    resolved = {f["id"] for f in payload["findings"]["resolved"]}
    added = {f["id"] for f in payload["findings"]["added"]}
    assert {"ANY_ANY-" + R1[:8], "HTTP_WEBGUI-webgui", "SSH_ROOT-ssh",
            "DUP_RULE-" + R6[:8], "ALIAS_EMPTY-EmptyList"} <= resolved
    assert {"ANY_ANY-" + R7[:8], "SSH_WAN-ssh", "ALIAS_UNUSED-MgmtPorts"} <= added

    audit_b = await service.get_audit(b)
    assert audit_b["diff_from_id"] == a
    assert audit_b["diff_text"] == NARRATION["summary"]
    assert audit_b["review_json"]["diff"]["rules"]["added"][0]["ref"] == R7
    assert audit_b["review_json"]["diff_narration"]["security_impact"] == "mixed"

    result = await service.diff_audits(a, b)  # served from the memory cache
    assert result["diff"]["rules"]["added"][0]["ref"] == R7
    assert result["narration"] == NARRATION["summary"]
    assert len(fast_calls) == 1


async def test_empty_diff_makes_zero_llm_calls(make_audit_service, v1_xml):
    service = make_audit_service()
    fast_calls = []

    def fast_matcher(alias, messages):
        if alias == "opnsense-fast":
            fast_calls.append(messages)
        return alias == "opnsense-fast"

    MockRegistry.register("opnsense-deep", review_payload())
    MockRegistry.register(fast_matcher, NARRATION)
    a = await service.run_audit(v1_xml, FW_UPDATE)
    b = await service.run_audit(v1_xml, FW_UPDATE)
    assert fast_calls == []  # no narration LLM call on an empty diff
    audit_b = await service.get_audit(b)
    assert audit_b["diff_from_id"] == a
    assert audit_b["diff_text"] == "No changes since the previous audit."
    from app.auditor import AuditDiff
    assert AuditDiff.model_validate(audit_b["review_json"]["diff"]).is_empty()


async def test_narration_failure_falls_back_to_template(make_audit_service, v1_xml, v2_xml):
    service = make_audit_service()
    MockRegistry.register("opnsense-deep", review_payload())
    # opnsense-fast NOT registered → LLMMockMiss during narration
    await service.run_audit(v1_xml, FW_UPDATE)
    b = await service.run_audit(v2_xml, FW_UPDATE)
    audit_b = await service.get_audit(b)
    text = audit_b["diff_text"]
    assert text.startswith("Configuration changes since the previous audit:")
    assert "rule(s) added" in text and "rule(s) removed" in text
    assert "finding(s) resolved" in text
    # deterministic result and structured diff survive the narration failure
    assert audit_b["review_json"]["diff"]["rules"]["added"][0]["ref"] == R7
    assert audit_b["findings_json"]


async def test_diff_audits_fresh_service_uses_stored_and_caches(
    make_audit_service, v1_xml, v2_xml
):
    service = make_audit_service()
    MockRegistry.register("opnsense-deep", review_payload())
    MockRegistry.register("opnsense-fast", NARRATION)
    a = await service.run_audit(v1_xml, FW_UPDATE)
    b = await service.run_audit(v2_xml, FW_UPDATE)

    fresh = make_audit_service()  # empty in-memory cache, same DB
    MockRegistry.clear()
    MockRegistry.register("opnsense-fast", NARRATION)
    result = await fresh.diff_audits(a, b)  # stored diff_text, no LLM needed
    assert result["narration"] == NARRATION["summary"]
    assert result["narration_json"]["security_impact"] == "mixed"
    # reverse pair is not stored → computed + narrated, then cached
    reverse = await fresh.diff_audits(b, a)
    assert {r["ref"] for r in reverse["diff"]["rules"]["added"]} == {R1, R6}
    assert fresh._diff_cache[(b, a)] is reverse
    assert await fresh.diff_audits(b, a) is reverse


async def test_get_and_list_audits(make_audit_service, v1_xml, v2_xml):
    service = make_audit_service()
    MockRegistry.register("opnsense-deep", review_payload())
    MockRegistry.register("opnsense-fast", NARRATION)
    a = await service.run_audit(v1_xml, FW_UPDATE)
    b = await service.run_audit(v2_xml, FW_UPDATE)
    audits = await service.list_audits(limit=10)
    assert [row["id"] for row in audits] == [b, a]
    assert isinstance(audits[0]["findings_json"], list)
    assert await service.list_audits(limit=1) == [audits[0]]
    with pytest.raises(ValueError):
        await service.get_audit(9999)


def test_templated_diff_empty():
    empty = diff_summaries(
        ConfigSummary(), ConfigSummary()
    )
    assert empty.is_empty()
    assert templated_diff_text(empty) == "No changes since the previous audit."

def test_scrubber_redacts_unseparated_key_tags():
    """Review finding: authkey/privkey/sharedkey have no '-'/'_' before 'key'."""
    xml = (
        "<opnsense><x><authkey>S3CR3T1</authkey><privkey>S3CR3T2</privkey>"
        "<sharedkey>S3CR3T3</sharedkey></x></opnsense>"
    )
    scrubbed, report = scrub_config(xml)
    assert "S3CR3T" not in scrubbed
    assert {"authkey", "privkey", "sharedkey"} <= set(report.redacted_tags)


def test_alias_finding_ids_unique_for_shared_prefixes():
    """Review finding: ids must not truncate alias names (Servers_A vs Servers_B)."""
    xml = (
        "<opnsense><OPNsense><Firewall><Alias><aliases>"
        '<alias uuid="u1"><name>Servers_A</name><type>host</type>'
        "<content></content><enabled>1</enabled></alias>"
        '<alias uuid="u2"><name>Servers_B</name><type>host</type>'
        "<content></content><enabled>1</enabled></alias>"
        "</aliases></Alias></Firewall></OPNsense></opnsense>"
    )
    ids = [f.id for f in run_checks(build_summary(scrub_config(xml)[0], None))]
    assert len(ids) == len(set(ids))
    assert "ALIAS_EMPTY-Servers_A" in ids and "ALIAS_EMPTY-Servers_B" in ids
