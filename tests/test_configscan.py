"""Whole-config flatten, sections, hardening table, flat diff,
disabled-items-are-low. Hermetic/offline; synthetic fixture only."""

from pathlib import Path

import pytest

from app import configscan
from app.auditor import (
    ConfigParseError,
    Finding,
    _is_secret_name,
    _is_secret_text,
    build_summary,
    run_checks,
    scrub_config,
)

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "config_scan.xml"

R1 = "93a77aea-0000-4000-8000-000000000001"
R2 = "b2c3d4e5-0000-4000-8000-000000000002"


@pytest.fixture
def scan_xml():
    return FIXTURE.read_text(encoding="utf-8")


@pytest.fixture
def flat(scan_xml):
    scrubbed, _ = scrub_config(scan_xml)
    return configscan.flatten(scrubbed)


# ---- flatten ----

def test_flatten_identity_uuid_name_tracker_and_index(flat):
    assert flat[f"OPNsense/Firewall/Filter/rules/rule[{R1}]/enabled"] == "1"
    assert flat["system/user[u-admin]/name"] == "admin"
    assert flat["filter/rule[1700000100]/type"] == "pass"
    assert flat["system/group[g-adm]/priv"] == "page-all"
    # index fallback for repeated siblings without any identity
    indexed = configscan.flatten(
        "<opnsense><thing><x>1</x></thing><thing><x>2</x></thing></opnsense>"
    )
    assert indexed["thing[0]/x"] == "1"
    assert indexed["thing[1]/x"] == "2"
    # single elements carry no bracket identity
    assert flat["system/hostname"] == "scan-fw"
    assert "system/webgui/protocol" in flat


def test_flatten_excludes_empty_and_volatile_nodes(flat):
    assert "system/webgui/port" not in flat            # empty
    assert "version" not in flat                        # build stamp
    assert not any(p.startswith("revision") for p in flat)
    assert not any(p.endswith("/pwd_changed_at") for p in flat)
    assert not any(seg in configscan.EXCLUDED_NAMES
                   for p in flat for seg in p.split("/"))


def test_flatten_caps_values(scan_xml):
    # "H-" breaks the base64-blob detector so the value survives scrubbing.
    long_xml = scan_xml.replace("scan-fw", "H-" * 250)
    scrubbed, _ = scrub_config(long_xml)
    capped = configscan.flatten(scrubbed)
    assert capped["system/hostname"] == ("H-" * 250)[:200]
    assert all(len(v) <= 200 for v in capped.values())


def test_flatten_truncates_at_storage_cap(flat, monkeypatch):
    monkeypatch.setattr(configscan, "MAX_FLAT_ENTRIES", 5)
    scrubbed, _ = scrub_config(FIXTURE.read_text(encoding="utf-8"))
    capped = configscan.flatten(scrubbed)
    assert len(capped) == 5
    assert capped.truncated is True
    assert flat.truncated is False  # the fixture is well below the real cap


def test_flatten_never_leaks_secrets(scan_xml):
    scrubbed, _ = scrub_config(scan_xml)
    result = configscan.flatten(scrubbed)
    assert "SCAN-SENTINEL" not in str(dict(result))
    # scan every leaf with the scrubber's own secret patterns
    for path, value in result.items():
        tag = path.rsplit("/", 1)[-1]
        assert not _is_secret_name(tag), path
        assert not _is_secret_text(value), path
    # users_groups keeps names/privileges only (otp/email/etc. hidden)
    user_paths = [p for p in result if p.startswith("system/user")]
    assert user_paths
    for p in user_paths:
        assert p.rsplit("/", 1)[-1] in configscan.USERS_ALLOWED_LEAVES
    # even unscrubbed input never yields a secret value
    raw = configscan.flatten(scan_xml)
    assert "SCAN-SENTINEL" not in str(dict(raw))


def test_flatten_deterministic_order(flat, scan_xml):
    scrubbed, _ = scrub_config(scan_xml)
    again = configscan.flatten(scrubbed)
    assert list(flat.items()) == list(again.items())


def test_flatten_malformed_raises():
    with pytest.raises(ConfigParseError):
        configscan.flatten("<unclosed>")


# ---- sections ----

@pytest.mark.parametrize("path,section", [
    ("system/webgui/protocol", "administration"),
    ("system/ssh/enabled", "administration"),
    ("system/hostname", "administration"),
    ("system/timeservers", "administration"),
    ("interfaces/wan/ipaddr", "interfaces"),
    ("filter/rule[1]/type", "firewall_rules"),
    ("OPNsense/Firewall/Filter/general/no_antilockout", "firewall_rules"),
    ("OPNsense/Firewall/Alias/aliases/alias[a]/name", "aliases"),
    ("nat/outbound/mode", "nat"),
    ("dhcpd/lan/range/from", "services"),
    ("dnsmasq/dnssec", "services"),
    ("OPNsense/unboundplus/general/enabled", "services"),
    ("OPNsense/monit/general/enabled", "services"),
    ("system/user[u-admin]/name", "users_groups"),
    ("system/group[g-adm]/priv", "users_groups"),
    ("ipsec/phase1/definition", "vpn"),
    ("OPNsense/IPsec/general/passthrough_networks", "vpn"),
    ("OPNsense/wireguard/general/enabled", "vpn"),
    ("widgets/custom/gadget", "other"),
    ("totally_new/thing", "other"),
])
def test_section_mapping(path, section):
    assert configscan.section_of(path) == section


def test_inventory_sections_and_order(flat):
    inventory = configscan.section_inventory(flat)
    assert list(inventory) == [s for s in configscan.SECTIONS if s in inventory]
    assert inventory["other"] == [{"path": "widgets/custom/gadget", "value": "weather"}]
    total = sum(len(entries) for entries in inventory.values())
    assert total == len(flat)


# ---- flat diff + generic coverage ----

def test_diff_flat_classifies_and_is_deterministic(flat):
    changed = dict(flat)
    changed["system/webgui/session_timeout"] = "720"
    del changed["widgets/custom/gadget"]
    changed["brand/new/setting"] = "42"
    diff = configscan.diff_flat(flat, changed)
    assert diff == configscan.diff_flat(flat, changed)  # deterministic
    assert diff["changed"] == [{
        "path": "system/webgui/session_timeout", "old": "240", "new": "720",
        "section": "administration",
    }]
    assert diff["removed"][0]["path"] == "widgets/custom/gadget"
    assert diff["added"] == [{
        "path": "brand/new/setting", "old": None, "new": "42", "section": "other",
    }]
    assert configscan.flat_diff_is_empty(configscan.diff_flat(flat, flat))


def test_generic_coverage_outside_the_old_allowlist(scan_xml):
    """Settings the old summary never extracted must appear in diff_flat and
    the section inventory (the section mechanism, not per-setting checks)."""
    variant = scan_xml.replace(
        "<qnameminstrict>0</qnameminstrict>", "<qnameminstrict>1</qnameminstrict>"
    ).replace("ops@lab.example", "noc@lab.example")
    old_flat = configscan.flatten(scrub_config(scan_xml)[0])
    new_flat = configscan.flatten(scrub_config(variant)[0])
    diff = configscan.diff_flat(old_flat, new_flat)
    changed_paths = {e["path"] for e in diff["changed"]}
    assert "OPNsense/unboundplus/advanced/qnameminstrict" in changed_paths
    assert "OPNsense/monit/alert[al-1]/recipient" in changed_paths
    inventory_paths = {
        e["path"] for entries in configscan.section_inventory(new_flat).values()
        for e in entries
    }
    assert changed_paths <= inventory_paths
    # …while the old allowlisted summary cannot see them at all
    old_summary = build_summary(scrub_config(scan_xml)[0], None)
    new_summary = build_summary(scrub_config(variant)[0], None)
    assert old_summary == new_summary


def test_templated_flat_diff_text(flat):
    empty = configscan.diff_flat(flat, flat)
    assert configscan.templated_flat_diff_text(empty) == "No changes since the previous audit."
    diff = configscan.diff_flat(flat, {**flat, "system/webgui/session_timeout": "720"})
    text = configscan.templated_flat_diff_text(diff)
    assert text.startswith("Configuration changes since the previous audit:")
    assert "1 setting(s) changed" in text


# ---- hardening table, row by row ----

# (rule id, risky value, safe value, absent-is-risky per the OPNsense default)
ROWS = [
    ("HTTP_REDIRECT_OFF", "1", "0", False),
    ("REFERRER_CHECK_OFF", "1", "0", False),
    ("DNS_REBIND_CHECK_OFF", "1", "0", False),
    ("SESSION_TIMEOUT_LONG", "720", "240", False),
    ("CONSOLE_MENU_ON", "0", "1", True),
    ("DNS_OVERRIDE_ON", "1", "0", False),
    ("ANTILOCKOUT_OFF", "1", "0", False),
    ("DNSSEC_OFF", "0", "1", True),
    ("DNS_HIDE_IDENTITY_OFF", "0", "1", True),
    ("DNS_HIDE_VERSION_OFF", "0", "1", True),
]


def test_hardening_seed_size_and_coverage():
    assert 8 <= len(configscan.HARDENING_RULES) <= 12
    assert {r.id for r in configscan.HARDENING_RULES} == {r[0] for r in ROWS}
    # no duplicate conditions with run_checks (HTTP protocol, SSH root/WAN)
    for rule in configscan.HARDENING_RULES:
        assert not rule.path.endswith("webgui/protocol")
        assert not rule.path.endswith("ssh/permitrootlogin")
        assert not rule.path.endswith("ssh/interfaces")


def test_safe_fixture_has_no_hardening_findings(flat):
    assert configscan.run_hardening(flat) == []


@pytest.mark.parametrize("rule_id,risky,safe,absent_risky", ROWS)
def test_hardening_row(flat, rule_id, risky, safe, absent_risky):
    rule = next(r for r in configscan.HARDENING_RULES if r.id == rule_id)
    # risky value fires exactly this row, with the table severity + fix steps
    fired = configscan.run_hardening({**flat, rule.path: risky})
    assert [f.id for f in fired] == [rule_id]
    finding = fired[0]
    assert finding.severity == rule.severity
    assert finding.rule_ref == rule.path
    assert finding.fix_steps and "→" in finding.fix_steps[0]
    # safe value does not fire
    assert configscan.run_hardening({**flat, rule.path: safe}) == []
    # absent follows the OPNsense default for the key
    absent = {k: v for k, v in flat.items() if k != rule.path}
    absent_fired = [f.id for f in configscan.run_hardening(absent)]
    assert (rule_id in absent_fired) is absent_risky


def test_hardening_resolver_rows_inactive_when_resolver_off(flat):
    off = {**flat, "OPNsense/unboundplus/general/enabled": "0"}
    for path in ("OPNsense/unboundplus/general/dnssec",
                 "OPNsense/unboundplus/advanced/hideidentity",
                 "OPNsense/unboundplus/advanced/hideversion"):
        off[path] = "0"
    assert configscan.run_hardening(off) == []


def test_hardening_session_timeout_non_numeric_is_not_risky(flat):
    weird = {**flat, "system/webgui/session_timeout": "lots"}
    assert configscan.run_hardening(weird) == []


def test_hardening_ids_disjoint_from_run_checks(scan_xml):
    risky_xml = (
        scan_xml
        .replace("<protocol>https</protocol>", "<protocol>http</protocol>")
        .replace("<permitrootlogin>0</permitrootlogin>",
                 "<permitrootlogin>1</permitrootlogin>")
        .replace("<disablehttpredirect>0</disablehttpredirect>",
                 "<disablehttpredirect>1</disablehttpredirect>")
    )
    scrubbed, _ = scrub_config(risky_xml)
    summary = build_summary(scrubbed, None)
    classic = {f.id for f in run_checks(summary)}
    hardening = {f.id for f in configscan.run_hardening(configscan.flatten(scrubbed))}
    assert "HTTP_WEBGUI-webgui" in classic and "SSH_ROOT-ssh" in classic
    assert "HTTP_REDIRECT_OFF" in hardening
    assert not (classic & hardening)


# ---- disabled items are always low ----

def test_disabled_prefixes(flat):
    prefixes = configscan.disabled_prefixes(flat)
    assert f"OPNsense/Firewall/Filter/rules/rule[{R2}]" in prefixes
    assert "filter/rule[1700000100]" in prefixes
    assert "interfaces/opt1" in prefixes
    assert "system/user[u-view]" in prefixes
    assert "OPNsense/monit/general" in prefixes
    assert f"OPNsense/Firewall/Filter/rules/rule[{R1}]" not in prefixes


def test_disabled_rules_produce_low_findings_with_suffix(scan_xml):
    summary = build_summary(scrub_config(scan_xml)[0], None)
    findings = configscan.disabled_rule_findings(summary)
    ids = {f.id for f in findings}
    assert f"ANY_ANY-{R2[:8]}-DISABLED" in ids
    assert "ANY_ANY-17000001-DISABLED" in ids
    assert f"WAN_MGMT-{R2[:8]}-DISABLED" in ids
    for finding in findings:
        assert finding.severity == "low"
        assert finding.title.endswith(" (disabled rule)")
        assert finding.id.endswith("-DISABLED")
        assert "enabling it would expose" in finding.detail
    # the unlogged-WAN-pass check stays enabled-only
    assert not any(f.id.startswith("WAN_PASS_NOLOG") for f in findings)


def test_disabled_findings_never_feed_the_headline(scan_xml):
    summary = build_summary(scrub_config(scan_xml)[0], None)
    disabled = configscan.disabled_rule_findings(summary)
    assert disabled
    assert configscan.headline_risk(disabled) == "low"
    assert configscan.headline_risk([]) == "low"
    enabled_high = Finding(id="X-1", severity="high", title="t", detail="d")
    assert configscan.headline_risk([*disabled, enabled_high]) == "high"


def test_clamp_to_low_for_disabled_subjects(flat):
    prefixes = configscan.disabled_prefixes(flat)
    findings = [
        Finding(id="A", severity="high", title="t", detail="d",
                rule_ref="OPNsense/monit/general/enabled"),
        Finding(id="B", severity="high", title="t", detail="d",
                rule_ref="system/webgui/session_timeout"),
    ]
    clamped = configscan.clamp_to_low(findings, prefixes)
    assert clamped[0].severity == "low"
    assert clamped[1].severity == "high"


def test_full_disabled_audit_headline_is_low(scan_xml):
    scrubbed, _ = scrub_config(scan_xml)
    flat = configscan.flatten(scrubbed)
    summary = build_summary(scrubbed, None)
    findings = run_checks(summary)
    findings += configscan.clamp_to_low(
        configscan.run_hardening(flat), configscan.disabled_prefixes(flat)
    )
    findings += configscan.disabled_rule_findings(summary)
    assert configscan.headline_risk(findings) == "low"
    assert all(f.severity == "low" for f in findings)