"""Whole-config scan: deterministic flatten of the scrubbed config,
section map, data-driven hardening table and flat diff.

The audit judges a config on its own — no baseline needed. ``flatten`` reads
every non-secret, non-volatile leaf of the SCRUBBED config XML so settings
outside the old allowlisted summary become visible to checks, diff, inventory
and the per-section model review. Values are already scrubbed upstream; the
secret-tag / secret-text guards here are defence in depth (§5).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field

from app.auditor import (
    REDACTED,
    ConfigParseError,
    ConfigSummary,
    Finding,
    _cap,
    _is_secret_name,
    _is_secret_text,
    _truthy,
    run_checks,
)

# ---- flatten ----

# Named exclusion list: volatile nodes that change on every save/backup and
# say nothing about posture. Exact element-name match on ANY path segment.
EXCLUDED_NAMES = frozenset({
    "persisted_at", "version", "revision", "time", "timestamp",
    "last_change", "lastchange", "build_time", "buildtime",
    "created_at", "updated_at", "pwd_changed_at",
})

# Bounded storage (§14): a flat snapshot is capped; truncation is recorded.
MAX_FLAT_ENTRIES = 6000

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SECTIONS = (
    "administration", "interfaces", "firewall_rules", "aliases", "nat",
    "services", "users_groups", "vpn", "other",
)

# Ordered prefix table — first match wins; unknown top-level paths → other.
_SECTION_PREFIXES: tuple[tuple[str, str], ...] = (
    ("system/user", "users_groups"),
    ("system/group", "users_groups"),
    ("system", "administration"),
    ("interfaces", "interfaces"),
    ("filter", "firewall_rules"),
    ("OPNsense/Firewall/Filter", "firewall_rules"),
    ("OPNsense/Firewall/Alias", "aliases"),
    ("aliases", "aliases"),
    ("nat", "nat"),
    ("OPNsense/Nat", "nat"),
    ("ipsec", "vpn"),
    ("OPNsense/IPsec", "vpn"),
    ("openvpn", "vpn"),
    ("OPNsense/OpenVPN", "vpn"),
    ("wireguard", "vpn"),
    ("OPNsense/wireguard", "vpn"),
    ("dhcpd", "services"),
    ("dhcpdv6", "services"),
    ("dhcrelay", "services"),
    ("dhcrelay6", "services"),
    ("dnsmasq", "services"),
    ("unbound", "services"),
    ("ntpd", "services"),
    ("snmpd", "services"),
    ("igmpproxy", "services"),
    ("OPNsense", "services"),  # other OPNsense/* services (Monit, unboundplus, …)
)


_IDENTITY_RE = re.compile(r"\[[^\]]*\]")


def section_of(path: str) -> str:
    """Map a flat config path to its section (unknown → other). Sibling
    identity brackets (``user[u-admin]``) are ignored for the mapping."""
    clean = _IDENTITY_RE.sub("", path)
    for prefix, section in _SECTION_PREFIXES:
        if clean == prefix or clean.startswith(prefix + "/"):
            return section
    return "other"


class FlatSnapshot(dict):
    """dict[path, value] plus a truncation flag (never persisted as flag)."""

    truncated: bool = False


def _identity(elem: ET.Element, index: int) -> str:
    uuid = (elem.get("uuid") or "").strip()
    if uuid:
        return uuid
    for tag in ("name", "tracker", "id", "descr"):
        child = elem.find(tag)
        if child is not None and child.text and child.text.strip():
            return child.text.strip()[:80]
    return str(index)


def flatten(scrubbed_xml: str) -> FlatSnapshot:
    """Every non-empty, non-secret, non-volatile leaf → {path: capped value}.

    Repeated sibling elements get stable identity: uuid attribute, else
    <name>/<tracker>/<id>/<descr>, else the sibling index. The root element
    name is not part of the path (``OPNsense/Firewall/...``, ``system/...``).
    Insertion order is document order (deterministic)."""
    try:
        root = ET.fromstring(scrubbed_xml)
    except ET.ParseError:
        raise ConfigParseError("scrubbed config is not parseable XML") from None
    flat = FlatSnapshot()

    def walk(elem: ET.Element, prefix: str) -> None:
        counters: dict[str, int] = {}
        tags: dict[str, int] = {}
        for child in elem:
            tags[child.tag] = tags.get(child.tag, 0) + 1
        for child in elem:
            if child.tag in EXCLUDED_NAMES:
                continue
            index = counters.get(child.tag, 0)
            counters[child.tag] = index + 1
            name = child.tag
            # uuid/tracker items keep their identity even when currently the
            # only sibling, so adding a second one never renames the first.
            if (
                tags[child.tag] > 1
                or (child.get("uuid") or "").strip()
                or child.find("tracker") is not None
            ):
                name = f"{child.tag}[{_identity(child, index)}]"
            path = f"{prefix}/{name}" if prefix else name
            if len(child):
                walk(child, path)
                continue
            value = (child.text or "").strip()
            if not value or value == REDACTED:
                continue
            # Defence in depth: never a raw secret, even unscrubbed input.
            if _is_secret_name(child.tag) or _is_secret_text(value):
                continue
            # users_groups: names + privilege lists only — password/apikeys/
            # otp/authorizedkeys values (and any other account detail) hidden.
            if section_of(path) == "users_groups" and child.tag not in USERS_ALLOWED_LEAVES:
                continue
            if len(flat) >= MAX_FLAT_ENTRIES:
                flat.truncated = True
                return
            flat[path] = _cap(value)

    walk(root, "")
    return flat


def diff_flat(old_flat: dict, new_flat: dict) -> dict:
    """Deterministic added/removed/changed lists of {path, old, new, section}."""
    diff: dict[str, list] = {"added": [], "removed": [], "changed": []}
    for path in sorted(set(old_flat) | set(new_flat)):
        old = old_flat.get(path)
        new = new_flat.get(path)
        if old == new:
            continue
        entry = {"path": path, "old": old, "new": new, "section": section_of(path)}
        if old is None:
            diff["added"].append(entry)
        elif new is None:
            diff["removed"].append(entry)
        else:
            diff["changed"].append(entry)
    return diff


def flat_diff_is_empty(diff: dict) -> bool:
    return not (diff["added"] or diff["removed"] or diff["changed"])


def templated_flat_diff_text(diff: dict) -> str:
    """Plain-text fallback for a change audit without an old summary."""
    if flat_diff_is_empty(diff):
        return "No changes since the previous audit."
    parts = [
        f"{len(diff['added'])} setting(s) added",
        f"{len(diff['removed'])} setting(s) removed",
        f"{len(diff['changed'])} setting(s) changed",
    ]
    return "Configuration changes since the previous audit: " + ", ".join(
        p for p in parts if not p.startswith("0 ")
    ) + "."


# ---- hardening table ----
# Generic OPNsense hardening content, key names confirmed against the
# lab-derived fixture (docs/api-samples/config_scrubbed.xml) or OPNsense core
# source (system_advanced_admin.php, webgui.inc, Firewall/Filter.xml).
# Entries duplicating run_checks (HTTP protocol, SSH root/WAN) are omitted.
# `risky(value, flat)`: value is the leaf value or None when absent; absent
# semantics follow the OPNsense default for that key.


@dataclass(frozen=True)
class HardeningRule:
    id: str
    section: str
    path: str                     # full path from the config root
    risky: Callable[[str | None, dict], bool]
    severity: str
    title: str
    detail: str
    fix_steps: tuple[str, ...] = field(default=())


def _resolver_on(flat: dict) -> bool:
    return _truthy(flat.get("OPNsense/unboundplus/general/enabled"))


HARDENING_RULES: tuple[HardeningRule, ...] = (
    HardeningRule(
        id="HTTP_REDIRECT_OFF", section="administration",
        path="system/webgui/disablehttpredirect",
        risky=lambda v, f: _truthy(v),  # default: redirect rule present
        severity="medium",
        title="Web GUI HTTP-to-HTTPS redirect disabled",
        detail="The implicit port-80 redirect to the HTTPS GUI is disabled;"
        " plain-HTTP requests are no longer forced onto TLS.",
        fix_steps=("System → Settings → Administration: uncheck 'Disable web"
                   " GUI redirect rule', Save.",),
    ),
    HardeningRule(
        id="REFERRER_CHECK_OFF", section="administration",
        path="system/webgui/nohttpreferercheck",
        risky=lambda v, f: _truthy(v),  # default: check enabled
        severity="medium",
        title="Web GUI HTTP referrer check disabled",
        detail="HTTP_REFERER enforcement is off, weakening the GUI's"
        " cross-site request forgery defences.",
        fix_steps=("System → Settings → Administration: uncheck 'Disable"
                   " HTTP_REFERER enforcement check', Save.",),
    ),
    HardeningRule(
        id="DNS_REBIND_CHECK_OFF", section="administration",
        path="system/webgui/nodnsrebindcheck",
        risky=lambda v, f: _truthy(v),  # default: check enabled
        severity="medium",
        title="Web GUI DNS rebinding check disabled",
        detail="DNS rebinding protection is off; a hostile web page can"
        " resolve its own hostname to the firewall and drive the GUI.",
        fix_steps=("System → Settings → Administration: uncheck 'Disable DNS"
                   " Rebinding Checks' (or list alternate hostnames), Save.",),
    ),
    HardeningRule(
        id="SESSION_TIMEOUT_LONG", section="administration",
        path="system/webgui/session_timeout",
        # minutes; absent = stock default 240 (4 h). Only a parseable value
        # above the default is risky.
        risky=lambda v, f: v is not None and v.isdigit() and int(v) > 240,
        severity="medium",
        title="Admin session timeout longer than 4 hours",
        detail="A long Web GUI session timeout leaves unattended admin"
        " sessions usable for hours after walk-away.",
        fix_steps=("System → Settings → Administration: set 'Session timeout'"
                   " to 240 minutes or less, Save.",),
    ),
    HardeningRule(
        id="CONSOLE_MENU_ON", section="administration",
        path="system/disableconsolemenu",
        # stock default: console menu enabled (absent/falsy = risky).
        risky=lambda v, f: not _truthy(v),
        severity="low",
        title="Console menu enabled",
        detail="The local console offers a configuration menu; anyone with"
        " physical/console access reaches it before the authentication"
        " layers of the GUI apply.",
        fix_steps=("System → Settings → Administration: enable 'Password"
                   " protect the console menu' / disable the console menu,"
                   " Save.",),
    ),
    HardeningRule(
        id="DNS_OVERRIDE_ON", section="administration",
        path="system/dnsallowoverride",
        # absent/0 = override off (safe); 1 = DHCP/PPP may replace resolvers.
        risky=lambda v, f: _truthy(v),
        severity="low",
        title="DNS servers may be overridden by DHCP/PPP",
        detail="The upstream (WAN DHCP/PPP) can replace the configured DNS"
        " servers, handing resolution control to the upstream network.",
        fix_steps=("System → Settings → General: uncheck 'Allow DNS server"
                   " list to be overridden by DHCP/PPP on WAN', Save.",),
    ),
    HardeningRule(
        id="ANTILOCKOUT_OFF", section="firewall_rules",
        path="OPNsense/Firewall/Filter/general/no_antilockout",
        risky=lambda v, f: _truthy(v),  # default 0: anti-lockout active
        severity="medium",
        title="Anti-lockout rule disabled",
        detail="The automatic anti-lockout rule is off; a rule mistake can"
        " permanently lock administrators out of the Web GUI/SSH.",
        fix_steps=("Firewall → Settings → Advanced: re-enable 'Anti-lockout',"
                   " Save and Apply (keep a narrow admin allow rule instead"
                   " if this was deliberate).",),
    ),
    HardeningRule(
        id="DNSSEC_OFF", section="services",
        path="OPNsense/unboundplus/general/dnssec",
        # default 0 (off); only relevant while the resolver is enabled.
        risky=lambda v, f: _resolver_on(f) and not _truthy(v),
        severity="low",
        title="DNS resolver does not validate DNSSEC",
        detail="Unbound runs without DNSSEC validation, so spoofed/poisoned"
        " upstream answers are accepted.",
        fix_steps=("Services → Unbound DNS → General: enable 'Enable DNSSEC"
                   " Support', Apply.",),
    ),
    HardeningRule(
        id="DNS_HIDE_IDENTITY_OFF", section="services",
        path="OPNsense/unboundplus/advanced/hideidentity",
        risky=lambda v, f: _resolver_on(f) and not _truthy(v),  # default 0
        severity="low",
        title="DNS resolver reveals its identity",
        detail="Unbound answers id.server/hostname.bind probes, fingerprinting"
        " the resolver for targeted attacks.",
        fix_steps=("Services → Unbound DNS → Advanced: enable 'Hide Identity',"
                   " Apply.",),
    ),
    HardeningRule(
        id="DNS_HIDE_VERSION_OFF", section="services",
        path="OPNsense/unboundplus/advanced/hideversion",
        risky=lambda v, f: _resolver_on(f) and not _truthy(v),  # default 0
        severity="low",
        title="DNS resolver reveals its version",
        detail="Unbound answers version.server/version.bind probes, exposing"
        " the exact software version to anyone who asks.",
        fix_steps=("Services → Unbound DNS → Advanced: enable 'Hide Version',"
                   " Apply.",),
    ),
)


def _lookup(flat: dict, path: str) -> tuple[str | None, str]:
    """Exact path, else the unique suffix match (root-name variations)."""
    if path in flat:
        return flat[path], path
    suffix = "/" + path
    for key in flat:
        if key.endswith(suffix):
            return flat[key], key
    return None, path


def run_hardening(flat: dict) -> list[Finding]:
    """Data-driven deterministic checks over the whole flat config."""
    findings = []
    for rule in HARDENING_RULES:
        value, path = _lookup(flat, rule.path)
        if rule.risky(value, flat):
            findings.append(Finding(
                id=rule.id,
                severity=rule.severity,
                title=rule.title,
                detail=rule.detail,
                rule_ref=path,
                fix_steps=list(rule.fix_steps),
            ))
    return findings


# ---- disabled items are always low ----

def disabled_prefixes(flat: dict) -> frozenset[str]:
    """Item prefixes (rule/alias/service/interface/user) that are disabled."""
    prefixes: set[str] = set()
    for path, value in flat.items():
        tag = path.rsplit("/", 1)[-1]
        prefix = path[: -(len(tag) + 1)]
        if tag == "enabled" and not _truthy(value):
            prefixes.add(prefix)
        elif tag == "disabled" and _truthy(value):
            prefixes.add(prefix)
        elif tag == "enable" and not _truthy(value):
            prefixes.add(prefix)
    return frozenset(prefixes)


def is_disabled_path(path: str, prefixes: frozenset[str]) -> bool:
    return any(
        path == p or path.startswith(p + "/") or path.startswith(p + "[")
        for p in prefixes
    )


def clamp_to_low(findings: list[Finding], prefixes: frozenset[str]) -> list[Finding]:
    """Anything disabled can only produce low-severity findings."""
    out = []
    for finding in findings:
        if is_disabled_path(finding.rule_ref, prefixes):
            finding = finding.model_copy(update={"severity": "low"})
        out.append(finding)
    return out


def disabled_rule_findings(summary: ConfigSummary) -> list[Finding]:
    """Run the exposure checks (any→any, WAN mgmt) on DISABLED rules too:
    severity forced low, id suffix ``-DISABLED``, title suffix
    " (disabled rule)". The unlogged-WAN-pass check stays enabled-only."""
    disabled_refs = {r.ref for r in summary.rules if not r.enabled}
    if not disabled_refs:
        return []
    probe = summary.model_copy(deep=True)
    for rule in probe.rules:
        rule.enabled = True
    findings = []
    for finding in run_checks(probe):
        if (
            finding.id.split("-")[0] in ("ANY_ANY", "WAN_MGMT")
            and finding.rule_ref in disabled_refs
        ):
            findings.append(Finding(
                id=finding.id + "-DISABLED",
                severity="low",
                title=finding.title + " (disabled rule)",
                detail="This rule is disabled today; enabling it would expose"
                " the following: " + finding.detail,
                rule_ref=finding.rule_ref,
                fix_steps=list(finding.fix_steps),
            ))
    return findings


def headline_risk(findings: list[Finding]) -> str:
    """Headline: highest severity among ENABLED-subject deterministic
    findings (disabled findings are excluded); none → low."""
    enabled = [f for f in findings if not f.id.endswith("-DISABLED")]
    return max(
        (f.severity for f in enabled),
        key=_SEVERITY_RANK.__getitem__, default="low",
    )


# ---- section inventories / per-section model review helpers ----

# users_groups reaches the model as names + privilege lists only.
USERS_ALLOWED_LEAVES = frozenset({
    "name", "priv", "uid", "gid", "member", "scope", "disabled", "descr",
})

_SIGNAL_WORDS = (
    "enabled", "disabled", "protocol", "port", "interface", "action", "pass",
    "redirect", "check", "timeout", "root", "dns", "ssl", "http", "ssh",
    "login", "mode", "type", "content",
)

CHANGE_SECTION_CAP = 6
MAX_OBSERVATIONS_PER_SECTION = 8


def section_inventory(flat: dict) -> dict[str, list[dict]]:
    """Non-empty sections in canonical order → [{path, value}…] (doc order)."""
    inventory: dict[str, list[dict]] = {}
    for path, value in flat.items():
        inventory.setdefault(section_of(path), []).append(
            {"path": path, "value": value}
        )
    return {s: inventory[s] for s in SECTIONS if s in inventory}


def _signal_score(path: str) -> int:
    lowered = path.lower()
    return sum(1 for word in _SIGNAL_WORDS if word in lowered)


def section_settings_for_review(
    flat: dict, section: str, max_entries: int
) -> tuple[list[dict], int]:
    """(entries capped highest-signal-first, total before cap)."""
    entries = [
        {"path": path, "value": value}
        for path, value in flat.items()
        if section_of(path) == section
    ]
    if section == "users_groups":
        entries = [
            e for e in entries
            if e["path"].rsplit("/", 1)[-1] in USERS_ALLOWED_LEAVES
        ]
    total = len(entries)
    entries.sort(key=lambda e: (-_signal_score(e["path"]), e["path"]))
    return entries[: max(0, max_entries)], total


def validate_observations(
    observations: list, allowed_paths: set[str], prefixes: frozenset[str]
) -> list[dict]:
    """Python-side validation (Part D3): unknown paths dropped, severity
    clamped to low/medium/high (low when the cited item is disabled), text
    lengths capped, at most 8 observations per section."""
    out = []
    for obs in observations:
        if not isinstance(obs, dict):
            continue
        path = str(obs.get("path") or "")
        if path not in allowed_paths:
            continue
        severity = obs.get("severity")
        if severity not in ("low", "medium", "high"):
            severity = "low"
        if is_disabled_path(path, prefixes):
            severity = "low"
        out.append({
            "title": str(obs.get("title") or "")[:120],
            "path": path[:300],
            "severity": severity,
            "detail": str(obs.get("detail") or "")[:500],
            "ui_path": str(obs.get("ui_path") or "")[:120],
        })
        if len(out) >= MAX_OBSERVATIONS_PER_SECTION:
            break
    return out