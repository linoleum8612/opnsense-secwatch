"""Config auditor: scrubber, allowlisted summary, deterministic checks, deep
review, snapshots and structured diff (ARCHITECTURE §5, §6, §7).

The RAW config XML is NEVER sent to any LLM: the scrubber redacts secrets, the
summary builder extracts allowlisted fields only, and the LLM sees just that
``ConfigSummary`` JSON plus deterministic findings. Read-only: fix steps are
manual OPNsense UI instructions, nothing is ever written to the firewall.
"""

from __future__ import annotations

import json
import logging
import re
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app import db
from app.config import Settings
from app.lemonade import LemonadeClient, LemonadeError, LLMBudgetExceeded
from app.prompts import (
    AUDIT_DIFF_SYSTEM,
    AUDIT_REVIEW_SYSTEM,
    AUDIT_SECTION_SYSTEM,
    AuditDiffNarration,
    AuditReview,
    SectionReview,
    build_audit_user,
    build_diff_user,
    build_section_user,
)

logger = logging.getLogger(__name__)


class ConfigParseError(ValueError):
    """config.xml is not parseable/safe XML — raw text is never passed onward."""


class NoBaselineError(ValueError):
    """Change audit requested but the latest audit has no flat snapshot."""


class ConfigTooLarge(ConfigParseError):
    """config.xml is over MAX_CONFIG_BYTES (§14) — mapped to HTTP 413."""


# §14 hostile input: cap the payload and refuse DTDs/entities BEFORE parsing
# (billion-laughs / XXE). ElementTree does not expand external entities, but a
# declared internal entity can still blow up memory — reject the whole class.
MAX_CONFIG_BYTES = 5 * 1024 * 1024
_DTD_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)


def guard_config(xml: str) -> None:
    """Size + DTD/entity guard. Raises ConfigParseError (never leaks the XML)."""
    if len(xml.encode("utf-8", errors="replace")) > MAX_CONFIG_BYTES:
        raise ConfigTooLarge("config.xml exceeds the 5 MB limit")
    if _DTD_RE.search(xml):
        raise ConfigParseError("config.xml contains a DTD/entity declaration")


# ---- scrubber (§5) ----

# Specific secret-tag patterns; over-redaction acceptable, misses are not.
_SECRET_NAME_RE = re.compile(
    r"password|passwd|passphrase|(^|_)pass$|secret|key$|apikeys?"
    r"|authorizedkeys|prefetchkey|crt|prv|hash|psk|cert|token|community|bcrypt|salt",
    re.IGNORECASE,
)
# Benign allowlist: values keep flowing into the summary if allowlisted.
_BENIGN_TAGS = frozenset({"passthrough_networks"})
_BENIGN_PREFIX_RE = re.compile(r"^bypass", re.IGNORECASE)
_B64_RE = re.compile(r"[A-Za-z0-9+/=\s]+")

REDACTED = "[REDACTED]"


class ScrubReport(BaseModel):
    redacted_count: int = 0
    redacted_tags: list[str] = Field(default_factory=list)  # tag names, NEVER values


def _is_secret_name(name: str) -> bool:
    if name.lower() in _BENIGN_TAGS or _BENIGN_PREFIX_RE.match(name):
        return False
    return bool(_SECRET_NAME_RE.search(name))


def _is_secret_text(text: str | None) -> bool:
    if not text or not text.strip() or text.strip() == REDACTED:
        return False
    stripped = text.strip()
    if stripped.startswith("-----BEGIN"):
        return True
    compact = re.sub(r"\s+", "", stripped)
    return len(compact) >= 200 and _B64_RE.fullmatch(stripped) is not None


def scrub_config(xml: str) -> tuple[str, ScrubReport]:
    """Redact secret leaf values/attributes and PEM/base64 blobs in-place on
    the parsed tree. Containers (keyPairs/StaticKeys/apikeys with children)
    are handled by recursion over every element. Malformed XML raises
    ConfigParseError so raw text never travels onward. Oversized payloads and
    DTD/entity declarations are rejected BEFORE parsing (§14)."""
    guard_config(xml)
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        raise ConfigParseError("config.xml is not parseable XML") from None
    count = 0
    tags: set[str] = set()
    for elem in root.iter():
        leaf = len(elem) == 0
        if leaf and elem.text and elem.text.strip() and elem.text.strip() != REDACTED:
            if _is_secret_name(elem.tag) or _is_secret_text(elem.text):
                elem.text = REDACTED
                count += 1
                tags.add(elem.tag)
        for attr, value in list(elem.attrib.items()):
            if value and value != REDACTED and _is_secret_name(attr):
                elem.set(attr, REDACTED)
                count += 1
                tags.add(attr)
    return ET.tostring(root, encoding="unicode"), ScrubReport(
        redacted_count=count, redacted_tags=sorted(tags)
    )


# ---- allowlisted summary (§5) — ONLY these fields ever reach an LLM ----

def _cap(value) -> str:
    return ("" if value is None else str(value))[:200]


def _text(elem: ET.Element | None, path: str) -> str:
    if elem is None:
        return ""
    found = elem.find(path)
    return (found.text or "").strip() if found is not None and found.text else ""


def _truthy(value) -> bool:
    return str(value or "").strip().lower() in {"1", "enabled", "yes", "on", "true"}


class WebGuiSummary(BaseModel):
    protocol: str = ""
    port: str = ""
    interfaces: str = ""


class SshSummary(BaseModel):
    enabled: bool = False
    permitrootlogin: bool = False
    interfaces: str = ""


class SystemSummary(BaseModel):
    hostname: str = ""
    webgui: WebGuiSummary = Field(default_factory=WebGuiSummary)
    ssh: SshSummary = Field(default_factory=SshSummary)


class InterfaceSummary(BaseModel):
    id: str = ""
    descr: str = ""
    device: str = ""
    ipaddr: str = ""
    subnet: str = ""
    blockbogons: bool = False
    blockpriv: bool = False


class RuleSummary(BaseModel):
    ref: str = ""                       # MVC uuid or legacy tracker/index
    tree: Literal["mvc", "legacy"] = "mvc"
    enabled: bool = False
    sequence: int | None = None
    action: str = ""
    interface: str = ""
    direction: str = ""
    ipprotocol: str = ""
    protocol: str = ""
    source: str = ""
    source_not: bool = False
    source_port: str = ""
    destination: str = ""
    destination_not: bool = False
    destination_port: str = ""
    quick: bool = False
    log: bool = False
    descr: str = ""


class AliasSummary(BaseModel):
    name: str = ""
    type: str = ""
    enabled: bool = False
    content_count: int = 0
    empty: bool = True
    referenced_by: list[str] = Field(default_factory=list)
    # Port-alias contents so exposure checks resolve alias port specs.
    # exclude=True: never part of any model_dump() → LLM payloads/cache keys
    # and stored snapshots stay unchanged.
    content: str = Field(default="", exclude=True)


class NatSummary(BaseModel):
    outbound_mode: str = ""


class FirmwareSummary(BaseModel):
    status: str = ""
    needs_reboot: bool = False
    upgrade_count: int = 0
    new_packages: list[str] = Field(default_factory=list)
    # Pending-logic inputs. exclude=True keeps every model_dump() (LLM
    # payloads → cache keys, stored snapshots, structured diffs) byte-identical
    # to before; the raw facts remain available in firmware_json.
    upgrade_major_version: str = Field(default="", exclude=True)
    last_check: str = Field(default="", exclude=True)


class ConfigSummary(BaseModel):
    system: SystemSummary = Field(default_factory=SystemSummary)
    interfaces: list[InterfaceSummary] = Field(default_factory=list)
    rules: list[RuleSummary] = Field(default_factory=list)
    aliases: list[AliasSummary] = Field(default_factory=list)
    nat: NatSummary = Field(default_factory=NatSummary)
    firmware: FirmwareSummary | None = None


def _int_or_none(value: str) -> int | None:
    try:
        return int(value.strip())
    except (ValueError, AttributeError):
        return None


def _legacy_endpoint(rule: ET.Element, name: str) -> tuple[str, str]:
    """Legacy <source>/<destination>: <any/> | <network> | <address>, <port>."""
    elem = rule.find(name)
    if elem is None:
        return "any", ""
    if elem.find("any") is not None:
        value = "any"
    else:
        value = (
            _text(elem, "network") or _text(elem, "address") or "any"
        )
    return value, _text(elem, "port")


def _parse_mvc_rule(elem: ET.Element) -> RuleSummary:
    return RuleSummary(
        ref=_cap(elem.get("uuid", "")),
        tree="mvc",
        enabled=_truthy(_text(elem, "enabled")),
        sequence=_int_or_none(_text(elem, "sequence")),
        action=_cap(_text(elem, "action")).lower(),
        interface=_cap(_text(elem, "interface")).lower(),
        direction=_cap(_text(elem, "direction")).lower(),
        ipprotocol=_cap(_text(elem, "ipprotocol")).lower(),
        protocol=_cap(_text(elem, "protocol")).lower(),
        source=_cap(_text(elem, "source_net")),
        source_not=_truthy(_text(elem, "source_not")),
        source_port=_cap(_text(elem, "source_port")),
        destination=_cap(_text(elem, "destination_net")),
        destination_not=_truthy(_text(elem, "destination_not")),
        destination_port=_cap(_text(elem, "destination_port")),
        quick=_truthy(_text(elem, "quick")),
        log=_truthy(_text(elem, "log")),
        descr=_cap(_text(elem, "description") or _text(elem, "descr")),
    )


def _parse_legacy_rule(elem: ET.Element, index: int) -> RuleSummary:
    source, source_port = _legacy_endpoint(elem, "source")
    destination, destination_port = _legacy_endpoint(elem, "destination")
    return RuleSummary(
        ref=_cap(_text(elem, "tracker") or f"legacy-{index}"),
        tree="legacy",
        enabled=elem.find("disabled") is None,
        sequence=index,
        action=_cap(_text(elem, "type")).lower(),
        interface=_cap(_text(elem, "interface")).lower(),
        direction="in",  # legacy interface rules are inbound
        ipprotocol=_cap(_text(elem, "ipprotocol") or "inet").lower(),
        protocol=_cap(_text(elem, "protocol")).lower(),
        source=_cap(source),
        source_port=_cap(source_port),
        destination=_cap(destination),
        destination_port=_cap(destination_port),
        quick=elem.find("quick") is not None,
        log=elem.find("log") is not None,
        descr=_cap(_text(elem, "descr")),
    )


def _build_firmware(firmware: dict | None) -> FirmwareSummary | None:
    if firmware is None:
        return None
    packages = firmware.get("new_packages") or []
    names = [
        _cap(p.get("name") if isinstance(p, dict) else p) for p in packages
    ]
    return FirmwareSummary(
        status=_cap(firmware.get("status")),
        needs_reboot=_truthy(firmware.get("needs_reboot")),
        upgrade_count=len(firmware.get("upgrade_packages") or []),
        new_packages=names,
        upgrade_major_version=_cap(firmware.get("upgrade_major_version")),
        last_check=_cap(firmware.get("last_check")),
    )


def build_summary(scrubbed_xml: str, firmware: dict | None) -> ConfigSummary:
    """Allowlisted facts only — both rule trees (26.7 MVC + legacy <filter>)."""
    try:
        root = ET.fromstring(scrubbed_xml)
    except ET.ParseError:
        raise ConfigParseError("scrubbed config is not parseable XML") from None

    system_el = root.find("system")
    webgui_el = system_el.find("webgui") if system_el is not None else None
    ssh_el = system_el.find("ssh") if system_el is not None else None
    system = SystemSummary(
        hostname=_cap(_text(system_el, "hostname")),
        webgui=WebGuiSummary(
            protocol=_cap(_text(webgui_el, "protocol")).lower(),
            port=_cap(_text(webgui_el, "port")),
            interfaces=_cap(_text(webgui_el, "interfaces")),
        ),
        ssh=SshSummary(
            enabled=_truthy(_text(ssh_el, "enabled")),
            permitrootlogin=_truthy(_text(ssh_el, "permitrootlogin")),
            interfaces=_cap(_text(ssh_el, "interfaces")).lower(),
        ),
    )

    interfaces: list[InterfaceSummary] = []
    interfaces_el = root.find("interfaces")
    if interfaces_el is not None:
        for iface_el in interfaces_el:
            interfaces.append(InterfaceSummary(
                id=_cap(iface_el.tag).lower(),
                descr=_cap(_text(iface_el, "descr")),
                device=_cap(_text(iface_el, "if")),
                ipaddr=_cap(_text(iface_el, "ipaddr")),
                subnet=_cap(_text(iface_el, "subnet")),
                blockbogons=_truthy(_text(iface_el, "blockbogons")),
                blockpriv=_truthy(_text(iface_el, "blockpriv")),
            ))

    rules = [
        _parse_mvc_rule(el)
        for el in root.findall("./OPNsense/Firewall/Filter/rules/rule")
    ]
    rules += [
        _parse_legacy_rule(el, idx)
        for idx, el in enumerate(root.findall("./filter/rule"))
    ]

    aliases: list[AliasSummary] = []
    for alias_el in root.findall("./OPNsense/Firewall/Alias/aliases/alias"):
        name = _cap(_text(alias_el, "name"))
        content = _text(alias_el, "content")
        entries = [p.strip() for p in re.split(r"[,\n]", content) if p.strip()]
        referenced_by = []
        for rule in rules:
            tokens = {
                tok.strip()
                for field in (rule.source, rule.source_port,
                              rule.destination, rule.destination_port)
                for tok in field.split(",")
                if tok.strip()
            }
            if name and name in tokens:
                referenced_by.append(rule.ref)
        aliases.append(AliasSummary(
            name=name,
            type=_cap(_text(alias_el, "type")),
            enabled=_truthy(_text(alias_el, "enabled")),
            content_count=len(entries),
            empty=not entries,
            referenced_by=referenced_by,
            content=content[:500],
        ))

    return ConfigSummary(
        system=system,
        interfaces=interfaces,
        rules=rules,
        aliases=aliases,
        nat=NatSummary(outbound_mode=_cap(_text(root, "nat/outbound/mode"))),
        firmware=_build_firmware(firmware),
    )


# ---- deterministic checks (§5) ----

Severity = Literal["low", "medium", "high", "critical"]
_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class Finding(BaseModel):
    id: str
    severity: Severity
    title: str
    detail: str
    rule_ref: str = ""
    fix_steps: list[str] = Field(default_factory=list)

    @field_validator("title", "detail", mode="before")
    @classmethod
    def _bounded(cls, v):
        return ("" if v is None else str(v))[:1000]


def _is_any(value: str) -> bool:
    return value.strip().lower() in ("", "any")


def _ref8(ref: str) -> str:
    return ref[:8]


def _ifaces(rule: RuleSummary) -> list[str]:
    return [p.strip() for p in rule.interface.split(",") if p.strip()]


def _on_wan(rule: RuleSummary) -> bool:
    ifaces = _ifaces(rule)
    return not ifaces or "wan" in ifaces  # empty interface list = all interfaces


def _inbound_pass(rule: RuleSummary) -> bool:
    return (
        rule.enabled
        and rule.action == "pass"
        and rule.direction in ("", "in")
    )


_SERVICE_PORTS = {
    "ssh": 22, "telnet": 23, "ftp": 21, "http": 80, "https": 443,
    "rdp": 3389, "ms-rdp": 3389,
}
MGMT_PORTS = frozenset({22, 80, 443, 3389, 8443, 23, 21})


def _webgui_port(summary: ConfigSummary) -> int:
    port = _int_or_none(summary.system.webgui.port)
    if port is not None:
        return port
    return 80 if summary.system.webgui.protocol == "http" else 443


def _port_ranges(spec: str) -> list[tuple[int, int]] | None:
    """None = any port. Unresolvable tokens (alias names) yield no ranges."""
    spec = spec.strip().lower()
    if _is_any(spec):
        return None
    ranges = []
    for token in re.split(r"[,\s]+", spec):
        if token in _SERVICE_PORTS:
            ranges.append((_SERVICE_PORTS[token], _SERVICE_PORTS[token]))
        elif m := re.fullmatch(r"(\d+)[:\-](\d+)", token):
            ranges.append((int(m.group(1)), int(m.group(2))))
        elif token.isdigit():
            ranges.append((int(token), int(token)))
    return ranges


def _expand_port_aliases(spec: str, port_aliases: dict[str, str]) -> str:
    """Replace alias-name tokens in a port spec with the alias contents
    (recursively, cycle-safe, depth-capped). Non-port tokens pass through —
    the rules must judge aliased ports exactly like literal ones."""
    seen: set[str] = set()
    for _ in range(5):
        tokens = [t for t in re.split(r"[,\s]+", spec.strip()) if t]
        expanded: list[str] = []
        changed = False
        for token in tokens:
            if token in port_aliases and token not in seen:
                seen.add(token)
                expanded.append(port_aliases[token])
                changed = True
            else:
                expanded.append(token)
        spec = ",".join(expanded)
        if not changed:
            break
    return spec


def _matching_ports(spec: str, ports) -> list[int]:
    ranges = _port_ranges(spec)
    if ranges is None:
        return sorted(ports)
    return sorted({p for p in ports for lo, hi in ranges if lo <= p <= hi})


def _is_firewall_dest(value: str, summary: ConfigSummary) -> bool:
    value = value.strip().lower()
    if value in {"wanip", "wan address", "(self)", "this firewall", "__self"}:
        return True
    wan = next((i for i in summary.interfaces if i.id == "wan"), None)
    return bool(wan and wan.ipaddr and value == wan.ipaddr.lower())


def _covers_scalar(broader: str, narrower: str) -> bool:
    return _is_any(broader) or broader.strip().lower() == narrower.strip().lower()


def _covers_ports(broader: str, narrower: str) -> bool:
    b = _port_ranges(broader)
    if b is None:
        return True
    n = _port_ranges(narrower)
    if n is None or not n:
        return False
    return all(any(lo <= nlo and nhi <= hi for lo, hi in b) for nlo, nhi in n)


def _covers(earlier: RuleSummary, later: RuleSummary) -> bool:
    """Earlier rule fully covers the later one's match fields."""
    return (
        _covers_scalar(earlier.ipprotocol, later.ipprotocol)
        and _covers_scalar(earlier.protocol, later.protocol)
        and earlier.source_not == later.source_not
        and earlier.destination_not == later.destination_not
        and _covers_scalar(earlier.source, later.source)
        and _covers_scalar(earlier.destination, later.destination)
        and _covers_ports(earlier.source_port, later.source_port)
        and _covers_ports(earlier.destination_port, later.destination_port)
    )


def _match_key(rule: RuleSummary) -> tuple:
    return (
        rule.interface, rule.direction, rule.ipprotocol, rule.protocol,
        rule.source.lower(), rule.source_not, rule.source_port.lower(),
        rule.destination.lower(), rule.destination_not,
        rule.destination_port.lower(), rule.action,
    )


def run_checks(summary: ConfigSummary) -> list[Finding]:
    findings: list[Finding] = []
    add = findings.append
    mgmt_ports = MGMT_PORTS | {_webgui_port(summary)}
    port_aliases = {
        a.name: a.content for a in summary.aliases
        if a.name and a.type == "port" and a.enabled and a.content
    }

    for rule in summary.rules:
        ref = rule.ref
        iface_label = (rule.interface or "all").upper()
        rules_path = f"Firewall → Rules → {iface_label}"

        # (1) any → any pass
        if (
            _inbound_pass(rule)
            and _is_any(rule.source) and _is_any(rule.destination)
            and not rule.source_not and not rule.destination_not
        ):
            ifaces = _ifaces(rule)
            external = not ifaces or any(i != "lan" for i in ifaces)  # WAN/OPT/all
            add(Finding(
                id=f"ANY_ANY-{_ref8(ref)}",
                severity="critical" if external else "high",
                title=f"Any-to-any pass rule on {iface_label}",
                detail=(
                    f"Rule {ref} passes traffic from any source to any destination"
                    f" on {iface_label} — effectively disables the firewall for"
                    " that direction."
                ),
                rule_ref=ref,
                fix_steps=[
                    f"{rules_path}: edit rule '{rule.descr or ref}' and restrict"
                    " Source to the specific networks/hosts that need access.",
                    f"{rules_path}: restrict Destination and Destination port to"
                    " the intended service, then Save and Apply.",
                ],
            ))

        # (2) WAN-exposed management ports
        if (
            _inbound_pass(rule) and _on_wan(rule)
            and (_is_any(rule.destination) or _is_firewall_dest(rule.destination, summary))
            and not rule.destination_not
        ):
            exposed = _matching_ports(
                _expand_port_aliases(rule.destination_port, port_aliases),
                mgmt_ports,
            )
            if exposed:
                add(Finding(
                    id=f"WAN_MGMT-{_ref8(ref)}",
                    severity="high",
                    title=f"Management port(s) {exposed} reachable from WAN",
                    detail=(
                        f"Rule {ref} passes WAN traffic to management port(s)"
                        f" {', '.join(map(str, exposed))} on the firewall or any"
                        " destination. Exposed admin services invite brute-force."
                    ),
                    rule_ref=ref,
                    fix_steps=[
                        f"{rules_path}: restrict Source on rule '{rule.descr or ref}'"
                        " to a trusted admin alias/VPN network instead of any.",
                        "System → Settings → Administration: keep the WebGUI bound"
                        " to LAN interfaces only.",
                    ],
                ))

        # (9) enabled WAN pass rules without logging (INFO-level, stock default)
        if _inbound_pass(rule) and _on_wan(rule) and not rule.log:
            add(Finding(
                id=f"WAN_PASS_NOLOG-{_ref8(ref)}",
                severity="low",
                title=f"WAN pass rule {ref} does not log",
                detail=(
                    "Stock OPNsense does not log passed traffic unless rule"
                    " logging is enabled (log=0 here). This limits live detection:"
                    " the monitor only sees blocked flows for this rule."
                ),
                rule_ref=ref,
                fix_steps=[
                    f"{rules_path}: edit rule '{rule.descr or ref}', enable"
                    " 'Log packets that are handled by this rule', Save and Apply.",
                ],
            ))

    # (3) WebGUI over plain HTTP
    if summary.system.webgui.protocol == "http":
        add(Finding(
            id="HTTP_WEBGUI-webgui",
            severity="high",
            title="Web GUI served over plain HTTP",
            detail=(
                "The administration GUI uses http — credentials and session"
                " cookies travel unencrypted."
            ),
            rule_ref="webgui",
            fix_steps=[
                "System → Settings → Administration: set Protocol to HTTPS.",
                "System → Trust → Certificates: assign a valid certificate to"
                " the Web GUI, then Save.",
            ],
        ))

    # (4) SSH root login / WAN listening
    ssh = summary.system.ssh
    if ssh.enabled and ssh.permitrootlogin:
        add(Finding(
            id="SSH_ROOT-ssh",
            severity="medium",
            title="SSH permits direct root login",
            detail="Secure Shell is enabled with 'Permit root user login' on.",
            rule_ref="ssh",
            fix_steps=[
                "System → Settings → Administration → Secure Shell: disable"
                " 'Permit root user login'; use a named admin account with sudo.",
            ],
        ))
    if ssh.enabled and (not ssh.interfaces.strip() or "wan" in ssh.interfaces):
        add(Finding(
            id="SSH_WAN-ssh",
            severity="high",
            title="SSH listens on WAN",
            detail=(
                "Secure Shell listens on "
                + (ssh.interfaces or "all interfaces (including WAN)")
                + " — reachable from the internet if a pass rule allows it."
            ),
            rule_ref="ssh",
            fix_steps=[
                "System → Settings → Administration → Secure Shell: set"
                " 'Listen Interfaces' to LAN (or a management VLAN) only.",
            ],
        ))

    # (5) WAN bogon/private blocking
    wan = next((i for i in summary.interfaces if i.id == "wan"), None)
    if wan is not None:
        if not wan.blockbogons:
            add(Finding(
                id="WAN_BLOCKBOGONS-wan",
                severity="medium",
                title="WAN does not block bogon networks",
                detail="Block bogon networks is disabled on WAN.",
                rule_ref="wan",
                fix_steps=[
                    "Interfaces → WAN: enable 'Block bogon networks', Save and Apply.",
                ],
            ))
        if not wan.blockpriv:
            add(Finding(
                id="WAN_BLOCKPRIV-wan",
                severity="low",
                title="WAN does not block private networks",
                detail=(
                    "Block private networks is disabled on WAN. Enable it when the"
                    " upstream is public; keep it off if WAN itself is a private"
                    " transit network (e.g. lab/Double-NAT)."
                ),
                rule_ref="wan",
                fix_steps=[
                    "Interfaces → WAN: enable 'Block private networks' if WAN has"
                    " a public upstream, Save and Apply.",
                ],
            ))

    # (6) empty / unreferenced aliases
    for alias in summary.aliases:
        if alias.empty:
            add(Finding(
                id=f"ALIAS_EMPTY-{alias.name}",
                severity="low",
                title=f"Alias '{alias.name}' is empty",
                detail="An empty alias makes rules that use it match nothing.",
                rule_ref=alias.name,
                fix_steps=[
                    f"Firewall → Aliases: fill alias '{alias.name}' with its"
                    " intended entries or delete it.",
                ],
            ))
        elif not alias.referenced_by:
            add(Finding(
                id=f"ALIAS_UNUSED-{alias.name}",
                severity="low",
                title=f"Alias '{alias.name}' is not referenced by any rule",
                detail="Unused aliases are configuration noise.",
                rule_ref=alias.name,
                fix_steps=[
                    f"Firewall → Aliases: delete unused alias '{alias.name}'"
                    " or reference it from the intended rule.",
                ],
            ))

    # (7) duplicates & shadowed rules — per tree, in evaluation order
    for tree in ("mvc", "legacy"):
        tree_rules = [r for r in summary.rules if r.tree == tree]
        if tree == "mvc":
            tree_rules.sort(key=lambda r: (r.sequence if r.sequence is not None else 0, r.ref))
        seen: dict[tuple, str] = {}
        for rule in tree_rules:
            key = _match_key(rule)
            if key in seen:
                add(Finding(
                    id=f"DUP_RULE-{_ref8(rule.ref)}",
                    severity="low",
                    title=f"Rule {rule.ref} duplicates {seen[key]}",
                    detail="Identical match fields — the later rule never changes behaviour.",
                    rule_ref=rule.ref,
                    fix_steps=[
                        f"Firewall → Rules → {(rule.interface or 'all').upper()}:"
                        f" delete duplicate rule '{rule.descr or rule.ref}'.",
                    ],
                ))
            else:
                seen[key] = rule.ref
        active = [r for r in tree_rules if r.enabled]
        for idx, later in enumerate(active):
            for earlier in active[:idx]:
                if (
                    earlier.quick
                    and earlier.interface == later.interface
                    and earlier.direction == later.direction
                    and _covers(earlier, later)
                ):
                    add(Finding(
                        id=f"SHADOWED-{_ref8(later.ref)}",
                        severity="low",
                        title=f"Rule {later.ref} is shadowed by {earlier.ref}",
                        detail=(
                            f"Earlier quick {earlier.action} rule {earlier.ref} fully"
                            f" covers this rule's match on the same interface and"
                            " direction, so it never takes effect."
                        ),
                        rule_ref=later.ref,
                        fix_steps=[
                            f"Firewall → Rules → {(later.interface or 'all').upper()}:"
                            f" reorder, tighten rule {earlier.ref}, or delete the"
                            f" shadowed rule '{later.descr or later.ref}'.",
                        ],
                    ))
                    break  # one shadow finding per rule

    # (8) pending firmware — status, package lists, major upgrade or reboot
    fw = summary.firmware
    if fw is not None and (
        fw.status in ("update", "upgrade")
        or fw.upgrade_count or fw.new_packages
        or fw.upgrade_major_version or fw.needs_reboot
    ):
        bits = []
        if (fw.status in ("update", "upgrade")
                or fw.upgrade_count or fw.new_packages):
            bits.append(
                f"firmware updates pending ({fw.upgrade_count} update(s),"
                f" {len(fw.new_packages)} new package(s))"
            )
        if fw.upgrade_major_version:
            bits.append(f"a major upgrade to {fw.upgrade_major_version} is available")
        if fw.needs_reboot:
            bits.append("a reboot is required")
        if fw.last_check:
            bits.append(f"last checked {fw.last_check}")
        sentence = "; ".join(bits)
        add(Finding(
            id="FW_PENDING-firmware",
            severity="medium",
            title="Pending firmware updates",
            # upper-case the first letter only — never mangle the timestamp
            detail=sentence[:1].upper() + sentence[1:] + ".",
            rule_ref="firmware",
            fix_steps=[
                "System → Firmware → Status: check for updates.",
                "System → Firmware → Updates: apply the update (schedule a"
                " maintenance window; reboot if required).",
            ],
        ))

    return findings


# ---- structured diff (§5) — pure Python, no LLM ----

class FieldChange(BaseModel):
    old: Any = None
    new: Any = None


class ItemChange(BaseModel):
    key: str
    fields: dict[str, FieldChange] = Field(default_factory=dict)


class SetDiff(BaseModel):
    added: list[dict] = Field(default_factory=list)
    removed: list[dict] = Field(default_factory=list)
    changed: list[ItemChange] = Field(default_factory=list)

    def is_empty(self) -> bool:
        return not (self.added or self.removed or self.changed)


class FindingsDiff(BaseModel):
    added: list[dict] = Field(default_factory=list)
    resolved: list[dict] = Field(default_factory=list)


class AuditDiff(BaseModel):
    rules: SetDiff = Field(default_factory=SetDiff)
    aliases: SetDiff = Field(default_factory=SetDiff)
    interfaces: SetDiff = Field(default_factory=SetDiff)
    services: dict[str, FieldChange] = Field(default_factory=dict)
    firmware: FieldChange | None = None
    findings: FindingsDiff = Field(default_factory=FindingsDiff)

    def is_empty(self) -> bool:
        return (
            self.rules.is_empty() and self.aliases.is_empty()
            and self.interfaces.is_empty() and not self.services
            and self.firmware is None
            and not (self.findings.added or self.findings.resolved)
        )


def _set_diff(old_items: list, new_items: list, key: str) -> SetDiff:
    old_map = {getattr(item, key): item for item in old_items}
    new_map = {getattr(item, key): item for item in new_items}
    diff = SetDiff()
    for item in new_items:
        k = getattr(item, key)
        if k not in old_map:
            diff.added.append(item.model_dump())
        else:
            old_dump = old_map[k].model_dump()
            new_dump = item.model_dump()
            fields = {
                name: FieldChange(old=old_dump[name], new=new_dump[name])
                for name in new_dump
                if old_dump[name] != new_dump[name]
            }
            if fields:
                diff.changed.append(ItemChange(key=k, fields=fields))
    for item in old_items:
        if getattr(item, key) not in new_map:
            diff.removed.append(item.model_dump())
    return diff


def diff_summaries(old: ConfigSummary, new: ConfigSummary) -> AuditDiff:
    services: dict[str, FieldChange] = {}
    for service in ("webgui", "ssh"):
        old_dump = getattr(old.system, service).model_dump()
        new_dump = getattr(new.system, service).model_dump()
        for name in new_dump:
            if old_dump[name] != new_dump[name]:
                services[f"{service}.{name}"] = FieldChange(
                    old=old_dump[name], new=new_dump[name]
                )
    firmware = None
    old_fw = old.firmware.model_dump() if old.firmware else None
    new_fw = new.firmware.model_dump() if new.firmware else None
    if old_fw != new_fw:
        firmware = FieldChange(old=old_fw, new=new_fw)
    old_findings = {f.id: f for f in run_checks(old)}
    new_findings = {f.id: f for f in run_checks(new)}
    return AuditDiff(
        rules=_set_diff(old.rules, new.rules, "ref"),
        aliases=_set_diff(old.aliases, new.aliases, "name"),
        interfaces=_set_diff(old.interfaces, new.interfaces, "id"),
        services=services,
        firmware=firmware,
        findings=FindingsDiff(
            added=[f.model_dump() for fid, f in new_findings.items() if fid not in old_findings],
            resolved=[f.model_dump() for fid, f in old_findings.items() if fid not in new_findings],
        ),
    )


def templated_diff_text(diff: AuditDiff) -> str:
    """Plain-English fallback when the narration LLM call fails (or mock)."""
    parts = []
    for label, section, key in (
        ("rule", diff.rules, "ref"),
        ("alias", diff.aliases, "name"),
        ("interface", diff.interfaces, "id"),
    ):
        if section.added:
            refs = ", ".join(str(item.get(key, "?")) for item in section.added)
            parts.append(f"{len(section.added)} {label}(s) added ({refs})")
        if section.removed:
            refs = ", ".join(str(item.get(key, "?")) for item in section.removed)
            parts.append(f"{len(section.removed)} {label}(s) removed ({refs})")
        for change in section.changed:
            fields = ", ".join(change.fields)
            parts.append(f"{label} {change.key} changed ({fields})")
    for name, change in diff.services.items():
        parts.append(f"{name} changed from {change.old!r} to {change.new!r}")
    if diff.firmware is not None:
        parts.append("firmware status changed")
    if diff.findings.resolved:
        parts.append(f"{len(diff.findings.resolved)} finding(s) resolved")
    if diff.findings.added:
        parts.append(f"{len(diff.findings.added)} new finding(s)")
    if not parts:
        return "No changes since the previous audit."
    return "Configuration changes since the previous audit: " + "; ".join(parts) + "."


# ---- orchestration ----

def _post_validate_review(review: AuditReview, findings: list[Finding],
                          summary: ConfigSummary) -> dict:
    """Python-side validation of the LLM review (§6): unknown finding ids and
    unknown rule_refs are dropped, omitted findings get a fallback fix. The
    model's overall_risk is ADVISORY only: the caller stores it
    as model_overall_risk; the headline comes from deterministic findings."""
    data = review.model_dump()
    valid_ids = {f.id for f in findings}
    fixes = []
    seen_ids: set[str] = set()
    for fix in data["prioritized_fixes"]:
        if fix["finding_id"] in valid_ids and fix["finding_id"] not in seen_ids:
            seen_ids.add(fix["finding_id"])
            fixes.append(fix)
    valid_refs = {r.ref for r in summary.rules} | set(ConfigSummary.model_fields)
    data["additional_risks"] = [
        risk for risk in data["additional_risks"] if risk["rule_ref"] in valid_refs
    ]
    next_priority = max((f["priority"] for f in fixes), default=0) + 1
    for finding in findings:
        if finding.id not in seen_ids:
            first_step = finding.fix_steps[0] if finding.fix_steps else ""
            fixes.append({
                "finding_id": finding.id,
                "priority": next_priority,
                "ui_path": first_step.split(":")[0] if "→" in first_step else "",
                "steps": list(finding.fix_steps),
                "risk_if_ignored": finding.title,
            })
            next_priority += 1
    data["prioritized_fixes"] = fixes
    return data


class AuditService:
    def __init__(self, settings: Settings, db_path: str, lem: LemonadeClient):
        self.settings = settings
        self.db_path = db_path
        self.lem = lem
        self._diff_cache: dict[tuple[int, int], dict] = {}

    async def _review(self, summary: ConfigSummary, findings: list[Finding]) -> dict:
        try:
            result = await self.lem.chat_json(
                self.settings.deep_model,
                AUDIT_REVIEW_SYSTEM,
                build_audit_user(summary, findings),
                AuditReview,
                max_tokens=self.settings.audit_max_tokens,
                timeout=self.settings.deep_timeout_sec,
                reasoning_effort=self.settings.deep_reasoning_effort,
            )
        except LemonadeError as exc:
            # Deterministic findings must survive any LLM failure.
            logger.warning("audit review failed (%s)", type(exc).__name__)
            return {"error": type(exc).__name__}
        return _post_validate_review(result.parsed, findings, summary)

    async def _narrate(self, diff: AuditDiff) -> tuple[str, dict | None]:
        if diff.is_empty():
            return "No changes since the previous audit.", None  # zero LLM calls
        try:
            result = await self.lem.chat_json(
                self.settings.fast_model,
                AUDIT_DIFF_SYSTEM,
                build_diff_user(diff),
                AuditDiffNarration,
                max_tokens=self.settings.fast_max_tokens,
                timeout=30,
                reasoning_effort=self.settings.fast_reasoning_effort,
            )
        except LemonadeError as exc:
            logger.warning("diff narration failed (%s); templated fallback", type(exc).__name__)
            return templated_diff_text(diff), None
        narration = result.parsed.model_dump()
        return narration["summary"], narration

    async def _review_sections(self, flat: dict, disabled: frozenset,
                               *, changes: dict | None = None,
                               progress: Callable[[str], None] | None = None) -> dict:
        """Sequential per-section model review (full audit) or one
        call per CHANGED section (change audit, cap 6). Budget-aware through
        the client counters; mock/failed/over-budget calls yield no
        observations plus a plain-sentence note — never fail the audit."""
        from app import configscan  # deferred: configscan imports this module

        section_reviews: list[dict] = []
        notes: list[str] = []
        inventory = configscan.section_inventory(flat)
        by_section = {
            s: {"read": len(entries), "reviewed": 0}
            for s, entries in inventory.items()
        }
        reviewed = 0

        not_analyzed: list[str] = []
        if changes is None:
            work = []
            for section in inventory:
                entries, total = configscan.section_settings_for_review(
                    flat, section, self.settings.audit_section_max_entries
                )
                sent = {e["path"] for e in entries}
                not_analyzed.extend(
                    e["path"] for e in inventory[section] if e["path"] not in sent
                )
                if not entries:
                    continue
                if total > len(entries):
                    notes.append(
                        f"Section '{section}': {total - len(entries)} setting(s)"
                        " not sent to the model (size cap)."
                    )
                work.append((section, entries, []))
        else:
            grouped: dict[str, list] = {}
            for kind in ("changed", "added", "removed"):
                for entry in changes[kind]:
                    grouped.setdefault(entry["section"], []).append({
                        "path": entry["path"],
                        "old": entry["old"],
                        "new": entry["new"],
                    })
            ordered = [s for s in configscan.SECTIONS if s in grouped]
            if len(ordered) > configscan.CHANGE_SECTION_CAP:
                notes.append(
                    f"{len(ordered) - configscan.CHANGE_SECTION_CAP} changed"
                    f" section(s) not reviewed (cap {configscan.CHANGE_SECTION_CAP})."
                )
            work = [
                (s, [], grouped[s][: self.settings.audit_section_max_entries])
                for s in ordered[: configscan.CHANGE_SECTION_CAP]
            ]

        total_sections = len(work)
        for idx, (section, entries, section_changes) in enumerate(work, start=1):
            if progress is not None:
                progress(f"Reviewing section {idx} of {total_sections}…")
            if self.settings.llm_mode == "mock":
                section_reviews.append({"section": section, "observations": []})
                notes.append(
                    f"Model review of section '{section}' skipped (mock mode)."
                )
                continue
            allowed = {e["path"] for e in entries} | {
                c["path"] for c in section_changes
            }
            try:
                result = await self.lem.chat_json(
                    self.settings.deep_model,
                    AUDIT_SECTION_SYSTEM,
                    build_section_user(section, entries, section_changes),
                    SectionReview,
                    max_tokens=self.settings.audit_max_tokens,
                    timeout=self.settings.deep_timeout_sec,
                    reasoning_effort=self.settings.deep_reasoning_effort,
                )
            except LemonadeError as exc:
                logger.warning(
                    "section review failed section=%s (%s)",
                    section, type(exc).__name__,
                )
                reason = (
                    "LLM budget reached" if isinstance(exc, LLMBudgetExceeded)
                    else "the model call failed"
                )
                section_reviews.append({"section": section, "observations": []})
                notes.append(
                    f"Model review of section '{section}' unavailable: {reason}."
                )
                continue
            observations = configscan.validate_observations(
                [o.model_dump() for o in result.parsed.observations],
                allowed, disabled,
            )
            section_reviews.append({"section": section, "observations": observations})
            if changes is None:
                reviewed += len(entries)
                by_section[section]["reviewed"] = len(entries)
        read = len(flat)
        result = {
            "section_reviews": section_reviews,
            "section_notes": notes,
            "coverage": {
                "read": read,
                "reviewed": reviewed,
                "not_reviewed": read - reviewed,
                "by_section": by_section,
                "truncated": bool(getattr(flat, "truncated", False)),
            },
        }
        if changes is None:
            # Paths cut by the size cap — paths only, bounded storage.
            result["not_analyzed"] = {
                "paths": not_analyzed[:500],
                "more": max(0, len(not_analyzed) - 500),
            }
        return result

    async def run_audit(
        self, xml: str, firmware: dict | None = None, label: str | None = None,
        *, mode: str = "full", firmware_note: dict | None = None,
        progress: Callable[[str], None] | None = None,
    ) -> int:
        from app import configscan  # deferred: configscan imports this module

        started = time.perf_counter()
        if progress is not None:
            progress("Running deterministic checks…")
        scrubbed_xml, _report = scrub_config(xml)
        summary = build_summary(scrubbed_xml, firmware)
        flat = configscan.flatten(scrubbed_xml)
        disabled = configscan.disabled_prefixes(flat)
        findings = run_checks(summary)
        findings += configscan.clamp_to_low(configscan.run_hardening(flat), disabled)
        findings += configscan.disabled_rule_findings(summary)
        # Headline = deterministic findings on ENABLED subjects only.
        overall = configscan.headline_risk(findings)

        previous = await db.fetchone(
            "SELECT * FROM audits ORDER BY created_at DESC, id DESC LIMIT 1",
            db_path=self.db_path,
        )
        if mode == "change" and (previous is None or not previous["flat_json"]):
            raise NoBaselineError("no baseline: run a full audit first")

        if mode == "full":
            if progress is not None:
                progress("Reviewing configuration…")
            review = await self._review(summary, findings)
            if "overall_risk" in review:
                # Model risk is advisory only — kept in JSON, never the headline.
                review["model_overall_risk"] = review["overall_risk"]
            review.update(await self._review_sections(flat, disabled, progress=progress))
        else:
            review = {}
        review["overall_risk"] = overall
        review["scrub"] = _report.model_dump()  # counts + tag names only, never values
        if firmware_note is not None:
            review["firmware_check"] = firmware_note
        if label:
            review["label"] = label

        audit_id = await db.execute(
            "INSERT INTO audits (created_at, snapshot_json, findings_json,"
            " review_json, firmware_json, flat_json, kind)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                time.time(),
                summary.model_dump_json(),
                json.dumps([f.model_dump() for f in findings], sort_keys=True),
                json.dumps(review, sort_keys=True),
                json.dumps(firmware, sort_keys=True) if firmware is not None else None,
                json.dumps(dict(flat)),
                mode,
            ),
            db_path=self.db_path,
        )
        if previous is not None:
            diff = None
            diff_text = None
            narration = None
            # Existing structured diff + narration (unchanged builders) when
            # the old summary exists — also kept for change audits.
            if previous["snapshot_json"]:
                old_summary = ConfigSummary.model_validate_json(previous["snapshot_json"])
                diff = diff_summaries(old_summary, summary)
                diff_text, narration = await self._narrate(diff)
                # No dedicated column: structured diff lives inside review_json.
                review["diff"] = diff.model_dump()
                if narration is not None:
                    review["diff_narration"] = narration
            if mode == "change":
                flat_diff = configscan.diff_flat(
                    json.loads(previous["flat_json"]), dict(flat)
                )
                review["flat_changes"] = flat_diff
                old_findings = {
                    f.get("id"): f
                    for f in json.loads(previous["findings_json"] or "[]")
                }
                new_findings = {f.id: f.model_dump() for f in findings}
                review["findings_diff"] = {
                    "added": [f for fid, f in new_findings.items()
                              if fid not in old_findings],
                    "resolved": [f for fid, f in old_findings.items()
                                 if fid not in new_findings],
                }
                review.update(
                    await self._review_sections(
                        flat, disabled, changes=flat_diff, progress=progress
                    )
                )
                if diff_text is None:
                    diff_text = configscan.templated_flat_diff_text(flat_diff)
            if diff_text is not None:
                await db.execute(
                    "UPDATE audits SET diff_from_id = ?, diff_text = ?, review_json = ?"
                    " WHERE id = ?",
                    (previous["id"], diff_text, json.dumps(review, sort_keys=True), audit_id),
                    db_path=self.db_path,
                )
            if diff is not None:
                self._diff_cache[(previous["id"], audit_id)] = {
                    "a_id": previous["id"], "b_id": audit_id,
                    "diff": diff.model_dump(),
                    "narration": diff_text, "narration_json": narration,
                }
        # §14: counts, risk level and the review error CLASS — never the
        # narrative, the config summary or any XML.
        logger.info(
            "audit finished id=%d kind=%s findings=%d overall_risk=%s review=%s ms=%.1f",
            audit_id, mode, len(findings), review.get("overall_risk"),
            review.get("error") or "ok", (time.perf_counter() - started) * 1000,
        )
        return audit_id

    async def get_audit(self, audit_id: int) -> dict:
        row = await db.fetchone(
            "SELECT * FROM audits WHERE id = ?", (audit_id,), db_path=self.db_path
        )
        if row is None:
            raise ValueError(f"audit {audit_id} not found")
        return self._decode(row)

    @staticmethod
    def _decode(row: dict) -> dict:
        for key in ("snapshot_json", "findings_json", "review_json",
                    "firmware_json", "flat_json"):
            if row.get(key):
                row[key] = json.loads(row[key])
        return row

    async def delete_audit(self, audit_id: int) -> None:
        """Delete one audit. Later audits keep their stored diff text
        and diff_from_id ('baseline deleted' in the UI); the in-memory diff
        cache is purged. Retention rules are untouched."""
        row = await db.fetchone(
            "SELECT id FROM audits WHERE id = ?", (audit_id,), db_path=self.db_path
        )
        if row is None:
            raise ValueError(f"audit {audit_id} not found")
        await db.execute(
            "DELETE FROM audits WHERE id = ?", (audit_id,), db_path=self.db_path
        )
        for key in [k for k in self._diff_cache if audit_id in k]:
            del self._diff_cache[key]

    async def list_audits(self, limit: int = 20) -> list[dict]:
        # flat_json can be large: history reads only a presence flag.
        rows = await db.fetchall(
            "SELECT id, created_at, snapshot_json, findings_json, review_json,"
            " firmware_json, diff_from_id, diff_text, kind,"
            " (flat_json IS NOT NULL) AS has_flat"
            " FROM audits ORDER BY created_at DESC, id DESC LIMIT ?",
            (limit,), db_path=self.db_path,
        )
        return [self._decode(row) for row in rows]

    async def diff_audits(self, a_id: int, b_id: int) -> dict:
        cached = self._diff_cache.get((a_id, b_id))
        if cached is not None:
            return cached
        audit_a = await self.get_audit(a_id)
        audit_b = await self.get_audit(b_id)
        diff = diff_summaries(
            ConfigSummary.model_validate(audit_a["snapshot_json"]),
            ConfigSummary.model_validate(audit_b["snapshot_json"]),
        )
        if audit_b.get("diff_from_id") == a_id and audit_b.get("diff_text"):
            narration = audit_b["diff_text"]
            narration_json = None
            if isinstance(audit_b.get("review_json"), dict):
                narration_json = audit_b["review_json"].get("diff_narration")
        else:
            narration, narration_json = await self._narrate(diff)
        result = {
            "a_id": a_id, "b_id": b_id,
            "diff": diff.model_dump(),
            "narration": narration, "narration_json": narration_json,
        }
        self._diff_cache[(a_id, b_id)] = result
        return result