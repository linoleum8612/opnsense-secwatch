"""The deterministic rules must be GENERIC (no cheat sheet).

(a) source scan: no UUID-shaped strings, lab/RFC1918 IP literals or lab
    hostnames in app/auditor.py / app/configscan.py;
(b) structurally different synthetic configs (different uuids/trackers,
    renamed descriptions, shuffled order, ports as alias/range/service name)
    exhibiting the same risky conditions produce the same finding
    ids/severities (suffixes may differ only by ref);
(c) a clean config with every condition in its safe form yields no findings.
"""

import re
from pathlib import Path

import pytest

from app import configscan
from app.auditor import build_summary, run_checks, scrub_config

APP = Path(__file__).resolve().parent.parent / "app"

# Documented stock values that would be legitimate in the rule sources.
# (None today: stock identifiers are words like "wan"/"lan", not literals.)
ALLOWED_LITERALS: set[str] = set()

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")
HOSTNAME_RE = re.compile(
    r"\b[a-z0-9][a-z0-9-]*\.(?:example|lab|local|internal|home|lan|test)"
    r"(?:\.[a-z]+)*\b",
    re.IGNORECASE,
)


@pytest.mark.parametrize("module", ["auditor.py", "configscan.py"])
@pytest.mark.parametrize("pattern", [UUID_RE, IP_RE, HOSTNAME_RE],
                         ids=["uuid", "ip", "hostname"])
def test_rule_sources_have_no_lab_literals(module, pattern):
    text = (APP / module).read_text(encoding="utf-8")
    hits = {m.group(0) for m in pattern.finditer(text)} - ALLOWED_LITERALS
    assert not hits, f"{module} contains lab-specific literals: {sorted(hits)}"


# ---- (b) three structurally different configs, same risky conditions ----
# Conditions: WAN any→any pass (critical), WAN-exposed SSH (high) with the
# port given as ALIAS (A) / RANGE (B) / SERVICE NAME (C), unlogged WAN passes
# (low), HTTP WebGUI (high), SSH root login (medium), long session timeout
# (medium), WAN bogon/private blocking off (medium/low).

_SYSTEM = """
  <system><hostname>{host}</hostname>
    <webgui><protocol>http</protocol><session_timeout>720</session_timeout></webgui>
    <ssh><enabled>1</enabled><permitrootlogin>1</permitrootlogin>
      <interfaces>lan</interfaces></ssh>
  </system>
  <interfaces><wan><if>em0</if><descr>{descr}</descr>
    <ipaddr>{ip}</ipaddr><subnet>24</subnet></wan></interfaces>
"""

VARIANT_A = (
    "<opnsense>"
    + _SYSTEM.format(host="fw-alpha", descr="Uplink", ip="203.0.113.10")
    + """
  <OPNsense><Firewall>
    <Filter><rules>
      <rule uuid="11111111-aaaa-4bbb-8ccc-000000000001">
        <enabled>1</enabled><sequence>1</sequence><action>pass</action>
        <interface>wan</interface><direction>in</direction>
        <ipprotocol>inet</ipprotocol><protocol>any</protocol>
        <source_net>any</source_net><destination_net>any</destination_net>
        <log>0</log><description>temporary full access</description>
      </rule>
      <rule uuid="11111111-aaaa-4bbb-8ccc-000000000002">
        <enabled>1</enabled><sequence>2</sequence><action>pass</action>
        <interface>wan</interface><direction>in</direction>
        <ipprotocol>inet</ipprotocol><protocol>tcp</protocol>
        <source_net>any</source_net><destination_net>wanip</destination_net>
        <destination_port>AdmSvc</destination_port>
        <log>0</log><description>remote administration</description>
      </rule>
    </rules></Filter>
    <Alias><aliases>
      <alias uuid="11111111-aaaa-4bbb-8ccc-0000000000a1">
        <name>AdmSvc</name><type>port</type><content>22</content><enabled>1</enabled>
      </alias>
    </aliases></Alias>
  </Firewall></OPNsense>
</opnsense>"""
)

# Different uuids + descriptions + WAN IP, rules in the OPPOSITE order,
# destination port written as a range, firewall destination as a literal IP.
VARIANT_B = (
    "<opnsense>"
    + _SYSTEM.format(host="fw-bravo", descr="Outside link", ip="198.51.100.7")
    + """
  <OPNsense><Firewall><Filter><rules>
      <rule uuid="22222222-dddd-4eee-8fff-000000000009">
        <enabled>1</enabled><sequence>1</sequence><action>pass</action>
        <interface>wan</interface><direction>in</direction>
        <ipprotocol>inet</ipprotocol><protocol>tcp</protocol>
        <source_net>any</source_net><destination_net>198.51.100.7</destination_net>
        <destination_port>20-25</destination_port>
        <log>0</log><description>ops ssh</description>
      </rule>
      <rule uuid="22222222-dddd-4eee-8fff-000000000008">
        <enabled>1</enabled><sequence>2</sequence><action>pass</action>
        <interface>wan</interface><direction>in</direction>
        <ipprotocol>inet</ipprotocol><protocol>any</protocol>
        <source_net>any</source_net><destination_net>any</destination_net>
        <log>0</log><description>allow all during migration</description>
      </rule>
  </rules></Filter></Firewall></OPNsense>
</opnsense>"""
)

# Legacy <filter> tree: tracker ids instead of uuids, <network>/<port> child
# elements, destination port given as the stock service NAME "ssh".
VARIANT_C = (
    "<opnsense>"
    + _SYSTEM.format(host="fw-charlie", descr="WAN side", ip="192.0.2.40")
    + """
  <filter>
    <rule>
      <tracker>1800000042</tracker><type>pass</type><interface>wan</interface>
      <ipprotocol>inet</ipprotocol><protocol>any</protocol>
      <source><any/></source><destination><any/></destination>
      <descr>legacy wide open</descr>
    </rule>
    <rule>
      <tracker>1800000043</tracker><type>pass</type><interface>wan</interface>
      <ipprotocol>inet</ipprotocol><protocol>tcp</protocol>
      <source><any/></source>
      <destination><network>wanip</network><port>ssh</port></destination>
      <descr>legacy admin access</descr>
    </rule>
  </filter>
</opnsense>"""
)


def _finding_signature(xml: str) -> list[tuple[str, str]]:
    """(id prefix, severity) multiset — suffixes may differ only by ref."""
    scrubbed, _ = scrub_config(xml)
    summary = build_summary(scrubbed, None)
    flat = configscan.flatten(scrubbed)
    findings = run_checks(summary) + configscan.run_hardening(flat)
    return sorted((f.id.split("-")[0], f.severity) for f in findings)


EXPECTED_SIGNATURE = sorted([
    ("ANY_ANY", "critical"),
    ("WAN_MGMT", "high"), ("WAN_MGMT", "high"),
    ("WAN_PASS_NOLOG", "low"), ("WAN_PASS_NOLOG", "low"),
    ("HTTP_WEBGUI", "high"),
    ("SSH_ROOT", "medium"),
    ("SESSION_TIMEOUT_LONG", "medium"),
    ("WAN_BLOCKBOGONS", "medium"),
    ("WAN_BLOCKPRIV", "low"),
    ("CONSOLE_MENU_ON", "low"),  # absent key = stock default (menu enabled)
])


@pytest.mark.parametrize("xml", [VARIANT_A, VARIANT_B, VARIANT_C],
                         ids=["mvc-alias-port", "mvc-range-port", "legacy-service-name"])
def test_same_conditions_same_findings_across_structures(xml):
    assert _finding_signature(xml) == EXPECTED_SIGNATURE


def test_refs_do_differ_between_variants():
    """The finding suffixes follow the config's own refs — proving the rules
    key off structure, not memorised identifiers."""
    def refs(xml):
        summary = build_summary(scrub_config(xml)[0], None)
        return {f.id for f in run_checks(summary) if f.id.startswith("ANY_ANY")}
    assert refs(VARIANT_A).isdisjoint(refs(VARIANT_B))
    assert refs(VARIANT_B).isdisjoint(refs(VARIANT_C))


# ---- (c) every condition in its safe form → no finding ----

CLEAN_XML = """<opnsense>
  <system><hostname>fw-clean</hostname>
    <disableconsolemenu>1</disableconsolemenu>
    <webgui><protocol>https</protocol></webgui>
    <ssh><enabled>1</enabled><permitrootlogin>0</permitrootlogin>
      <interfaces>lan</interfaces></ssh>
  </system>
  <interfaces><wan><if>em0</if><ipaddr>203.0.113.99</ipaddr><subnet>24</subnet>
    <blockbogons>1</blockbogons><blockpriv>1</blockpriv></wan></interfaces>
  <OPNsense><Firewall>
    <Filter><rules>
      <rule uuid="33333333-aaaa-4bbb-8ccc-000000000001">
        <enabled>1</enabled><sequence>1</sequence><action>pass</action>
        <interface>wan</interface><direction>in</direction>
        <ipprotocol>inet</ipprotocol><protocol>tcp</protocol>
        <source_net>TrustedAdmins</source_net>
        <destination_net>wanip</destination_net>
        <destination_port>9998</destination_port>
        <log>1</log><description>narrow logged service</description>
      </rule>
    </rules></Filter>
    <Alias><aliases>
      <alias uuid="33333333-aaaa-4bbb-8ccc-0000000000a1">
        <name>TrustedAdmins</name><type>network</type>
        <content>192.0.2.128/25</content><enabled>1</enabled>
      </alias>
    </aliases></Alias>
  </Firewall></OPNsense>
</opnsense>"""


def test_clean_config_yields_no_findings():
    scrubbed, _ = scrub_config(CLEAN_XML)
    summary = build_summary(scrubbed, None)
    flat = configscan.flatten(scrubbed)
    assert run_checks(summary) == []
    assert configscan.run_hardening(flat) == []
    assert configscan.disabled_rule_findings(summary) == []


@pytest.mark.parametrize("risky,safe,prefix", [
    ("<protocol>http</protocol>", "<protocol>https</protocol>", "HTTP_WEBGUI"),
    ("<permitrootlogin>1</permitrootlogin>", "<permitrootlogin>0</permitrootlogin>",
     "SSH_ROOT"),
    ("<session_timeout>720</session_timeout>", "<session_timeout>240</session_timeout>",
     "SESSION_TIMEOUT_LONG"),
])
def test_each_condition_absent_means_no_finding(risky, safe, prefix):
    assert any(p == prefix for p, _ in _finding_signature(VARIANT_A))
    fixed = VARIANT_A.replace(risky, safe)
    assert not any(p == prefix for p, _ in _finding_signature(fixed))