"""Read-only enforcement, fixture-driven parsing, zone map, digest dedupe.

All HTTP goes through httpx.MockTransport — zero real network calls.
"""

import json
import os

import httpx
import pytest

from app.opnsense import (
    ArpEntry,
    AuthError,
    BadPayload,
    DigestTracker,
    FwEvent,
    InterfaceInfo,
    OpnsenseClient,
    OpnsenseError,
    ReadOnlyViolation,
    UnreachableError,
    build_zone_map,
)


def make_client(make_settings, handler, **settings_kw):
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        base_url="https://opnsense.test/api/",
    )
    return OpnsenseClient(make_settings(**settings_kw), client=http)


def counting_handler(response_factory):
    calls = []

    def handler(request):
        calls.append(request)
        return response_factory(request)

    return handler, calls


# ---- read-only enforcement (zero network calls) ----

@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "core/firmware/update"),
        ("PUT", "diagnostics/firewall/log"),
        ("DELETE", "core/backup/download/this"),
        ("PATCH", "interfaces/overview/interfacesInfo"),
        ("POST", "core/backup/restore"),
        ("POST", "diagnostics/firewall/delete_something"),
        # Only core/firmware/check is allowlisted — every other
        # firmware write stays rejected BEFORE any network I/O.
        ("POST", "core/firmware/upgrade"),
        ("POST", "core/firmware/reboot"),
        ("POST", "core/firmware/poweroff"),
        ("POST", "core/firmware/audit"),
        ("POST", "core/firmware/lock"),
        ("POST", "core/firmware/running"),
        ("POST", "core/firmware/upgradestatus"),
        ("POST", "core/firmware/check/extra"),
        ("DELETE", "core/firmware/check"),
    ],
)
async def test_readonly_violations_no_network(make_settings, method, path):
    def explode(request):
        raise AssertionError("network call attempted for a forbidden request")

    handler, calls = counting_handler(explode)
    client = make_client(make_settings, handler)
    with pytest.raises(ReadOnlyViolation):
        await client._request(method, path)
    assert calls == []
    await client.aclose()


async def test_allowlisted_read_posts_pass(make_settings, load_fixture):
    fixtures = {
        "diagnostics/log/core/filter": load_fixture("log_core_filter.json"),
        "diagnostics/log/core/system": load_fixture("log_core_system.json"),
        "diagnostics/interface/search_arp": load_fixture("search_arp.json"),
        "interfaces/overview/interfacesInfo": load_fixture("interfaces_info.json"),
    }

    bodies = {}

    def handler(request):
        assert request.method == "POST"
        key = str(request.url.path).removeprefix("/api/")
        bodies[key] = json.loads(request.content)
        return httpx.Response(200, json=fixtures[key])

    client = make_client(make_settings, handler)
    assert await client.filter_log_page()
    assert await client.system_log_page()
    assert await client.arp()
    assert await client.interfaces()
    # rowCount=-1 returns ALL rows (observed); {} risks a small default page
    all_rows = {"current": 1, "rowCount": -1, "searchPhrase": ""}
    assert bodies["diagnostics/interface/search_arp"] == all_rows
    assert bodies["interfaces/overview/interfacesInfo"] == all_rows
    await client.aclose()


# ---- firewall log parsing ----

async def test_firewall_log_parses_fixture(make_settings, load_fixture):
    fixture = load_fixture("firewall_log.json")

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/diagnostics/firewall/log"
        assert request.url.params["limit"] == "250"
        return httpx.Response(200, json=fixture)

    client = make_client(make_settings, handler)
    events = await client.firewall_log(limit=250)
    assert len(events) == len(fixture) == 25
    first = events[0]
    assert first.digest == "5b7351bf71db52f8b3c5ddecc3a76aea"
    assert first.timestamp == "2026-12-01T09:05:38"
    assert first.interface == "em0"
    assert first.action == "block"
    assert first.dir == "in"
    assert first.protoname == "udp"
    assert first.src == "10.10.100.87"
    assert first.dst == "10.10.50.10"
    assert first.srcport == 47697
    assert first.dstport == 13305
    assert first.label == "Default deny / state violation rule"
    assert first.rulenr == "5"
    # digests unique/stable per fixture entry
    assert len({e.digest for e in events}) == 25
    assert {e.digest for e in events} == {row["__digest__"] for row in fixture}
    await client.aclose()


def test_fwevent_icmp_without_ports():
    event = FwEvent.model_validate(
        {
            "__digest__": "d1",
            "__timestamp__": "2026-12-01T09:00:00",
            "interface": "em0",
            "action": "block",
            "dir": "in",
            "protoname": "icmp",
            "src": "10.10.1.1",
            "dst": "10.10.1.2",
            "srcport": "",
            "dstport": "",
            "label": "x",
            "rulenr": "5",
            "extra_field": "ignored",
        }
    )
    assert event.srcport is None and event.dstport is None


async def test_firewall_log_default_limit_from_settings(make_settings, load_fixture):
    """limit=None (default) uses settings.fw_log_fetch_limit (default 100)."""
    fixture = load_fixture("firewall_log.json")
    seen = []

    def handler(request):
        seen.append(dict(request.url.params))
        return httpx.Response(200, json=fixture)

    client = make_client(make_settings, handler)
    await client.firewall_log()
    assert seen[0]["limit"] == "100"
    await client.aclose()

    client = make_client(make_settings, handler, fw_log_fetch_limit=42)
    await client.firewall_log()
    await client.firewall_log_since(None)
    assert seen[1]["limit"] == "42" and seen[2]["limit"] == "42"
    await client.aclose()


# ---- GET retry on RemoteProtocolError (live-verified chunked-response bug) ----

@pytest.fixture
def no_sleep(monkeypatch):
    import app.opnsense as opn_mod

    sleeps = []

    async def fake_sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(opn_mod.asyncio, "sleep", fake_sleep)
    return sleeps


async def test_get_retries_remote_protocol_error_then_succeeds(
    make_settings, load_fixture, no_sleep
):
    fixture = load_fixture("firewall_log.json")
    calls = []

    def handler(request):
        calls.append(request)
        if len(calls) <= 2:
            raise httpx.RemoteProtocolError("malformed chunk footer", request=request)
        return httpx.Response(200, json=fixture)

    client = make_client(make_settings, handler)
    events = await client.firewall_log()
    assert len(events) == 25
    assert len(calls) == 3  # 3 attempts total
    assert no_sleep == [0.2, 0.4]  # 0.2s × attempt
    await client.aclose()


async def test_get_retry_exhausted_raises_unreachable(make_settings, no_sleep):
    calls = []

    def handler(request):
        calls.append(request)
        raise httpx.RemoteProtocolError("malformed chunk footer", request=request)

    client = make_client(make_settings, handler)
    with pytest.raises(UnreachableError):
        await client.firewall_log()
    assert len(calls) == 3
    await client.aclose()


async def test_post_not_retried(make_settings):
    calls = []

    def handler(request):
        calls.append(request)
        raise httpx.RemoteProtocolError("malformed chunk footer", request=request)

    client = make_client(make_settings, handler)
    with pytest.raises(UnreachableError):
        await client.arp()
    assert len(calls) == 1  # GET-only retry policy
    await client.aclose()


async def test_firewall_log_bad_payload(make_settings):
    client = make_client(
        make_settings, lambda request: httpx.Response(200, json={"not": "a list"})
    )
    with pytest.raises(BadPayload):
        await client.firewall_log()
    await client.aclose()


# ---- DigestTracker ----

def _events(digests):
    return [
        FwEvent.model_validate(
            {
                "__digest__": d,
                "__timestamp__": "2026-12-01T09:00:00",
                "interface": "em0",
                "action": "block",
                "dir": "in",
                "protoname": "udp",
                "src": "10.10.0.1",
                "dst": "10.10.0.2",
            }
        )
        for d in digests
    ]


def test_digest_tracker_dedupe_and_order():
    tracker = DigestTracker(max=2000)
    batch = _events(["a", "b", "c", "a"])
    fresh = tracker.new_events(batch)
    assert [e.digest for e in fresh] == ["a", "b", "c"]
    # overlapping poll: only genuinely new entries, order preserved
    fresh = tracker.new_events(_events(["b", "c", "d", "e"]))
    assert [e.digest for e in fresh] == ["d", "e"]


def test_digest_tracker_eviction():
    tracker = DigestTracker(max=3)
    tracker.new_events(_events(["a", "b", "c", "d"]))  # 'a' evicted
    assert "a" not in tracker
    fresh = tracker.new_events(_events(["a", "d"]))
    assert [e.digest for e in fresh] == ["a"]  # 'a' looks new again after eviction


async def test_firewall_log_since_server_ignores_digest(make_settings, load_fixture):
    """Server returns the full window even with ?digest= — client-side dedupe.
    Returned events are chronological (oldest first)."""
    fixture = load_fixture("firewall_log.json")
    seen_params = []

    def handler(request):
        seen_params.append(dict(request.url.params))
        return httpx.Response(200, json=fixture)

    client = make_client(make_settings, handler)
    first = await client.firewall_log_since(None)
    assert len(first) == 25
    # fixture is newest-first; result must be oldest-first
    assert [e.digest for e in first] == [r["__digest__"] for r in reversed(fixture)]
    last_digest = first[-1].digest  # newest seen
    second = await client.firewall_log_since(last_digest)
    assert second == []  # nothing new: everything filtered client-side
    assert seen_params[1]["digest"] == last_digest
    assert client.last_fetch_gap is False
    await client.aclose()


async def test_firewall_log_since_new_entries(make_settings, load_fixture):
    fixture = load_fixture("firewall_log.json")
    responses = [fixture[5:], fixture]  # second poll repeats old + 5 new on top

    def handler(request):
        return httpx.Response(200, json=responses.pop(0))

    client = make_client(make_settings, handler)
    first = await client.firewall_log_since(None)
    assert len(first) == 20
    assert first[-1].digest == fixture[5]["__digest__"]  # newest last
    second = await client.firewall_log_since(first[-1].digest)
    # new events returned oldest-first
    assert [e.digest for e in second] == [
        r["__digest__"] for r in reversed(fixture[:5])
    ]
    assert client.last_fetch_gap is False
    await client.aclose()


async def test_firewall_log_since_gap_detection(make_settings, load_fixture):
    """Cursor given + response has `limit` entries + cursor absent → gap."""
    fixture = load_fixture("firewall_log.json")

    def handler(request):
        return httpx.Response(200, json=fixture[:5])

    client = make_client(make_settings, handler)
    # cursor not among the 5 returned entries, response size == limit → gap
    events = await client.firewall_log_since("missing-cursor", limit=5)
    assert client.last_fetch_gap is True
    assert [e.digest for e in events] == [
        r["__digest__"] for r in reversed(fixture[:5])
    ]
    # shorter than limit → no gap even though cursor absent
    await client.firewall_log_since("missing-cursor", limit=100)
    assert client.last_fetch_gap is False
    # no cursor → never a gap
    await client.firewall_log_since(None, limit=5)
    assert client.last_fetch_gap is False
    # cursor present in full response → no gap
    await client.firewall_log_since(fixture[4]["__digest__"], limit=5)
    assert client.last_fetch_gap is False
    await client.aclose()


# ---- paged logs (raw rows, no CSV parsing) ----

async def test_filter_log_page_raw_rows(make_settings, load_fixture):
    fixture = load_fixture("log_core_filter.json")
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=fixture)

    client = make_client(make_settings, handler)
    rows = await client.filter_log_page(current=1, row_count=500)
    assert bodies == [{"current": 1, "rowCount": 500}]
    assert len(rows) == len(fixture["rows"])
    assert "line" in rows[0] and "10.10.100.87" in rows[0]["line"]  # raw CSV line kept as-is
    await client.aclose()


async def test_system_log_page(make_settings, load_fixture):
    fixture = load_fixture("log_core_system.json")
    client = make_client(make_settings, lambda request: httpx.Response(200, json=fixture))
    rows = await client.system_log_page()
    assert len(rows) == len(fixture["rows"])
    assert rows[0]["process_name"] == "configctl"
    await client.aclose()


# ---- ARP / interfaces / stats / firmware / config ----

async def test_arp_parses_fixture(make_settings, load_fixture):
    fixture = load_fixture("search_arp.json")
    client = make_client(make_settings, lambda request: httpx.Response(200, json=fixture))
    entries = await client.arp()
    assert len(entries) == 5
    assert all(isinstance(e, ArpEntry) for e in entries)
    assert entries[0].ip == "10.10.0.1"
    assert entries[0].intf_description == "WAN"
    assert entries[4].ip == "192.168.1.196"
    await client.aclose()


async def test_interfaces_parses_fixture(make_settings, load_fixture):
    fixture = load_fixture("interfaces_info.json")
    client = make_client(make_settings, lambda request: httpx.Response(200, json=fixture))
    interfaces = await client.interfaces()
    assert len(interfaces) == 5
    by_dev = {i.device: i for i in interfaces}
    assert by_dev["em0"].identifier == "wan"
    assert by_dev["em0"].description == "WAN"
    assert by_dev["em0"].ipv4 == ["10.10.100.67/16"]
    assert by_dev["em0"].status == "up"
    assert by_dev["em1"].identifier == "lan"
    assert by_dev["em1"].ipv4 == ["192.168.1.1/24"]
    assert by_dev["enc0"].ipv4 == []
    await client.aclose()


async def test_firewall_stats(make_settings, load_fixture):
    fixture = load_fixture("firewall_stats.json")
    client = make_client(make_settings, lambda request: httpx.Response(200, json=fixture))
    stats = await client.firewall_stats()
    assert stats == [{"label": "wan", "value": 4954}, {"label": "lan", "value": 46}]
    await client.aclose()


async def test_firmware_status(make_settings, load_fixture):
    fixture = load_fixture("firmware_status.json")
    client = make_client(make_settings, lambda request: httpx.Response(200, json=fixture))
    status = await client.firmware_status()
    assert status["status"] == "none"
    assert status["product"]["product_version"] == "26.7"
    assert status["product"]["product_latest"] == "26.7.2"
    await client.aclose()


async def test_download_config(make_settings, fixture_text):
    xml = fixture_text("config_scrubbed.xml")
    client = make_client(make_settings, lambda request: httpx.Response(200, text=xml))
    config = await client.download_config()
    assert isinstance(config, str)
    assert config.lstrip().startswith("<opnsense>")
    await client.aclose()


# ---- zone map (real interfaces fixture: em0=WAN 10.10/16, em1=LAN 192.168.1/24) ----

async def _zone_map(make_settings, load_fixture, arp_extra=()):
    interfaces = [
        InterfaceInfo.model_validate(row)
        for row in load_fixture("interfaces_info.json")["rows"]
    ]
    arp = [
        ArpEntry.model_validate(row) for row in load_fixture("search_arp.json")["rows"]
    ]
    return build_zone_map(interfaces, list(arp) + list(arp_extra))


async def test_zone_map_fixture(make_settings, load_fixture):
    zones = await _zone_map(make_settings, load_fixture)
    assert zones.zone_of("10.10.100.87") == "WAN"
    assert zones.zone_of("10.10.50.10") == "WAN"
    assert zones.zone_of("10.10.255.255") == "WAN"
    assert zones.zone_of("192.168.1.196") == "LAN"
    assert zones.zone_of("192.168.1.1") == "LAN"
    assert zones.zone_of("8.8.8.8") == "WAN"  # internet = WAN side
    assert zones.zone_of("172.16.5.9") == "UNKNOWN"  # private, not on any interface
    assert zones.zone_of("not-an-ip") == "UNKNOWN"


async def test_zone_map_firewall_ips_and_hosts(make_settings, load_fixture):
    zones = await _zone_map(
        make_settings,
        load_fixture,
        arp_extra=[ArpEntry(ip="192.168.1.50", hostname="workstation-1")],
    )
    assert zones.is_firewall_ip("10.10.100.67")
    assert zones.is_firewall_ip("192.168.1.1")
    assert not zones.is_firewall_ip("192.168.1.196")
    assert zones.host_of("192.168.1.50") == "workstation-1"
    # fixture ARP entries have empty hostnames -> None
    assert zones.host_of("192.168.1.196") is None
    assert zones.host_of("1.2.3.4") is None


def test_zone_map_opt_and_longest_prefix():
    interfaces = [
        InterfaceInfo(device="em0", identifier="wan", ipv4=["10.0.0.1/8"]),
        InterfaceInfo(device="em1", identifier="lan", ipv4=["10.1.0.1/16"]),
        InterfaceInfo(device="em2", identifier="opt1", description="DMZ", ipv4=["172.16.0.1/24"]),
    ]
    zones = build_zone_map(interfaces)
    assert zones.zone_of("10.2.0.5") == "WAN"
    assert zones.zone_of("10.1.0.5") == "LAN"  # longest prefix wins
    assert zones.zone_of("172.16.0.42") == "OPT"


# ---- errors: no secrets in exception text ----

@pytest.mark.parametrize("status", [401, 403])
async def test_auth_error(make_settings, status):
    client = make_client(
        make_settings, lambda request: httpx.Response(status, json={"message": "denied"})
    )
    with pytest.raises(AuthError) as excinfo:
        await client.firewall_log()
    text = str(excinfo.value)
    assert "test-key-not-a-secret" not in text
    assert "test-secret-not-a-secret" not in text
    await client.aclose()


async def test_unreachable_error_no_secrets(make_settings):
    def handler(request):
        raise httpx.ConnectError("connection refused", request=request)

    client = make_client(make_settings, handler)
    with pytest.raises(UnreachableError) as excinfo:
        await client.firewall_log()
    assert "test-key-not-a-secret" not in str(excinfo.value)
    assert "test-secret-not-a-secret" not in str(excinfo.value)
    await client.aclose()


async def test_http_error_and_bad_json(make_settings):
    client = make_client(make_settings, lambda request: httpx.Response(500, text="boom"))
    with pytest.raises(OpnsenseError):
        await client.firewall_log()
    await client.aclose()

    client = make_client(
        make_settings, lambda request: httpx.Response(200, text="<html>not json</html>")
    )
    with pytest.raises(BadPayload):
        await client.firewall_log()
    await client.aclose()


async def test_client_defaults(make_settings):
    """Own client uses base URL + /api/, Basic auth, 30s timeout."""
    settings = make_settings(opnsense_verify_ssl=False)
    client = OpnsenseClient(settings)
    assert str(client._client.base_url) == "https://opnsense.test/api/"
    assert isinstance(client._client.auth, httpx.BasicAuth)
    assert client._client.timeout.connect == 30.0
    await client.aclose()  # no network performed


# ---- live probe (architect runs this against the real firewall; NOT in CI) ----

@pytest.mark.live
@pytest.mark.skipif(
    os.environ.get("RUN_LIVE") != "1", reason="requires RUN_LIVE=1 and a real OPNsense"
)
async def test_live_firewall_log_big_response():
    """Proves httpx handles the bulk firewall/log response (urllib IncompleteRead quirk)."""
    from app.config import get_settings

    client = OpnsenseClient(get_settings())
    try:
        events = await client.firewall_log(limit=250)
        assert isinstance(events, list)
        assert all(isinstance(e, FwEvent) for e in events)
    finally:
        await client.aclose()