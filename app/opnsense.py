"""Async read-only OPNsense REST client (stock 26.7 API, ARCHITECTURE §0/§4).

Read-only is enforced in ONE place: :meth:`OpnsenseClient._request` rejects any
method other than GET, or POST outside the read-only allowlist, BEFORE any
network I/O. Exception text never contains the API key/secret.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections import OrderedDict
from collections.abc import Iterable
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.config import Settings

logger = logging.getLogger(__name__)


# ---- errors (never include credentials) ----

class OpnsenseError(Exception):
    """Base error for the OPNsense client."""


class ReadOnlyViolation(OpnsenseError):
    """A non-read-only request was attempted; rejected before any network I/O."""


class AuthError(OpnsenseError):
    """HTTP 401/403 from OPNsense. ``status`` lets diagnostics tell a rejected
    key (401) from a missing privilege (403) without parsing message text."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class UnreachableError(OpnsenseError):
    """Transport-level failure (connect/timeout/etc.)."""


class BadPayload(OpnsenseError):
    """Response body did not match the expected shape."""


class FirmwareCheckTimeout(OpnsenseError):
    """The live firmware update check did not finish within
    FIRMWARE_CHECK_TIMEOUT_SEC (the audit falls back to the cached status)."""


# ---- models ----

class FwEvent(BaseModel):
    """One entry of GET diagnostics/firewall/log (extras ignored)."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    digest: str = Field(alias="__digest__")
    timestamp: str = Field(alias="__timestamp__")
    interface: str
    action: str
    dir: str
    protoname: str
    src: str
    dst: str
    srcport: int | None = None  # optional: ICMP has no ports
    dstport: int | None = None
    label: str = ""
    rulenr: str = ""
    rid: str = ""

    @field_validator("rid", mode="before")
    @classmethod
    def _empty_rid(cls, v):
        return "" if v is None else str(v)

    @field_validator("srcport", "dstport", mode="before")
    @classmethod
    def _empty_port(cls, v):
        if v is None or v == "":
            return None
        return int(v)


class ArpEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ip: str
    mac: str = ""
    intf: str = ""
    intf_description: str = ""
    hostname: str = ""
    manufacturer: str = ""
    expired: bool = False
    permanent: bool = False


class InterfaceInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    device: str
    identifier: str = ""
    description: str = ""
    status: str = ""
    ipv4: list[str] = Field(default_factory=list)  # CIDR strings, e.g. "10.0.0.5/16"

    @field_validator("ipv4", mode="before")
    @classmethod
    def _extract_ipv4(cls, v):
        if not v:
            return []
        out = []
        for item in v:
            if isinstance(item, dict) and item.get("ipaddr"):
                out.append(item["ipaddr"])
            elif isinstance(item, str):
                out.append(item)
        return out


# ---- client-side dedupe ----

class DigestTracker:
    """Seen-digest set with FIFO eviction (default max 2000)."""

    def __init__(self, max: int = 2000):
        self.max = max
        self._seen: OrderedDict[str, None] = OrderedDict()

    def __contains__(self, digest: str) -> bool:
        return digest in self._seen

    def new_events(self, events: Iterable[FwEvent]) -> list[FwEvent]:
        """Return events not seen before, preserving input order."""
        fresh = []
        for event in events:
            if event.digest in self._seen:
                continue
            fresh.append(event)
            self._seen[event.digest] = None
            while len(self._seen) > self.max:
                self._seen.popitem(last=False)
        return fresh


# ---- zone map ----

Zone = Literal["WAN", "LAN", "OPT", "UNKNOWN"]


class ZoneMap:
    """ip -> zone by interface subnet (longest prefix wins), firewall IPs,
    and ip -> hostname from ARP."""

    def __init__(
        self,
        interfaces: Iterable[InterfaceInfo],
        arp: Iterable[ArpEntry] = (),
    ):
        self._nets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
        self._fw_ips: set[str] = set()
        self._hosts: dict[str, str] = {}
        self._arp_entries: list[ArpEntry] = list(arp)
        self._if_zones: dict[str, str | None] = {}
        self.topology: dict = {"wan_if": None, "lan_ifs": []}
        for iface in interfaces:
            ident = (iface.identifier or "").lower()
            descr = (iface.description or "").lower()
            if ident == "wan" or descr == "wan":
                zone = "WAN"
            elif ident == "lan" or descr == "lan":
                zone = "LAN"
            elif ident == "lo0" or descr == "loopback":
                zone = None  # loopback: firewall IP, but not a traffic zone
            else:
                zone = "OPT"
            for key in (iface.device, iface.identifier, iface.description):
                k = (key or "").strip().lower()
                if k:
                    self._if_zones[k] = zone
            if zone == "WAN" and self.topology["wan_if"] is None:
                self.topology["wan_if"] = iface.device
            elif zone == "LAN":
                self.topology["lan_ifs"].append(iface.device)
            for cidr in iface.ipv4:
                try:
                    iface_addr = ipaddress.ip_interface(cidr)
                except ValueError:
                    continue
                self._fw_ips.add(str(iface_addr.ip))
                if zone is not None:
                    self._nets.append((iface_addr.network, zone))
        # Longest prefix first so a narrow LAN wins over a broad WAN.
        self._nets.sort(key=lambda nz: nz[0].prefixlen, reverse=True)
        for entry in arp:
            if entry.hostname:
                self._hosts[entry.ip] = entry.hostname

    def zone_of(self, ip: str) -> Zone:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "UNKNOWN"
        for net, zone in self._nets:
            if addr in net:
                return zone
        # Internet (globally routable) addresses match no interface subnet but
        # are by definition on the WAN side; private/unrouted stay UNKNOWN.
        return "WAN" if addr.is_global else "UNKNOWN"

    def is_firewall_ip(self, ip: str) -> bool:
        return ip in self._fw_ips

    def is_broadcast(self, ip: str) -> bool:
        """Limited/subnet broadcast or multicast (routine noise targets)."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.is_multicast or ip == "255.255.255.255":
            return True
        return any(addr == net.broadcast_address for net, _ in self._nets)

    def host_of(self, ip: str) -> str | None:
        return self._hosts.get(ip)

    @property
    def hosts(self) -> dict[str, str]:
        """ip -> hostname snapshot from ARP (for LLM context)."""
        return dict(self._hosts)

    def arp_entries(self) -> list[ArpEntry]:
        """ARP entries snapshot (read-only copy)."""
        return list(self._arp_entries)

    def interface_zone(self, name: str) -> str | None:
        """Zone mapped to an interface device/identifier/description, or '' if unknown."""
        return self._if_zones.get((name or "").strip().lower(), "")


def build_zone_map(
    interfaces: Iterable[InterfaceInfo], arp: Iterable[ArpEntry] = ()
) -> ZoneMap:
    return ZoneMap(interfaces, arp)


# ---- client ----

class OpnsenseClient:
    """Read-only client for {OPNSENSE_BASE_URL}/api/ (Basic auth key:secret)."""

    # POST endpoints that are reads (searchable/paged queries), nothing else.
    _READ_POST_ALLOWLIST = frozenset(
        {
            "diagnostics/log/core/filter",
            "diagnostics/log/core/system",
            "diagnostics/interface/search_arp",
            "interfaces/overview/interfacesinfo",
            # Refreshes package metadata only (no install/upgrade).
            "core/firmware/check",
        }
    )

    # Poll interval while waiting for the firmware update check to finish.
    _FIRMWARE_POLL_SEC = 2

    def __init__(self, settings: Settings, client: httpx.AsyncClient | None = None):
        self.settings = settings
        self.digest_tracker = DigestTracker(max=2000)
        self.last_fetch_gap = False
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=settings.opnsense_base_url.rstrip("/") + "/api/",
            auth=(
                settings.opnsense_api_key.get_secret_value(),
                settings.opnsense_api_secret.get_secret_value(),
            ),
            verify=settings.opnsense_verify_ssl,
            timeout=30.0,
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _request(
        self, method: str, path: str, json=None, params: dict | None = None
    ) -> httpx.Response:
        """Single network entry point; enforces read-only BEFORE any I/O."""
        method = method.upper()
        rel = path.lstrip("/")
        if method != "GET" and not (
            method == "POST" and rel.lower() in self._READ_POST_ALLOWLIST
        ):
            raise ReadOnlyViolation(
                f"read-only client: {method} {rel} is not an allowed read operation"
            )
        # Live-verified server bug (§0): firewall/log chunked responses are
        # intermittently malformed. GETs are idempotent reads — retry up to
        # 3 attempts total on RemoteProtocolError with a short linear backoff.
        attempts = 3 if method == "GET" else 1
        for attempt in range(1, attempts + 1):
            try:
                response = await self._client.request(
                    method, rel, json=json, params=params
                )
                break
            except httpx.RemoteProtocolError as exc:
                if attempt >= attempts:
                    raise UnreachableError(
                        f"OPNsense unreachable ({type(exc).__name__}) for {method} {rel}"
                        f" after {attempts} attempts"
                    ) from None
                logger.debug(
                    "OPNsense GET %s: %s on attempt %d; retrying",
                    rel, type(exc).__name__, attempt,
                )
                await asyncio.sleep(0.2 * attempt)
            except httpx.HTTPError as exc:
                # Type name only — never credentials or full request repr.
                raise UnreachableError(
                    f"OPNsense unreachable ({type(exc).__name__}) for {method} {rel}"
                ) from None
        if response.status_code in (401, 403):
            raise AuthError(
                f"OPNsense authentication/authorization failed (HTTP {response.status_code})"
                f" for {method} {rel}",
                status=response.status_code,
            )
        if response.status_code >= 400:
            raise OpnsenseError(
                f"OPNsense HTTP {response.status_code} for {method} {rel}"
            )
        return response

    async def _request_json(
        self, method: str, path: str, json=None, params: dict | None = None
    ):
        response = await self._request(method, path, json=json, params=params)
        try:
            return response.json()
        except ValueError:
            raise BadPayload(f"non-JSON response from {path}") from None

    # ---- firewall log ----

    async def firewall_log(self, limit: int | None = None) -> list[FwEvent]:
        if limit is None:
            limit = self.settings.fw_log_fetch_limit
        payload = await self._request_json(
            "GET", "diagnostics/firewall/log", params={"limit": limit}
        )
        return self._parse_fw_events(payload)

    @staticmethod
    def _parse_fw_events(payload) -> list[FwEvent]:
        if not isinstance(payload, list):
            raise BadPayload("firewall log: expected a JSON list")
        try:
            return [FwEvent.model_validate(entry) for entry in payload]
        except ValidationError:
            raise BadPayload("firewall log: unexpected entry shape") from None

    async def firewall_log_since(
        self, last_digest: str | None, limit: int | None = None
    ) -> list[FwEvent]:
        """Server semantics observed (§0): ?digest=<d> returns entries
        NEWER than d plus d itself, newest-first. Returns new events in
        chronological order (oldest first), de-duplicated by DigestTracker.

        Sets ``last_fetch_gap`` when a cursor was given, the response holds
        ``limit`` entries and the cursor digest is not among them — events
        between cursor and oldest returned entry were lost (undercount)."""
        if limit is None:
            limit = self.settings.fw_log_fetch_limit
        params: dict = {"limit": limit}
        if last_digest:
            params["digest"] = last_digest
        payload = await self._request_json(
            "GET", "diagnostics/firewall/log", params=params
        )
        events = self._parse_fw_events(payload)
        self.last_fetch_gap = bool(
            last_digest
            and len(events) == limit
            and all(e.digest != last_digest for e in events)
        )
        if self.last_fetch_gap:
            logger.warning("firewall log: cursor not in full response — event gap")
        fresh = self.digest_tracker.new_events(events)
        fresh.reverse()  # newest-first server order → chronological
        return fresh

    # ---- paged raw logs (fallback; no CSV parsing) ----

    async def filter_log_page(
        self, current: int = 1, row_count: int = 500
    ) -> list[dict]:
        payload = await self._request_json(
            "POST",
            "diagnostics/log/core/filter",
            json={"current": current, "rowCount": row_count},
        )
        return self._log_rows(payload, "filter")

    async def system_log_page(
        self, current: int = 1, row_count: int = 500
    ) -> list[dict]:
        payload = await self._request_json(
            "POST",
            "diagnostics/log/core/system",
            json={"current": current, "rowCount": row_count},
        )
        return self._log_rows(payload, "system")

    @staticmethod
    def _log_rows(payload, name: str) -> list[dict]:
        if not isinstance(payload, dict) or not isinstance(payload.get("rows"), list):
            raise BadPayload(f"{name} log: expected an object with a 'rows' list")
        return payload["rows"]

    # ---- context ----

    async def arp(self) -> list[ArpEntry]:
        rows = self._log_rows(
            await self._request_json(
                "POST",
                "diagnostics/interface/search_arp",
                # rowCount=-1 returns ALL rows (verified); {} risks the
                # server's small default page size.
                json={"current": 1, "rowCount": -1, "searchPhrase": ""},
            ),
            "arp",
        )
        try:
            return [ArpEntry.model_validate(row) for row in rows]
        except ValidationError:
            raise BadPayload("arp: unexpected entry shape") from None

    async def interfaces(self) -> list[InterfaceInfo]:
        rows = self._log_rows(
            await self._request_json(
                "POST",
                "interfaces/overview/interfacesInfo",
                json={"current": 1, "rowCount": -1, "searchPhrase": ""},
            ),
            "interfaces",
        )
        try:
            return [InterfaceInfo.model_validate(row) for row in rows]
        except ValidationError:
            raise BadPayload("interfaces: unexpected entry shape") from None

    async def firewall_stats(self):
        return await self._request_json("GET", "diagnostics/firewall/stats")

    async def firmware_status(self) -> dict:
        payload = await self._request_json("GET", "core/firmware/status")
        if not isinstance(payload, dict):
            raise BadPayload("firmware status: expected a JSON object")
        return payload

    async def firmware_check(self) -> dict:
        """Trigger a live update CHECK (metadata refresh only, never an
        install), wait for it to finish, then return the fresh status.

        POST core/firmware/check → poll GET core/firmware/upgradestatus every
        2 s until status == "done" (FIRMWARE_CHECK_TIMEOUT_SEC, default 60) →
        GET core/firmware/status. Raises FirmwareCheckTimeout on timeout; the
        caller falls back to firmware_status()."""
        await self._request_json("POST", "core/firmware/check")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.settings.firmware_check_timeout_sec
        while True:
            payload = await self._request_json("GET", "core/firmware/upgradestatus")
            status = payload.get("status") if isinstance(payload, dict) else None
            if status == "done":
                break
            if loop.time() + self._FIRMWARE_POLL_SEC >= deadline:
                raise FirmwareCheckTimeout(
                    "firmware update check did not finish within"
                    f" {self.settings.firmware_check_timeout_sec}s"
                )
            await asyncio.sleep(self._FIRMWARE_POLL_SEC)
        return await self.firmware_status()

    async def download_config(self) -> str:
        response = await self._request("GET", "core/backup/download/this")
        text = response.text
        if not text.lstrip().startswith("<"):
            raise BadPayload("config download: expected XML")
        return text