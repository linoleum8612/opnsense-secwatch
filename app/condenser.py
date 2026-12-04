"""Log windowing, digest and the deterministic Stage 1 gatekeeper (§4).

Zero LLM tokens: everything here is plain aggregation + threshold rules.
The baseline is updated by the caller (Monitor) only AFTER a window has been
evaluated, so a spike never hides inside its own statistics.
"""

from __future__ import annotations

import hashlib
import statistics
from collections import deque
from datetime import datetime
from itertools import zip_longest

from pydantic import BaseModel, ConfigDict, Field

from app.config import Settings
from app.opnsense import FwEvent, ZoneMap

# Stage 1 flags that "loud WAN default-deny noise" alone must never raise.
_NOISE_SUPPRESSIBLE = frozenset(
    {"port_scan", "host_sweep", "block_count_anomaly", "auth_burst"}
)


def _ports(spec: str) -> frozenset[int]:
    ports: set[int] = set()
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            ports.add(int(token))
        except ValueError:
            continue
    return frozenset(ports)


class RollingBaseline:
    """Rolling deque of the last N windows' absolute block counts."""

    def __init__(self, maxlen: int, cold_start: int):
        self.cold_start = cold_start
        self._samples: deque[int] = deque(maxlen=maxlen)

    def update(self, block_count: int) -> None:
        self._samples.append(block_count)

    def mean_std(self) -> tuple[float, float]:
        if not self._samples:
            return 0.0, 0.0
        return statistics.fmean(self._samples), statistics.pstdev(self._samples)

    @property
    def ready(self) -> bool:
        return len(self._samples) >= self.cold_start

    @property
    def count(self) -> int:
        """Samples collected so far — read-only, for the onboarding UI's
        "learning baseline k/10" progress line."""
        return len(self._samples)


# ---- digest schema (ARCHITECTURE §4 JSON; keys exact — cache normalization
# strips "start"/"end" by name) ----

class WindowInfo(BaseModel):
    start: str  # ISO string
    end: str    # ISO string
    seconds: float
    mode: str   # window|sample


class WindowTotals(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    pass_count: int = Field(0, alias="pass")
    block_count: int = Field(0, alias="block")
    block_rate: float = 0.0
    baseline_block_count_mean: float = 0.0
    baseline_block_count_std: float = 0.0
    block_count_delta: float = 0.0


class Flow(BaseModel):
    src: str
    src_zone: str
    src_host: str | None = None
    dst: str
    dst_zone: str
    proto: str
    dport: int | None = None
    action: str
    count: int
    iface: str


class PerSrc(BaseModel):
    src: str
    zone: str
    unique_dst_ports: int
    unique_dst_ips: int
    blocks: int
    passes: int


class AuthBurst(BaseModel):
    src: str
    dst: str
    dport: int
    action: str
    count: int


class WindowDigest(BaseModel):
    window: WindowInfo
    totals: WindowTotals
    flows: list[Flow] = Field(default_factory=list)
    per_src: list[PerSrc] = Field(default_factory=list)
    auth_bursts: list[AuthBurst] = Field(default_factory=list)
    outbound_lan_blocks: int = 0
    flags: list[str] = Field(default_factory=list)
    samples: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    # Uncapped flows for the gatekeeper only (the capped `flows` above would hide
    # actors' traffic in busy windows). Never serialized / never sent to an LLM.
    all_flows: list[Flow] = Field(default_factory=list, exclude=True)


class Candidate(BaseModel):
    """One flagged actor (or the whole window when ALWAYS_EVALUATE)."""

    src: str | None
    zone: str
    flags: list[str]
    count: int
    signature: str
    digest: WindowDigest  # filtered to this actor + window totals
    samples: list[str] = Field(default_factory=list)


def _raw_line(event: FwEvent) -> str:
    sport = event.srcport if event.srcport is not None else ""
    dport = event.dstport if event.dstport is not None else ""
    return (
        f"{event.timestamp} {event.interface} {event.action} {event.protoname}"
        f" {event.src}:{sport}->{event.dst}:{dport} rule={event.label}"
    )


class Condenser:
    """Accumulates firewall events; close_window() aggregates and resets."""

    def __init__(self, settings: Settings, zone_map: ZoneMap):
        self.settings = settings
        self.zone_map = zone_map  # Monitor may swap this on context refresh
        self._events: list[FwEvent] = []

    def ingest(self, events: list[FwEvent]) -> None:
        self._events.extend(events)

    def _auth_qualifies(self, event: FwEvent) -> bool:
        """Zone-aware auth-flow rules (§4): remote ports to non-WAN targets
        (incl. the firewall's own IPs), any action; web ports only to a
        firewall IP or when blocked — never LAN→WAN browsing."""
        if event.dstport is None:
            return False
        dst_zone = self.zone_map.zone_of(event.dst)
        if event.dstport in _ports(self.settings.auth_ports_remote):
            return dst_zone != "WAN" or self.zone_map.is_firewall_ip(event.dst)
        if event.dstport in _ports(self.settings.auth_ports_web):
            return self.zone_map.is_firewall_ip(event.dst) or event.action == "block"
        return False

    def close_window(
        self,
        start: datetime,
        end: datetime,
        baseline: RollingBaseline,
        mode: str,
    ) -> WindowDigest:
        events = self._events
        self._events = []
        zm = self.zone_map

        flow_counts: dict[tuple, int] = {}
        per_src: dict[str, dict] = {}
        auth_counts: dict[tuple, int] = {}
        outbound_lan_blocks = 0
        passes = blocks = 0
        lines_by_src: dict[str, list[str]] = {}

        for event in events:
            src_zone = zm.zone_of(event.src)
            dst_zone = zm.zone_of(event.dst)
            key = (
                event.src, event.dst, event.protoname, event.dstport,
                event.action, event.interface,
            )
            flow_counts[key] = flow_counts.get(key, 0) + 1
            stats = per_src.setdefault(
                event.src,
                {"ports": set(), "ips": set(), "blocks": 0, "passes": 0},
            )
            if event.dstport is not None:
                stats["ports"].add(event.dstport)
            stats["ips"].add(event.dst)
            if event.action == "block":
                blocks += 1
                stats["blocks"] += 1
                if src_zone == "LAN" and dst_zone == "WAN":
                    outbound_lan_blocks += 1
            elif event.action == "pass":
                passes += 1
                stats["passes"] += 1
            if self._auth_qualifies(event):
                akey = (event.src, event.dst, event.dstport, event.action)
                auth_counts[akey] = auth_counts.get(akey, 0) + 1
            lines_by_src.setdefault(event.src, []).append(_raw_line(event))

        flows = [
            Flow(
                src=src, src_zone=zm.zone_of(src), src_host=zm.host_of(src),
                dst=dst, dst_zone=zm.zone_of(dst), proto=proto, dport=dport,
                action=action, count=count, iface=iface,
            )
            for (src, dst, proto, dport, action, iface), count in flow_counts.items()
        ]
        flows.sort(
            key=lambda f: (-f.count, f.src, f.dst, f.proto,
                           f.dport if f.dport is not None else -1, f.action, f.iface)
        )
        all_flows = list(flows)
        top = self.settings.top_flows
        if len(flows) > top:
            remainder = flows[top:]
            flows = flows[:top] + [
                Flow(
                    src="other", src_zone="UNKNOWN", src_host=None, dst="",
                    dst_zone="UNKNOWN", proto="", dport=None, action="",
                    count=sum(f.count for f in remainder), iface="",
                )
            ]

        mean, std = baseline.mean_std()  # BEFORE this window (caller updates after)
        total = passes + blocks
        digest = WindowDigest(
            window=WindowInfo(
                start=start.isoformat(), end=end.isoformat(),
                seconds=(end - start).total_seconds(), mode=mode,
            ),
            totals=WindowTotals(
                pass_count=passes,
                block_count=blocks,
                block_rate=blocks / total if total else 0.0,
                baseline_block_count_mean=mean,
                baseline_block_count_std=std,
                block_count_delta=blocks - mean,
            ),
            flows=flows,
            per_src=[
                PerSrc(
                    src=src, zone=zm.zone_of(src),
                    unique_dst_ports=len(s["ports"]), unique_dst_ips=len(s["ips"]),
                    blocks=s["blocks"], passes=s["passes"],
                )
                for src, s in sorted(per_src.items())
            ],
            auth_bursts=[
                AuthBurst(src=src, dst=dst, dport=dport, action=action, count=count)
                for (src, dst, dport, action), count in sorted(auth_counts.items())
            ],
            outbound_lan_blocks=outbound_lan_blocks,
            all_flows=all_flows,
        )
        # Up to ATTACH_RAW_LINES compact lines, round-robin across sources so a
        # loud actor can't crowd out everyone else. The gatekeeper drops these
        # unless the window is flagged or ATTACH_RAW_ALWAYS is set.
        n = self.settings.attach_raw_lines
        digest.samples = [
            line
            for group in zip_longest(*lines_by_src.values())
            for line in group
            if line is not None
        ][:n]
        return digest


def _signature(flags: list[str], src: str | None, zones: str) -> str:
    payload = "|".join(sorted(flags) + [src or "", zones])
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()


def build_actor_digest(
    digest_full: WindowDigest,
    src: str,
    actor_flows: list[Flow],
    flags: list[str],
    top_flows: int,
) -> WindowDigest:
    """One actor's view of a window digest (§6 Stage 2A input). Shared by the
    live gatekeeper and Pipeline.reevaluate so the payload builder's output is
    byte-identical for the same actor (stable cache keys)."""
    actor_digest = digest_full.model_copy(deep=True)
    actor_digest.all_flows = []
    actor_digest.flows = sorted(actor_flows, key=lambda f: -f.count)[:top_flows]
    actor_digest.per_src = [p for p in actor_digest.per_src if p.src == src]
    actor_digest.auth_bursts = [b for b in actor_digest.auth_bursts if b.src == src]
    actor_digest.outbound_lan_blocks = sum(
        f.count for f in actor_flows
        if f.action == "block" and f.dst_zone == "WAN"
    )
    actor_digest.flags = sorted(flags)
    actor_digest.samples = []  # samples travel on the Candidate
    return actor_digest


def _noise_target(dst: str, dst_zone: str, zone_map: ZoneMap) -> bool:
    """Firewall-own-IP / broadcast / unknown-internal — routine default-deny
    internet noise destinations."""
    return (
        zone_map.is_firewall_ip(dst)
        or zone_map.is_broadcast(dst)
        or dst_zone in ("LAN", "OPT", "UNKNOWN")
    )


def gatekeeper(
    digest_full: WindowDigest,
    settings: Settings,
    zone_map: ZoneMap,
    baseline_before: RollingBaseline,
    extra_flags: dict[str, list[str]] | None = None,
) -> list[Candidate]:
    """Deterministic per-actor evaluation (§4). Mutates digest_full.flags /
    .samples; never touches the baseline (updated AFTER evaluation).

    ``extra_flags``: per-source host behaviour flags merged
    before the "no flags → skip" check, so a source with only host flags still
    becomes a candidate. Omitted/None → identical output to the original call.
    """
    mean = digest_full.totals.baseline_block_count_mean
    std = digest_full.totals.baseline_block_count_std
    block_count = digest_full.totals.block_count
    # §15: a window following a poll gap holds catch-up events — its count is
    # not comparable to the baseline, so the anomaly rule is suppressed (all
    # other flags still work). Monitor skips the baseline update for it too.
    window_anomaly = (
        "poll_gap" not in digest_full.notes
        and baseline_before.ready
        and block_count > mean + settings.anomaly_sigma * max(std, settings.sigma_floor)
        and block_count - mean >= settings.delta_floor
    )

    flows_by_src: dict[str, list[Flow]] = {}
    for flow in digest_full.all_flows or digest_full.flows:
        flows_by_src.setdefault(flow.src, []).append(flow)

    risky_ports = _ports(settings.egress_risky_ports)

    candidates: list[Candidate] = []
    for row in digest_full.per_src:
        actor_flows = flows_by_src.get(row.src, [])
        count = row.blocks + row.passes
        flags: list[str] = []
        if row.unique_dst_ports >= settings.port_scan_min_ports:
            flags.append("port_scan")
        if row.unique_dst_ips >= settings.host_sweep_min_ips:
            flags.append("host_sweep")
        if any(
            b.count >= settings.auth_burst_min
            for b in digest_full.auth_bursts
            if b.src == row.src
        ):
            flags.append("auth_burst")
        outbound_blocks = sum(
            f.count for f in actor_flows
            if f.action == "block" and f.dst_zone == "WAN"
        )
        if row.zone == "LAN" and outbound_blocks >= settings.outbound_lan_block_min:
            flags.append("outbound_lan_block_spike")
        if row.zone not in ("WAN", "UNKNOWN"):
            egress_pass_flows = [
                f for f in actor_flows
                if f.action == "pass"
                and f.dst_zone == "WAN"
                and not zone_map.is_firewall_ip(f.dst)
                and not zone_map.is_broadcast(f.dst)
            ]
            risky_conns = (
                sum(f.count for f in egress_pass_flows if f.dport in risky_ports)
                if risky_ports
                else 0
            )
            dns_conns = (
                sum(
                    f.count for f in egress_pass_flows
                    if f.dport == 53 and f.proto.lower() in ("udp", "tcp")
                )
                if settings.egress_dns_check
                else 0
            )
            if (
                (risky_ports and risky_conns >= settings.egress_min_conns)
                or (settings.egress_dns_check and dns_conns >= settings.egress_min_conns)
            ):
                flags.append("risky_egress")
        # §15 fan-out guard: block_count_anomaly is LAN/internal-origin only
        # (never WAN or UNKNOWN) and requires a meaningful share of the
        # window's blocks.
        if (
            window_anomaly
            and row.zone not in ("WAN", "UNKNOWN")
            and row.blocks >= settings.anomaly_min_actor_blocks
            and row.blocks >= settings.anomaly_min_actor_share * block_count
        ):
            flags.append("block_count_anomaly")

        # Zone-aware budget protection: blocked WAN → firewall-own-IP /
        # broadcast / unknown-internal noise alone raises no scan/sweep/anomaly
        # flag, unless the target is an exposed service (pass action or auth
        # port) or the WAN burst ≥ WAN_NOISE_SPIKE_X × baseline mean (after
        # cold start).
        if row.zone == "WAN" and actor_flows:
            # "Exposed" = traffic was actually allowed; a BLOCKED probe of an
            # auth port is routine internet noise, not an exposed service.
            exposed = any(f.action == "pass" for f in actor_flows)
            noise_only = all(
                f.action == "block" and _noise_target(f.dst, f.dst_zone, zone_map)
                for f in actor_flows
            )
            burst_override = (
                baseline_before.ready
                and count >= settings.wan_noise_spike_x * mean
            )
            if not exposed and noise_only and not burst_override:
                flags = [f for f in flags if f not in _NOISE_SUPPRESSIBLE]

        # Host behaviour flags (already eligibility-checked by the caller).
        if extra_flags:
            extra = extra_flags.get(row.src)
            if extra:
                flags = sorted(set(flags) | set(extra))

        if not flags:
            continue

        zone_counts: dict[str, int] = {}
        for flow in actor_flows:
            zone_counts[flow.dst_zone] = zone_counts.get(flow.dst_zone, 0) + flow.count
        dst_zone = (
            max(sorted(zone_counts), key=zone_counts.get) if zone_counts else "UNKNOWN"
        )
        actor_digest = build_actor_digest(
            digest_full, row.src, actor_flows, flags, settings.top_flows
        )
        candidates.append(
            Candidate(
                src=row.src,
                zone=row.zone,
                flags=sorted(flags),
                count=count,
                signature=_signature(flags, row.src, f"{row.zone}->{dst_zone}"),
                digest=actor_digest,
            )
        )

    # LAN first, then by count (loud WAN noise must not mask a LAN attacker).
    candidates.sort(key=lambda c: (0 if c.zone == "LAN" else 1, -c.count, c.src or ""))
    candidates = candidates[: settings.max_candidates]

    if not candidates and settings.always_evaluate:
        total = digest_full.totals.pass_count + digest_full.totals.block_count
        candidates = [
            Candidate(
                src=None, zone="UNKNOWN", flags=[], count=total,
                signature=hashlib.sha1(b"window").hexdigest(),
                digest=digest_full.model_copy(deep=True),
            )
        ]

    digest_full.flags = sorted({f for c in candidates for f in c.flags})
    attach = settings.attach_raw_always
    if not digest_full.flags and not attach:
        digest_full.samples = []
    for candidate in candidates:
        if candidate.flags or attach:
            candidate.samples = [
                line for line in digest_full.samples
                if candidate.src is None or f" {candidate.src}:" in line
            ][: settings.attach_raw_lines]
    return candidates