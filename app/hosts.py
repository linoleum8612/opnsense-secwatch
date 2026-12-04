"""Passive internal host inventory, new-device detection and per-host
behaviour profiling.

Builds an inventory of internal devices from two existing OPNsense data
sources without extra API calls or LLM prompts:
  1. Non-expired ARP entries on internal interfaces (from ZoneMap).
  2. Internal-zone ``per_src`` entries from closed firewall-log windows.

``HostProfiler`` learns each inventoried host's usual passed destination
ports and per-window distinct-destination counts, and raises the
``new_dest_port`` / ``host_fanout`` Stage 1 flags. Like the rolling baseline,
the profile is learned only AFTER a window has been evaluated, so a new
behaviour never hides inside its own history.

Never raises into the monitor poll loop.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import statistics
import time
from typing import TYPE_CHECKING

from app import db
from app.config import Settings
from app.opnsense import ArpEntry, ZoneMap

if TYPE_CHECKING:
    from app.condenser import WindowDigest
    from app.notifier import DiscordNotifier

logger = logging.getLogger(__name__)

EXCLUDED_ZONES = frozenset({"WAN", "UNKNOWN"})
MAC_HISTORY_MAX = 3
MAX_ANNOUNCE_ATTEMPTS = 3
NEW_HOST_WINDOW_SEC = 86400.0
QUIET_HOST_WINDOW_SEC = 7 * 86400.0
HOST_STATES = frozenset({"new", "learning", "ready", "quiet"})

HOST_SAMPLES_MAX = 30
FLAG_NEW_DEST_PORT = "new_dest_port"
FLAG_HOST_FANOUT = "host_fanout"


def _is_trackable_ip(ip: str, zone_map: ZoneMap) -> bool:
    """Return True iff *ip* is a valid non-special internal address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if (
        addr.is_unspecified
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
    ):
        return False
    if zone_map.is_firewall_ip(ip) or zone_map.is_broadcast(ip):
        return False
    zone = zone_map.zone_of(ip)
    return bool(zone) and zone not in EXCLUDED_ZONES


def _is_internal_arp_entry(entry: ArpEntry, zone_map: ZoneMap) -> str | None:
    """Return the internal zone name for a non-expired internal ARP entry, else None."""
    if entry.expired:
        return None
    ip = (entry.ip or "").strip()
    if not ip or not _is_trackable_ip(ip, zone_map):
        return None
    intf_l = (entry.intf or "").strip().lower()
    desc_l = (entry.intf_description or "").strip().lower()
    if intf_l in ("wan", "lo0", "loopback") or desc_l in ("wan", "loopback"):
        return None
    wan_if = (zone_map.topology.get("wan_if") or "").strip().lower()
    if wan_if and intf_l == wan_if:
        return None
    for name in (intf_l, desc_l):
        if name:
            mapped = zone_map.interface_zone(name)
            if mapped in ("WAN", None):
                return None
    return zone_map.zone_of(ip)


def _collect_window_candidates(
    zone_map: ZoneMap, digest: WindowDigest | None
) -> dict[str, dict]:
    """Merge non-expired internal ARP entries and internal-zone per_src rows."""
    candidates: dict[str, dict] = {}
    for entry in zone_map.arp_entries():
        zone = _is_internal_arp_entry(entry, zone_map)
        if zone is None:
            continue
        ip = entry.ip.strip()
        mac = (entry.mac or "").strip().lower()
        vendor = (entry.manufacturer or "").strip()
        hostname = (entry.hostname or "").strip()
        existing = candidates.get(ip)
        if existing is None:
            candidates[ip] = {
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "hostname": hostname,
                "zone": zone,
                "source": "arp",
            }
        else:
            if mac and not existing["mac"]:
                existing["mac"] = mac
            if vendor and not existing["vendor"]:
                existing["vendor"] = vendor
            if hostname and not existing["hostname"]:
                existing["hostname"] = hostname

    if digest is not None:
        for row in getattr(digest, "per_src", ()) or ():
            ip = (getattr(row, "src", "") or "").strip()
            zone = (getattr(row, "zone", "") or "").strip()
            if not ip or not zone or zone in EXCLUDED_ZONES:
                continue
            if not _is_trackable_ip(ip, zone_map):
                continue
            if ip in candidates:
                if not candidates[ip]["zone"]:
                    candidates[ip]["zone"] = zone
                continue
            candidates[ip] = {
                "ip": ip,
                "mac": "",
                "vendor": "",
                "hostname": "",
                "zone": zone,
                "source": "log",
            }
    return candidates


def _upsert_window_hosts_sync(
    db_path: str,
    candidates: dict[str, dict],
    *,
    now: float,
    learning_hours: int,
    hosts_max: int,
) -> list[dict]:
    """Upsert window hosts, handle initial seeding + cap, return unannounced rows."""
    conn = db._connect(db_path)
    try:
        with conn:
            if candidates:
                was_empty = conn.execute("SELECT 1 FROM hosts LIMIT 1").fetchone() is None
                seeded_val = 1 if was_empty else 0
                announced_val = 1 if was_empty else 0
                learning_until = now + max(0, int(learning_hours)) * 3600.0

                for ip, info in candidates.items():
                    row = conn.execute(
                        "SELECT mac, vendor, hostname, zone, mac_history"
                        " FROM hosts WHERE ip = ?",
                        (ip,),
                    ).fetchone()
                    if row is None:
                        conn.execute(
                            "INSERT INTO hosts ("
                            " ip, mac, vendor, hostname, zone, first_seen, last_seen,"
                            " first_source, seen_windows, learning_until, seeded,"
                            " announced, mac_history, announce_attempts"
                            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, '[]', 0)",
                            (
                                ip,
                                info["mac"],
                                info["vendor"],
                                info["hostname"],
                                info["zone"],
                                now,
                                now,
                                info["source"],
                                learning_until,
                                seeded_val,
                                announced_val,
                            ),
                        )
                    else:
                        old_mac = (row["mac"] or "").strip().lower()
                        new_mac = info["mac"]
                        try:
                            mac_history = json.loads(row["mac_history"] or "[]")
                            if not isinstance(mac_history, list):
                                mac_history = []
                        except ValueError:
                            mac_history = []
                        if new_mac and old_mac and new_mac != old_mac:
                            mac_history.append(
                                {"old_mac": old_mac, "new_mac": new_mac, "ts": now}
                            )
                            mac_history = mac_history[-MAC_HISTORY_MAX:]
                            mac_val = new_mac
                        else:
                            mac_val = new_mac or old_mac
                        vendor_val = info["vendor"] or (row["vendor"] or "")
                        hostname_val = info["hostname"] or (row["hostname"] or "")
                        zone_val = info["zone"] or (row["zone"] or "")
                        conn.execute(
                            "UPDATE hosts SET mac = ?, vendor = ?, hostname = ?, zone = ?,"
                            " last_seen = ?, seen_windows = seen_windows + 1,"
                            " mac_history = ? WHERE ip = ?",
                            (
                                mac_val,
                                vendor_val,
                                hostname_val,
                                zone_val,
                                now,
                                json.dumps(mac_history),
                                ip,
                            ),
                        )

                if hosts_max > 0:
                    conn.execute(
                        "DELETE FROM hosts WHERE ip NOT IN ("
                        " SELECT ip FROM hosts"
                        " ORDER BY last_seen DESC, first_seen DESC, ip ASC LIMIT ?"
                        ")",
                        (int(hosts_max),),
                    )

            rows = conn.execute(
                "SELECT * FROM hosts WHERE announced = 0 ORDER BY first_seen ASC, ip ASC"
            ).fetchall()
            return [dict(r) for r in rows]
    finally:
        conn.close()


def _mark_announced_sync(db_path: str, ips: list[str]) -> None:
    if not ips:
        return
    conn = db._connect(db_path)
    try:
        placeholders = ",".join("?" for _ in ips)
        with conn:
            conn.execute(
                f"UPDATE hosts SET announced = 1 WHERE ip IN ({placeholders})",
                tuple(ips),
            )
    finally:
        conn.close()


def _record_announce_failure_sync(db_path: str, ips: list[str]) -> None:
    if not ips:
        return
    conn = db._connect(db_path)
    try:
        placeholders = ",".join("?" for _ in ips)
        with conn:
            conn.execute(
                f"UPDATE hosts SET"
                f" announce_attempts = announce_attempts + 1,"
                f" announced = CASE WHEN announce_attempts + 1 >= ? THEN 1 ELSE 0 END"
                f" WHERE ip IN ({placeholders})",
                (MAX_ANNOUNCE_ATTEMPTS, *ips),
            )
    finally:
        conn.close()


class HostInventory:
    """Window-close inventory capture and batched new-device alerting."""

    def __init__(self, db_path: str, settings: Settings):
        self.db_path = db_path
        self.settings = settings

    async def record_window(
        self,
        zone_map: ZoneMap | None,
        digest: WindowDigest | None,
        *,
        notifier: DiscordNotifier | None = None,
        now: float | None = None,
    ) -> list[dict]:
        """Merge ARP + per_src hosts and send at most one new-device alert."""
        if not self.settings.host_tracking or zone_map is None:
            return []
        ts = time.time() if now is None else float(now)
        candidates = _collect_window_candidates(zone_map, digest)
        unannounced = await asyncio.to_thread(
            _upsert_window_hosts_sync,
            self.db_path,
            candidates,
            now=ts,
            learning_hours=self.settings.host_learning_hours,
            hosts_max=self.settings.hosts_max,
        )
        if not unannounced:
            return []

        ips = [row["ip"] for row in unannounced]
        webhook_set = bool(self.settings.discord_webhook_url.get_secret_value())
        if not self.settings.new_device_alerts or notifier is None or not webhook_set:
            await asyncio.to_thread(_mark_announced_sync, self.db_path, ips)
            return unannounced

        sent = False
        try:
            sent = await notifier.send_new_devices(unannounced)
        except Exception as exc:
            logger.warning("new device notification failed (%s)", type(exc).__name__)
            sent = False

        if sent:
            await asyncio.to_thread(_mark_announced_sync, self.db_path, ips)
        else:
            await asyncio.to_thread(_record_announce_failure_sync, self.db_path, ips)
        return unannounced


def _countable_dst(dst: str, zone_map: ZoneMap) -> bool:
    """A destination that counts for the behaviour profile: any internal or
    internet address except firewall-own, broadcast/multicast and loopback."""
    try:
        addr = ipaddress.ip_address(dst)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_multicast:
        return False
    return not (zone_map.is_firewall_ip(dst) or zone_map.is_broadcast(dst))


def _window_observations(
    digest: WindowDigest, zone_map: ZoneMap, ephemeral_floor: int
) -> dict[str, dict]:
    """Per internal source: passed ``proto/port`` keys below the ephemeral
    floor and distinct passed destination IPs. Only pass flows from trackable
    internal sources count — blocked traffic is covered by other detectors.
    Ephemeral ports are ignored in learning and evaluation alike."""
    obs: dict[str, dict] = {}
    for flow in digest.all_flows or digest.flows:
        if flow.action != "pass":
            continue
        src = (flow.src or "").strip()
        if not _is_trackable_ip(src, zone_map):
            continue
        if not _countable_dst(flow.dst, zone_map):
            continue
        entry = obs.setdefault(src, {"ports": set(), "dst_ips": set()})
        entry["dst_ips"].add(flow.dst)
        if flow.dport is not None and flow.dport < ephemeral_floor:
            entry["ports"].add(f"{flow.proto.lower()}/{flow.dport}")
    return obs


def _profile_samples(raw: str | None) -> list[int]:
    try:
        parsed = json.loads(raw or "[]")
    except ValueError:
        return []
    if not isinstance(parsed, list):
        return []
    return [int(x) for x in parsed if isinstance(x, (int, float))]


def _load_profile_state_sync(
    db_path: str, ips: list[str]
) -> tuple[dict[str, dict], dict[str, set[str]], dict[str, list[int]]]:
    """One batched read per window: host rows, known port keys, sample lists."""
    placeholders = ",".join("?" for _ in ips)
    params = tuple(ips)
    conn = db._connect(db_path)
    try:
        hosts = {
            r["ip"]: dict(r)
            for r in conn.execute(
                f"SELECT ip, first_seen, learning_until FROM hosts"
                f" WHERE ip IN ({placeholders})",
                params,
            )
        }
        profiles: dict[str, set[str]] = {}
        for r in conn.execute(
            f"SELECT ip, key FROM host_profile"
            f" WHERE kind = 'port' AND ip IN ({placeholders})",
            params,
        ):
            profiles.setdefault(r["ip"], set()).add(r["key"])
        samples = {
            r["ip"]: _profile_samples(r["samples_json"])
            for r in conn.execute(
                f"SELECT ip, samples_json FROM host_samples WHERE ip IN ({placeholders})",
                params,
            )
        }
        return hosts, profiles, samples
    finally:
        conn.close()


def _host_flags(
    ports: set[str],
    dst_count: int,
    known_ports: set[str],
    samples: list[int],
    settings: Settings,
) -> list[str]:
    flags: list[str] = []
    if len(ports - known_ports) >= settings.host_new_port_min:
        flags.append(FLAG_NEW_DEST_PORT)
    if samples:
        mean = statistics.fmean(samples)
        std = statistics.pstdev(samples)
        threshold = mean + settings.host_fanout_sigma * max(
            std, settings.host_fanout_std_floor
        )
        if dst_count > threshold and dst_count >= settings.host_fanout_min_ips:
            flags.append(FLAG_HOST_FANOUT)
    return flags


def _learn_sync(
    db_path: str, obs: dict[str, dict], *, now: float, max_ports: int
) -> None:
    """Merge this window's passed ports and destination counts into the
    profile. Only inventoried hosts are learned; the hosts row is created by
    HostInventory.record_window earlier in the same window close."""
    placeholders = ",".join("?" for _ in obs)
    conn = db._connect(db_path)
    try:
        with conn:
            known = {
                r["ip"]
                for r in conn.execute(
                    f"SELECT ip FROM hosts WHERE ip IN ({placeholders})", tuple(obs)
                )
            }
            for ip in sorted(obs):
                if ip not in known:
                    continue
                entry = obs[ip]
                for key in sorted(entry["ports"]):
                    conn.execute(
                        "INSERT INTO host_profile"
                        " (ip, kind, key, first_seen, last_seen, hits)"
                        " VALUES (?, 'port', ?, ?, ?, 1)"
                        " ON CONFLICT(ip, kind, key) DO UPDATE SET"
                        " last_seen = excluded.last_seen, hits = hits + 1",
                        (ip, key, now, now),
                    )
                if max_ports > 0:
                    conn.execute(
                        "DELETE FROM host_profile WHERE ip = ? AND kind = 'port'"
                        " AND key NOT IN ("
                        " SELECT key FROM host_profile WHERE ip = ? AND kind = 'port'"
                        " ORDER BY last_seen DESC, key ASC LIMIT ?)",
                        (ip, ip, int(max_ports)),
                    )
                row = conn.execute(
                    "SELECT samples_json FROM host_samples WHERE ip = ?", (ip,)
                ).fetchone()
                samples = _profile_samples(row["samples_json"] if row else None)
                samples.append(len(entry["dst_ips"]))
                samples = samples[-HOST_SAMPLES_MAX:]
                conn.execute(
                    "INSERT INTO host_samples (ip, samples_json) VALUES (?, ?)"
                    " ON CONFLICT(ip) DO UPDATE SET samples_json = excluded.samples_json",
                    (ip, json.dumps(samples)),
                )
    finally:
        conn.close()


class HostProfiler:
    """Per-host passed-traffic profile. ``evaluate`` runs BEFORE the
    gatekeeper; ``learn`` runs AFTER the window is processed (like the rolling
    baseline), so a new behaviour is flagged in its first window."""

    def __init__(self, db_path: str, settings: Settings):
        self.db_path = db_path
        self.settings = settings

    async def evaluate(
        self,
        digest: WindowDigest,
        zone_map: ZoneMap | None,
        now: float | None = None,
    ) -> dict[str, list[str]]:
        """Host flags per eligible internal source (empty dict = none)."""
        if not self.settings.host_tracking or zone_map is None:
            return {}
        ts = time.time() if now is None else float(now)
        obs = _window_observations(
            digest, zone_map, self.settings.host_ephemeral_port_floor
        )
        if not obs:
            return {}
        ips = sorted(obs)
        hosts, profiles, samples = await asyncio.to_thread(
            _load_profile_state_sync, self.db_path, ips
        )
        result: dict[str, list[str]] = {}
        for ip in ips:
            row = hosts.get(ip)
            if row is None:
                continue  # not inventoried yet
            learned = samples.get(ip, [])
            # Eligibility: learning period elapsed AND enough observed windows.
            # HOST_LEARNING_HOURS=0 still waits for the samples.
            if ts < effective_learning_until(row, self.settings.host_learning_hours):
                continue
            if len(learned) < self.settings.host_baseline_min_windows:
                continue
            flags = _host_flags(
                obs[ip]["ports"],
                len(obs[ip]["dst_ips"]),
                profiles.get(ip, set()),
                learned,
                self.settings,
            )
            if flags:
                result[ip] = flags
        return result

    async def learn(
        self,
        digest: WindowDigest,
        zone_map: ZoneMap | None,
        now: float | None = None,
    ) -> None:
        if not self.settings.host_tracking or zone_map is None:
            return
        ts = time.time() if now is None else float(now)
        obs = _window_observations(
            digest, zone_map, self.settings.host_ephemeral_port_floor
        )
        if not obs:
            return
        await asyncio.to_thread(
            _learn_sync,
            self.db_path,
            obs,
            now=ts,
            max_ports=self.settings.host_profile_max_ports,
        )


def effective_learning_until(
    row: dict, learning_hours: int | None = None
) -> float:
    """Compute learning deadline from ``first_seen`` + current hours, or fall
    back to the stored ``learning_until`` column when *learning_hours* is None."""
    if learning_hours is None:
        return float(row.get("learning_until") or 0.0)
    first_seen = float(row.get("first_seen") or 0.0)
    return first_seen + max(0, int(learning_hours)) * 3600.0


def host_state(
    row: dict, now: float, learning_hours: int | None = None
) -> str:
    """Compute host lifecycle state: new, learning, ready, or quiet."""
    first_seen = float(row.get("first_seen") or 0.0)
    last_seen = float(row.get("last_seen") or 0.0)
    learning_until = effective_learning_until(row, learning_hours)
    seeded = bool(row.get("seeded"))
    if not seeded and (now - first_seen) < NEW_HOST_WINDOW_SEC:
        return "new"
    if (now - last_seen) >= QUIET_HOST_WINDOW_SEC:
        return "quiet"
    if learning_hours is None:
        if learning_until and now < learning_until:
            return "learning"
    elif learning_hours > 0 and now < learning_until:
        return "learning"
    return "ready"


def _shape_host(
    row: dict, now: float, learning_hours: int | None = None
) -> dict:
    try:
        mac_history = json.loads(row.get("mac_history") or "[]")
        if not isinstance(mac_history, list):
            mac_history = []
    except ValueError:
        mac_history = []
    return {
        "ip": row["ip"],
        "mac": row.get("mac") or "",
        "vendor": row.get("vendor") or "",
        "hostname": row.get("hostname") or "",
        "zone": row.get("zone") or "",
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "first_source": row["first_source"],
        "seen_windows": row["seen_windows"],
        "learning_until": effective_learning_until(row, learning_hours),
        "seeded": bool(row.get("seeded")),
        "announced": bool(row.get("announced")),
        "mac_history": mac_history,
        "state": host_state(row, now, learning_hours=learning_hours),
    }


async def _attach_profile_details(
    db_path: str, page: list[dict], min_windows: int
) -> None:
    """Detail-row data for one page of hosts: usual ports (top 10 by hits),
    known-port count, observed sample windows and recent behaviour-flag
    incidents (flags come from the window's flags_json, same as the UI feed)."""
    if not page:
        return
    ips = [h["ip"] for h in page]
    placeholders = ",".join("?" for _ in ips)
    port_rows = await db.fetchall(
        f"SELECT ip, key, hits FROM host_profile"
        f" WHERE kind = 'port' AND ip IN ({placeholders})"
        f" ORDER BY hits DESC, key ASC",
        tuple(ips), db_path=db_path,
    )
    sample_rows = await db.fetchall(
        f"SELECT ip, samples_json FROM host_samples WHERE ip IN ({placeholders})",
        tuple(ips), db_path=db_path,
    )
    inc_rows = await db.fetchall(
        "SELECT i.id, i.src_ip, i.created_at, i.title, w.flags_json"
        " FROM incidents i JOIN windows w ON w.id = i.window_id"
        f" WHERE i.src_ip IN ({placeholders})"
        " AND (w.flags_json LIKE '%new_dest_port%' OR w.flags_json LIKE '%host_fanout%')"
        " ORDER BY i.created_at DESC LIMIT ?",
        (*ips, 5 * len(ips)), db_path=db_path,
    )
    ports_by_ip: dict[str, list[dict]] = {}
    for row in port_rows:
        ports_by_ip.setdefault(row["ip"], []).append(
            {"key": row["key"], "hits": row["hits"]}
        )
    samples_by_ip = {r["ip"]: _profile_samples(r["samples_json"]) for r in sample_rows}
    flags_by_ip: dict[str, list[dict]] = {}
    for row in inc_rows:
        try:
            flags = json.loads(row["flags_json"] or "[]")
        except ValueError:
            flags = []
        host_flags = [f for f in flags if f in (FLAG_NEW_DEST_PORT, FLAG_HOST_FANOUT)]
        if not host_flags:
            continue
        entries = flags_by_ip.setdefault(row["src_ip"], [])
        if len(entries) < 5:
            entries.append({
                "id": row["id"],
                "created_at": row["created_at"],
                "title": row["title"] or "",
                "flags": host_flags,
            })
    for h in page:
        ports = ports_by_ip.get(h["ip"], [])
        h["usual_ports"] = ports[:10]
        h["known_ports"] = len(ports)
        sample_count = len(samples_by_ip.get(h["ip"], []))
        h["sample_windows"] = sample_count
        h["needs_windows"] = max(0, min_windows - sample_count)
        h["recent_flags"] = flags_by_ip.get(h["ip"], [])


async def query_hosts(
    db_path: str,
    *,
    zone: str | None = None,
    state: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
    now: float | None = None,
    min_windows: int = 10,
    learning_hours: int | None = None,
) -> dict:
    """Return ``{summary: {total, new_24h, learning, quiet_7d}, hosts: [...]}``."""
    ts = time.time() if now is None else float(now)
    rows = await db.fetchall(
        "SELECT * FROM hosts ORDER BY last_seen DESC, first_seen DESC, ip ASC",
        db_path=db_path,
    )
    all_shaped = [_shape_host(r, ts, learning_hours=learning_hours) for r in rows]
    summary = {
        "total": len(all_shaped),
        "new_24h": sum(1 for h in all_shaped if h["state"] == "new"),
        "learning": sum(1 for h in all_shaped if h["state"] == "learning"),
        "quiet_7d": sum(1 for h in all_shaped if h["state"] == "quiet"),
    }

    zone_f = (zone or "").strip().upper()
    state_f = (state or "").strip().lower()
    q_f = (q or "").strip().lower()

    filtered = []
    for h in all_shaped:
        if zone_f and h["zone"].upper() != zone_f:
            continue
        if state_f and h["state"] != state_f:
            continue
        if q_f:
            haystack = " ".join(
                (h["ip"], h["mac"], h["vendor"], h["hostname"], h["zone"])
            ).lower()
            if q_f not in haystack:
                continue
        filtered.append(h)

    page = filtered[offset : offset + limit]
    await _attach_profile_details(db_path, page, min_windows)
    return {
        "summary": summary,
        "hosts": page,
        "filtered_total": len(filtered),
        "zones": sorted({h["zone"] for h in all_shaped if h["zone"]}),
        "now": ts,
    }
