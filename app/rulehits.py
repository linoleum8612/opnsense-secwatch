"""Per-rule firewall-log hit aggregation, persistence and summary queries.

Purely additive evidence layer: tallies pass/block rule hits from ``FwEvent.rid``
without altering the condenser, digest, or LLM payloads. Sources are IP strings
only (no payloads or secrets).
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from app import db
from app.opnsense import FwEvent

MAX_SOURCES_PER_WINDOW = 50
MAX_PORTS_PER_WINDOW = 20
MAX_SOURCES_PER_RULE = 500
MAX_DISTINCT_SOURCES_UNION = 2000
MAX_NEW_SOURCE_EXAMPLES = 10
MIN_COVERAGE_FOR_NO_TRAFFIC_SEC = 3600.0

_MVC_RULE_LEAF_RE = re.compile(
    r"(?:^|/)OPNsense/Firewall/Filter/rules/rule\[([^\]]+)\]/([^/]+)$"
)
_WAN_IF_RE = re.compile(r"(?:^|/)interfaces/wan(?:\[[^\]]*\])?/if$")


def _truthy(value) -> bool:
    return str(value or "").strip().lower() in {"1", "enabled", "yes", "on", "true"}


@dataclass
class _RuleBucket:
    rid: str
    action: str
    interface: str
    label: str = ""
    count: int = 0
    srcs: dict[str, int] = field(default_factory=dict)
    ports: dict[int, int] = field(default_factory=dict)
    first_ts: str = ""
    last_ts: str = ""


def _top_counts(counts: dict, limit: int) -> dict:
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return {k: v for k, v in ordered}


class RuleHitAggregator:
    """In-window tally per ``(rid, action, interface)``."""

    def __init__(self) -> None:
        self._buckets: dict[tuple[str, str, str], _RuleBucket] = {}

    def add(self, events: Iterable[FwEvent]) -> None:
        """Tally events that carry a non-empty ``rid`` (empty-rid events skipped)."""
        for ev in events:
            rid = (ev.rid or "").strip()
            if not rid:
                continue
            action = (ev.action or "").strip().lower()
            interface = (ev.interface or "").strip().lower()
            key = (rid, action, interface)
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = _RuleBucket(rid=rid, action=action, interface=interface)
                self._buckets[key] = bucket
            bucket.count += 1
            if ev.label:
                bucket.label = ev.label
            if not bucket.first_ts and ev.timestamp:
                bucket.first_ts = ev.timestamp
            if ev.timestamp:
                bucket.last_ts = ev.timestamp
            src = (ev.src or "").strip()
            if src:
                bucket.srcs[src] = bucket.srcs.get(src, 0) + 1
            if ev.dstport is not None:
                bucket.ports[ev.dstport] = bucket.ports.get(ev.dstport, 0) + 1

    def reset(self) -> None:
        self._buckets.clear()

    def snapshot(self) -> list[dict]:
        """Return bounded per-(rid, action, interface) dicts without clearing."""
        out: list[dict] = []
        for bucket in self._buckets.values():
            out.append({
                "rid": bucket.rid,
                "action": bucket.action,
                "interface": bucket.interface,
                "label": bucket.label,
                "count": bucket.count,
                "srcs": _top_counts(bucket.srcs, MAX_SOURCES_PER_WINDOW),
                "ports": _top_counts(bucket.ports, MAX_PORTS_PER_WINDOW),
                "first_ts": bucket.first_ts,
                "last_ts": bucket.last_ts,
            })
        return out

    def drain(self) -> list[dict]:
        """Return bounded snapshot and reset the aggregator."""
        items = self.snapshot()
        self.reset()
        return items


def _flush_rule_hits_sync(
    db_path: str,
    buckets: list[dict],
    *,
    session_id: int | None,
    window_id: int | None,
    ts: float,
) -> None:
    if not buckets:
        return
    conn = db._connect(db_path)
    try:
        with conn:
            touched_rids: set[str] = set()
            for item in buckets:
                rid = item["rid"]
                touched_rids.add(rid)
                conn.execute(
                    "INSERT INTO rule_hits (session_id, window_id, ts, rid, action,"
                    " interface, label, count, src_json, ports_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        session_id,
                        window_id,
                        ts,
                        rid,
                        item["action"],
                        item["interface"],
                        item["label"],
                        item["count"],
                        json.dumps(item["srcs"]),
                        json.dumps({str(k): v for k, v in item["ports"].items()}),
                    ),
                )
                for src, hits in item["srcs"].items():
                    conn.execute(
                        "INSERT INTO rule_sources (rid, src, first_seen, last_seen, hits)"
                        " VALUES (?, ?, ?, ?, ?)"
                        " ON CONFLICT(rid, src) DO UPDATE SET"
                        " last_seen = MAX(rule_sources.last_seen, excluded.last_seen),"
                        " hits = rule_sources.hits + excluded.hits",
                        (rid, src, ts, ts, hits),
                    )
            for rid in touched_rids:
                conn.execute(
                    "DELETE FROM rule_sources WHERE rid = ? AND src NOT IN ("
                    " SELECT src FROM rule_sources WHERE rid = ?"
                    " ORDER BY last_seen DESC, hits DESC, src ASC LIMIT ?)",
                    (rid, rid, MAX_SOURCES_PER_RULE),
                )
    finally:
        conn.close()


async def flush_rule_hits(
    db_path: str,
    buckets: list[dict],
    *,
    session_id: int | None = None,
    window_id: int | None = None,
    ts: float | None = None,
) -> None:
    """Persist drained window buckets into ``rule_hits`` and ``rule_sources``."""
    if not buckets:
        return
    stamp = time.time() if ts is None else float(ts)
    await asyncio.to_thread(
        _flush_rule_hits_sync,
        db_path,
        buckets,
        session_id=session_id,
        window_id=window_id,
        ts=stamp,
    )


def extract_rules_from_flat(flat: dict | None) -> dict[str, dict]:
    """Parse MVC firewall filter rules from a flattened config snapshot by UUID."""
    if not isinstance(flat, dict) or not flat:
        return {}
    raw: dict[str, dict[str, str]] = {}
    for path, value in flat.items():
        m = _MVC_RULE_LEAF_RE.search(str(path))
        if not m:
            continue
        rid, field_name = m.group(1), m.group(2)
        raw.setdefault(rid, {})[field_name] = "" if value is None else str(value)
    rules: dict[str, dict] = {}
    for rid, fields in raw.items():
        source = (fields.get("source_net") or fields.get("source") or "any").strip()
        if _truthy(fields.get("source_not")) and source.lower() != "any":
            source = f"!{source}"
        dest = (fields.get("destination_net") or fields.get("destination") or "any").strip()
        if _truthy(fields.get("destination_not")) and dest.lower() != "any":
            dest = f"!{dest}"
        dport = (fields.get("destination_port") or "").strip()
        sport = (fields.get("source_port") or "").strip()
        ports = dport or (f"src:{sport}" if sport else "")
        rules[rid] = {
            "description": (fields.get("description") or fields.get("descr") or "").strip(),
            "interface": (fields.get("interface") or "").strip().lower(),
            "action": (fields.get("action") or "").strip().lower(),
            "source": source,
            "destination": dest,
            "ports": ports,
            "enabled": _truthy(fields.get("enabled")),
            "log": _truthy(fields.get("log")),
        }
    return rules


def wan_device_from_flat(flat: dict | None) -> str:
    """Return the physical device name for ``interfaces/wan`` (e.g. ``em0``), if known."""
    if not isinstance(flat, dict):
        return ""
    for path, value in flat.items():
        if _WAN_IF_RE.search(str(path)) and value:
            return str(value).strip().lower()
    return ""


async def _latest_flat_snapshot(*, db_path: str | None = None) -> dict | None:
    row = await db.fetchone(
        "SELECT flat_json FROM audits WHERE flat_json IS NOT NULL"
        " ORDER BY created_at DESC, id DESC LIMIT 1",
        db_path=db_path,
    )
    if row is None or not row.get("flat_json"):
        return None
    try:
        parsed = json.loads(row["flat_json"])
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


async def monitored_coverage(
    since_ts: float,
    until_ts: float,
    *,
    db_path: str | None = None,
) -> float:
    """Total seconds monitoring actually ran inside ``[since_ts, until_ts]``."""
    if until_ts <= since_ts:
        return 0.0
    rows = await db.fetchall(
        "SELECT started_at, ended_at FROM sessions"
        " WHERE started_at <= ? AND (ended_at IS NULL OR ended_at >= ?)",
        (until_ts, since_ts),
        db_path=db_path,
    )
    intervals: list[tuple[float, float]] = []
    for row in rows:
        start = max(since_ts, float(row["started_at"]))
        raw_end = row["ended_at"]
        end = min(until_ts, until_ts if raw_end is None else float(raw_end))
        if end > start:
            intervals.append((start, end))
    intervals.sort()
    merged: list[list[float]] = []
    for start, end in intervals:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return round(sum(end - start for start, end in merged), 1)


async def rule_hit_summary(
    since_ts: float,
    rid: str | None = None,
    *,
    db_path: str | None = None,
    until_ts: float | None = None,
    config_rules: dict[str, dict] | None = None,
) -> list[dict]:
    """Aggregate per-rule traffic evidence since ``since_ts``, joined to config UUIDs."""
    where = ["ts >= ?"]
    params: list = [since_ts]
    if until_ts is not None:
        where.append("ts <= ?")
        params.append(until_ts)
    if rid is not None:
        where.append("rid = ?")
        params.append(rid)

    rows = await db.fetchall(
        "SELECT rid, action, interface, label, count, src_json, ports_json, ts"
        f" FROM rule_hits WHERE {' AND '.join(where)} ORDER BY ts ASC, id ASC",
        tuple(params),
        db_path=db_path,
    )
    if not rows:
        return []

    agg: dict[str, dict] = {}
    for row in rows:
        row_rid = row["rid"]
        entry = agg.get(row_rid)
        if entry is None:
            entry = {
                "rid": row_rid,
                "label": "",
                "action": "",
                "interfaces": set(),
                "hits": 0,
                "srcs": set(),
                "ports": {},
                "first_seen": float(row["ts"]),
                "last_seen": float(row["ts"]),
            }
            agg[row_rid] = entry
        if row.get("label"):
            entry["label"] = row["label"]
        if row.get("action"):
            entry["action"] = row["action"]
        if row.get("interface"):
            entry["interfaces"].add(row["interface"])
        entry["hits"] += int(row.get("count") or 0)
        ts_val = float(row["ts"])
        if ts_val < entry["first_seen"]:
            entry["first_seen"] = ts_val
        if ts_val > entry["last_seen"]:
            entry["last_seen"] = ts_val

        try:
            srcs = json.loads(row.get("src_json") or "{}")
        except ValueError:
            srcs = {}
        if isinstance(srcs, dict):
            for src in srcs:
                if len(entry["srcs"]) >= MAX_DISTINCT_SOURCES_UNION:
                    break
                entry["srcs"].add(src)

        try:
            ports = json.loads(row.get("ports_json") or "{}")
        except ValueError:
            ports = {}
        if isinstance(ports, dict):
            for port_str, hits in ports.items():
                try:
                    port = int(port_str)
                except (TypeError, ValueError):
                    continue
                entry["ports"][port] = entry["ports"].get(port, 0) + int(hits or 0)

    src_where = ["first_seen >= ?"]
    src_params: list = [since_ts]
    if until_ts is not None:
        src_where.append("first_seen <= ?")
        src_params.append(until_ts)
    if rid is not None:
        src_where.append("rid = ?")
        src_params.append(rid)
    new_src_rows = await db.fetchall(
        "SELECT rid, src FROM rule_sources"
        f" WHERE {' AND '.join(src_where)}"
        " ORDER BY hits DESC, last_seen DESC, src ASC",
        tuple(src_params),
        db_path=db_path,
    )
    new_by_rid: dict[str, dict] = {}
    for row in new_src_rows:
        bucket = new_by_rid.setdefault(row["rid"], {"count": 0, "examples": []})
        bucket["count"] += 1
        if len(bucket["examples"]) < MAX_NEW_SOURCE_EXAMPLES:
            bucket["examples"].append(row["src"])

    if config_rules is None:
        flat = await _latest_flat_snapshot(db_path=db_path)
        config_rules = extract_rules_from_flat(flat)

    results: list[dict] = []
    for row_rid, entry in agg.items():
        top_ports = [
            {"port": port, "hits": hits}
            for port, hits in sorted(
                entry["ports"].items(), key=lambda kv: (-kv[1], kv[0])
            )[:MAX_PORTS_PER_WINDOW]
        ]
        item: dict = {
            "rid": row_rid,
            "label": entry["label"],
            "action": entry["action"],
            "interfaces": sorted(entry["interfaces"]),
            "hits": entry["hits"],
            "distinct_sources": len(entry["srcs"]),
            "top_ports": top_ports,
            "first_seen": entry["first_seen"],
            "last_seen": entry["last_seen"],
            "new_sources": new_by_rid.get(row_rid, {"count": 0, "examples": []}),
        }
        cfg = config_rules.get(row_rid)
        if cfg is not None:
            item.update(cfg)
        results.append(item)

    results.sort(key=lambda r: (-r["hits"], -r["last_seen"], r["rid"]))
    return results


async def rules_hits_payload(
    db_path: str,
    hours: int = 24,
    *,
    now: float | None = None,
) -> dict:
    """Full payload for ``GET /api/rules/hits`` and the Exposure page."""
    until_ts = time.time() if now is None else float(now)
    since_ts = until_ts - hours * 3600.0
    flat = await _latest_flat_snapshot(db_path=db_path)
    config_rules = extract_rules_from_flat(flat)
    wan_device = wan_device_from_flat(flat)
    monitored_sec = await monitored_coverage(since_ts, until_ts, db_path=db_path)
    rules = await rule_hit_summary(
        since_ts, db_path=db_path, until_ts=until_ts, config_rules=config_rules
    )

    hit_rids = {r["rid"] for r in rules}
    logging_off: list[dict] = []
    no_traffic: list[dict] = []
    if flat is not None:
        for cfg_rid, cfg in config_rules.items():
            if not (cfg["enabled"] and cfg["action"] == "pass"):
                continue
            entry = {"rid": cfg_rid, **cfg}
            if not cfg["log"] and cfg_rid not in hit_rids:
                logging_off.append(entry)
            elif (
                monitored_sec >= MIN_COVERAGE_FOR_NO_TRAFFIC_SEC
                and cfg_rid not in hit_rids
            ):
                no_traffic.append(entry)

    return {
        "coverage": {
            "monitored_sec": monitored_sec,
            "since": since_ts,
            "until": until_ts,
        },
        "rules": rules,
        "has_audit": flat is not None,
        "wan_device": wan_device,
        "logging_off": logging_off,
        "no_traffic": no_traffic,
    }


_BRACKET_ID_RE = re.compile(r"\[([^\]]+)\]")


async def rule_evidence_for_findings(
    db_path: str,
    *,
    now: float | None = None,
) -> dict[str, dict]:
    """Per-rid hit evidence in the last 24 h (falling back to 7 d) for audit display.

    Computed at render time from ``rule_hits``; never stored in audits or sent to LLMs.
    """
    until_ts = time.time() if now is None else float(now)
    evidence: dict[str, dict] = {}
    for hours, label in ((24, "24 h"), (168, "7 d")):
        rows = await rule_hit_summary(
            until_ts - hours * 3600.0,
            db_path=db_path,
            until_ts=until_ts,
            config_rules={},
        )
        for row in rows:
            evidence.setdefault(
                row["rid"],
                {
                    "hits": row["hits"],
                    "distinct_sources": row["distinct_sources"],
                    "last_seen": row["last_seen"],
                    "window_label": label,
                },
            )
    return evidence


def match_finding_evidence(rule_ref: str | None, evidence: dict[str, dict]) -> dict | None:
    """Match a finding's ``rule_ref`` (UUID or bracketed path) to rule-hit evidence."""
    if not rule_ref or not evidence:
        return None
    if rule_ref in evidence:
        return evidence[rule_ref]
    for ident in _BRACKET_ID_RE.findall(rule_ref):
        if ident in evidence:
            return evidence[ident]
    return None
