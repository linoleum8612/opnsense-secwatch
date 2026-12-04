"""Dashboard queries and aggregation.

Plain async functions over the SQLite helpers — no routes, no HTTP. The 5 s
card refresh only reads the DB (and the cached Connection-check summary), so
it never triggers an OPNsense or Lemonade call. Missing fields in older
window digests degrade silently; an empty DB renders zeroed cards.
"""

from __future__ import annotations

import json
import statistics
import time
from datetime import datetime

from app import db, hosts, rulehits
from app.config import Settings
from app.notifier import SEVERITY_RANK, effective_rank

# Display order/count buckets. `unknown` is labelled "needs re-evaluation"
# in the UI; `info` is kept for forward compatibility (never produced today).
SEVERITY_BUCKETS = ("critical", "high", "medium", "low", "info", "benign", "unknown")
# Sort weight for "top incidents by severity then recency".
_TOP_RANK = {
    "critical": 6, "high": 5, "medium": 4, "low": 3,
    "unknown": 2, "info": 1, "benign": 0,
}
FINDING_SEVERITIES = ("critical", "high", "medium", "low")
AUDIT_STALE_DAYS = 7


def _session_scope(session_id: int | None) -> tuple[str, tuple]:
    """SQL fragment + params scoping to one session (None = all rows)."""
    if session_id is None:
        return "", ()
    return " WHERE session_id = ?", (session_id,)


# ---- incident summary card ----

async def incident_counts(db_path: str, session_id: int | None) -> dict:
    where, params = _session_scope(session_id)
    rows = await db.fetchall(
        f"SELECT severity, COUNT(*) AS n FROM incidents{where} GROUP BY severity",
        params, db_path=db_path,
    )
    counts = dict.fromkeys(SEVERITY_BUCKETS, 0)
    for row in rows:
        key = row["severity"] if row["severity"] in counts else "unknown"
        counts[key] += row["n"]
    counts["total"] = sum(counts[b] for b in SEVERITY_BUCKETS)
    return counts


async def top_incidents(db_path: str, session_id: int | None, limit: int = 5) -> list[dict]:
    where, params = _session_scope(session_id)
    rows = await db.fetchall(
        "SELECT id, severity, title, src_ip, created_at FROM incidents"
        f"{where} ORDER BY created_at DESC, id DESC LIMIT 500",
        params, db_path=db_path,
    )
    rows.sort(key=lambda r: (-_TOP_RANK.get(r["severity"], 0), -r["created_at"], -r["id"]))
    return rows[:limit]


async def incident_card(db_path: str, session_id: int | None) -> dict:
    counts = await incident_counts(db_path, session_id)
    return {"counts": counts, "top": await top_incidents(db_path, session_id)}


# ---- traffic card ----

def sparkline_points(values: list[int], width: int = 200, height: int = 40) -> str:
    """Blocked-events-per-window series → an SVG polyline `points` string
    (pure numbers, safe under Jinja autoescape; no chart library)."""
    clean = [max(0, int(v)) for v in values if v is not None]
    if not clean:
        return ""
    if len(clean) == 1:
        clean = clean * 2  # a single window still draws a flat line
    peak = max(clean) or 1
    step = width / (len(clean) - 1)
    return " ".join(
        f"{round(i * step, 1)},{round(height - 2 - (v / peak) * (height - 4), 1)}"
        for i, v in enumerate(clean)
    )


def _top_sources(counts: dict[str, int]) -> list[dict]:
    items = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    return [{"src": src, "blocks": n} for src, n in items if n > 0]


def _top_ports(counts: dict[int, int]) -> list[dict]:
    items = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    return [{"port": port, "blocks": n} for port, n in items if n > 0]


async def traffic_card(db_path: str, session_id: int | None) -> dict:
    where, params = _session_scope(session_id)
    rows = await db.fetchall(
        f"SELECT status, digest_json FROM windows{where} ORDER BY id",
        params, db_path=db_path,
    )
    status_counts = {"quiet": 0, "evaluated": 0, "skipped_budget": 0}
    values: list[int] = []
    pass_values: list[int] = []
    blocked_wan = 0
    blocked_lan = 0
    has_flow_zones = False
    has_src_zones = False
    blocked_by_src: dict[str, int] = {}
    blocked_by_port: dict[int, int] = {}
    lan_by_src: dict[str, int] = {}
    wan_by_src: dict[str, int] = {}
    lan_by_port: dict[int, int] = {}
    wan_by_port: dict[int, int] = {}
    for row in rows:
        if row["status"] in status_counts:
            status_counts[row["status"]] += 1
        try:
            digest = json.loads(row["digest_json"] or "{}") or {}
        except ValueError:
            digest = {}
        if not isinstance(digest, dict):
            digest = {}
        totals = digest.get("totals") or {}
        flows = [f for f in (digest.get("flows") or []) if isinstance(f, dict)]
        blocked_flows = sum(
            int(f.get("count") or 0) for f in flows if f.get("action") == "block"
        )
        passed_flows = sum(
            int(f.get("count") or 0) for f in flows if f.get("action") == "pass"
        )
        try:
            # Older digests without totals.block: fall back to the capped
            # blocked-flow counts rather than pretending there was no traffic.
            block = totals["block"] if totals.get("block") is not None else blocked_flows
            values.append(max(0, int(block)))
        except (TypeError, ValueError):
            values.append(0)
        try:
            passed = totals["pass"] if totals.get("pass") is not None else passed_flows
            pass_values.append(max(0, int(passed)))
        except (TypeError, ValueError):
            pass_values.append(0)
        per_src = digest.get("per_src") or []
        if per_src:
            for entry in per_src:
                if isinstance(entry, dict) and entry.get("src"):
                    n = int(entry.get("blocks") or 0)
                    src = entry["src"]
                    blocked_by_src[src] = blocked_by_src.get(src, 0) + n
                    zone = entry.get("zone")
                    if zone:
                        has_src_zones = True
                        target = wan_by_src if zone == "WAN" else lan_by_src
                        target[src] = target.get(src, 0) + n
        else:  # older digests without per_src: degrade to the capped flows
            for flow in flows:
                if flow.get("action") == "block" and flow.get("src"):
                    n = int(flow.get("count") or 0)
                    src = flow["src"]
                    blocked_by_src[src] = blocked_by_src.get(src, 0) + n
                    zone = flow.get("src_zone")
                    if zone:
                        has_src_zones = True
                        target = wan_by_src if zone == "WAN" else lan_by_src
                        target[src] = target.get(src, 0) + n
        for flow in flows:
            zone = flow.get("src_zone")
            if flow.get("action") == "block":
                n = int(flow.get("count") or 0)
                if zone:
                    has_flow_zones = True
                    if zone == "WAN":
                        blocked_wan += n
                    else:
                        blocked_lan += n
                port = flow.get("dport")
                if isinstance(port, int):
                    blocked_by_port[port] = blocked_by_port.get(port, 0) + n
                    if zone:
                        target = wan_by_port if zone == "WAN" else lan_by_port
                        target[port] = target.get(port, 0) + n
            elif zone and flow.get("action") == "pass":
                has_flow_zones = True
    return {
        "has_windows": bool(rows),
        "window_count": len(rows),
        "status_counts": status_counts,
        "spark_points": sparkline_points(values),
        "passed_total": sum(pass_values),
        "blocked_total": sum(values),
        "has_zones": has_flow_zones or has_src_zones,
        "blocked_wan": blocked_wan,
        "blocked_lan": blocked_lan,
        "top_sources": _top_sources(blocked_by_src),
        "top_ports": _top_ports(blocked_by_port),
        "lan_sources": _top_sources(lan_by_src),
        "lan_ports": _top_ports(lan_by_port),
        "wan_sources": _top_sources(wan_by_src),
        "wan_ports": _top_ports(wan_by_port),
    }


# ---- config audit card ----

async def audit_card(db_path: str, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    rows = await db.fetchall(
        "SELECT id, created_at, findings_json, firmware_json, diff_from_id, diff_text"
        " FROM audits ORDER BY created_at DESC, id DESC LIMIT 2",
        db_path=db_path,
    )
    card = {
        "has_audit": False, "audit_id": None, "created_at": None,
        "age_days": None, "stale": False,
        "counts": dict.fromkeys(FINDING_SEVERITIES, 0),
        "top_findings": [], "change_summary": None, "firmware_pending": None,
        "baseline_deleted": False,
    }
    if not rows:
        return card
    latest = rows[0]
    try:
        findings = json.loads(latest["findings_json"] or "[]") or []
    except ValueError:
        findings = []
    findings = [f for f in findings if isinstance(f, dict)]
    counts = dict.fromkeys(FINDING_SEVERITIES, 0)
    for finding in findings:
        if finding.get("severity") in counts:
            counts[finding["severity"]] += 1
    rank = {s: i for i, s in enumerate(FINDING_SEVERITIES)}
    ordered = sorted(
        findings, key=lambda f: rank.get(f.get("severity"), len(FINDING_SEVERITIES))
    )
    try:
        firmware = json.loads(latest["firmware_json"]) if latest["firmware_json"] else None
    except ValueError:
        firmware = None
    pending = None
    if isinstance(firmware, dict):
        pending = firmware.get("status") in ("update", "upgrade")
    age_days = max(0.0, (now - float(latest["created_at"])) / 86400.0)
    baseline_deleted = False
    if latest["diff_from_id"]:
        # The stored change summary survives, but its baseline may not.
        row = await db.fetchone(
            "SELECT id FROM audits WHERE id = ?", (latest["diff_from_id"],),
            db_path=db_path,
        )
        baseline_deleted = row is None
    evidence = await rulehits.rule_evidence_for_findings(db_path, now=now)
    card.update({
        "has_audit": True,
        "audit_id": latest["id"],
        "created_at": latest["created_at"],
        "age_days": age_days,
        "stale": age_days >= AUDIT_STALE_DAYS,
        "counts": counts,
        "top_findings": [
            {
                "id": f.get("id"),
                "severity": f.get("severity"),
                "title": f.get("title"),
                "observed": rulehits.match_finding_evidence(f.get("rule_ref"), evidence),
            }
            for f in ordered[:3]
        ],
        # One-line change summary versus the previous audit, when it exists.
        "change_summary": latest["diff_text"] if latest["diff_from_id"] else None,
        "baseline_deleted": baseline_deleted,
        "firmware_pending": pending,
    })
    return card


# ---- health & cost card ----

def bar_ratio(value, cap) -> float:
    try:
        return float(value or 0) / float(cap) if cap else 0.0
    except (TypeError, ValueError, ZeroDivisionError):
        return 0.0


def bar_class(value, cap) -> str:
    """Budget bar color: amber ≥80 %, red ≥100 % (never divides by zero)."""
    ratio = bar_ratio(value, cap)
    if ratio >= 1.0:
        return "bg-red-500"
    if ratio >= 0.8:
        return "bg-amber-500"
    return "bg-emerald-500"


def bar_width(value, cap) -> int:
    return int(min(1.0, max(0.0, bar_ratio(value, cap))) * 100)


def _budget_bar(label: str, value, cap) -> dict:
    return {
        "label": label, "value": value, "cap": cap,
        "width": bar_width(value, cap), "color": bar_class(value, cap),
    }


async def health_card(db_path: str, settings: Settings, session_id: int | None,
                      now: float | None = None) -> dict:
    now = time.time() if now is None else now
    # Cached last Connection-check result only — NEVER a live probe here.
    connection = await db.get_setting("diagnostics_summary", None, db_path=db_path)
    if not isinstance(connection, dict):
        connection = None

    calls = await db.fetchone(
        "SELECT COUNT(*) AS n FROM llm_usage WHERE ts >= ? AND cached = 0",
        (now - 3600,), db_path=db_path,
    )
    midnight = datetime.now().replace(
        hour=0, minute=0, second=0, microsecond=0
    ).timestamp()
    tokens = await db.fetchone(
        "SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS t"
        " FROM llm_usage WHERE ts >= ? AND cached = 0",
        (midnight,), db_path=db_path,
    )
    medians: dict[str, float | None] = {}
    for alias in (settings.fast_model, settings.deep_model):
        rows = await db.fetchall(
            "SELECT latency_ms FROM llm_usage"
            " WHERE model = ? AND cached = 0 AND ok = 1 AND ts >= ?",
            (alias, now - 86400), db_path=db_path,
        )
        latencies = [r["latency_ms"] for r in rows if r["latency_ms"] is not None]
        medians[alias] = statistics.median(latencies) if latencies else None

    where, params = _session_scope(session_id)
    where = where.replace("session_id", "i.session_id")
    rows = await db.fetchall(
        "SELECT i.severity, i.discord_sent_at, w.flags_json FROM incidents i"
        f" LEFT JOIN windows w ON w.id = i.window_id{where}",
        params, db_path=db_path,
    )
    min_rank = SEVERITY_RANK.get(settings.discord_min_severity, SEVERITY_RANK["high"])
    sent = suppressed = 0
    for row in rows:
        if row["discord_sent_at"] is not None:
            sent += 1
            continue
        try:
            flags = json.loads(row["flags_json"] or "[]")
        except ValueError:
            flags = []
        # "Suppressed" = over the notification threshold but not sent
        # (cooldown, webhook off, delivery failure).
        if effective_rank(row["severity"], flags) >= min_rank:
            suppressed += 1
    return {
        "connection": connection,
        "bars": [
            _budget_bar("LLM calls (last hour)", calls["n"] if calls else 0,
                        settings.llm_max_calls_per_hour),
            _budget_bar("Tokens (today)", tokens["t"] if tokens else 0,
                        settings.llm_daily_token_budget),
        ],
        "median_latency_ms": medians,
        "discord": {"sent": sent, "suppressed": suppressed},
    }


async def hosts_card(db_path: str, settings: Settings, now: float | None = None) -> dict:
    """Compact summary for the dashboard Hosts card (hidden when tracking is off)."""
    if not settings.host_tracking:
        return {"enabled": False, "total": 0, "new_24h": 0, "learning": 0, "quiet_7d": 0}
    data = await hosts.query_hosts(
        db_path, limit=1, offset=0, now=now,
        learning_hours=settings.host_learning_hours,
    )
    return {"enabled": True, **data["summary"]}