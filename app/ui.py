"""HTML / HTMX views: 4 pages + polled partials on top of the JSON backend.

All data access goes through the SAME shared async helpers the JSON routes
use (defined in app/main.py). Jinja2 autoescape is ON — DB/LLM/OPNsense text
is untrusted and never rendered with |safe. No secret values are ever placed
in a template context (only set/unset booleans). User-facing errors are
rendered as HTML fragments with HTTP 200 so HTMX swaps them; unknown ids
return 404.
"""

from __future__ import annotations

import itertools
import json
import re
import time
from datetime import datetime

from fastapi import APIRouter, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from app import configscan, dashboard, db, hosts, rulehits
from app.auditor import _truthy
from app.security import MAX_SQLITE_INT, IdPath, IdQuery, OffsetQuery

# Severity display order everywhere: critical → low (+ benign / unknown).
FINDING_SEVERITIES = ("critical", "high", "medium", "low")
FILTER_SEVERITIES = ("low", "medium", "high", "critical", "unknown")
_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
INCIDENT_CAP = 100
INCIDENT_PAGE_SIZES = (10, 20, 50, 100)
DEFAULT_PAGE_SIZE = 20


def _parse_page(raw: str | None) -> int:
    try:
        val = int(raw) if raw is not None else 1
    except (TypeError, ValueError):
        return 1
    return val if val >= 1 else 1


def _parse_page_size(raw: str | None) -> int:
    try:
        val = int(raw) if raw is not None else DEFAULT_PAGE_SIZE
    except (TypeError, ValueError):
        return DEFAULT_PAGE_SIZE
    return val if val in INCIDENT_PAGE_SIZES else DEFAULT_PAGE_SIZE


def _clean_session_param(raw: str | None) -> str | None:
    if raw is None or raw == "":
        return None
    if raw == "all":
        return "all"
    try:
        val = int(raw)
    except ValueError:
        return None
    return str(val) if 1 <= val <= MAX_SQLITE_INT else None


# ---- tolerant display filters (old rows may lack fields / have None) ----

def _reltime(ts) -> str:
    try:
        delta = max(0.0, time.time() - float(ts))
    except (TypeError, ValueError):
        return "n/a"
    for limit, unit, size in ((60, "s", 1), (3600, "m", 60), (86400, "h", 3600)):
        if delta < limit:
            return f"{int(delta / size)}{unit} ago"
    return f"{int(delta / 86400)}d ago"


def _dt(ts) -> str:
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return "n/a"


def _pct(value) -> str:
    try:
        return f"{float(value) * 100:.0f}%"
    except (TypeError, ValueError):
        return "n/a"


# Budget bar math lives in app/dashboard.py (shared with the health card).
_bar_class = dashboard.bar_class
_bar_width = dashboard.bar_width


def _duration(seconds) -> str:
    """Uptime as '42s' / '3m 05s' / '1h 02m' — tolerant of None/junk."""
    try:
        total = max(0, int(float(seconds)))
    except (TypeError, ValueError):
        return "n/a"
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes:02d}m"
    if minutes:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"


# ---- view-shaping helpers (presentation only, no business logic) ----

async def _attach_flow_context(ctx, rows: list[dict]) -> list[dict]:
    """Per row: the window digest's flows filtered to src_ip + host/zone."""
    window_ids = sorted({r["window_id"] for r in rows if r.get("window_id") is not None})
    digests: dict[int, dict] = {}
    if window_ids:
        placeholders = ",".join("?" for _ in window_ids)
        windows = await db.fetchall(
            f"SELECT id, digest_json FROM windows WHERE id IN ({placeholders})",
            tuple(window_ids), db_path=ctx.db_path,
        )
        for window in windows:
            try:
                digests[window["id"]] = json.loads(window["digest_json"] or "{}") or {}
            except ValueError:
                digests[window["id"]] = {}
    for row in rows:
        digest = digests.get(row.get("window_id"), {})
        flows = [
            f for f in (digest.get("flows") or [])
            if isinstance(f, dict) and f.get("src") == row.get("src_ip")
        ]
        row["src_flows"] = flows
        row["src_host"] = flows[0].get("src_host") if flows else None
        row["src_zone"] = flows[0].get("src_zone") if flows else None
        row["busy"] = ctx.incident_busy.get(row["id"])
    return rows


async def _group_incidents_by_session(
    ctx,
    rows: list[dict],
    *,
    severity: str | None = None,
    include_benign: bool = False,
) -> list[dict]:
    if not rows:
        return []
    groups = [
        {"session_id": sid, "incidents": list(chunk)}
        for sid, chunk in itertools.groupby(rows, key=lambda r: r.get("session_id"))
    ]
    sess_ids = sorted({g["session_id"] for g in groups if g["session_id"] is not None})
    has_null = any(g["session_id"] is None for g in groups)
    sessions_meta: dict[int, dict] = {}
    if sess_ids:
        ph = ",".join("?" for _ in sess_ids)
        for s in await db.fetchall(
            f"SELECT id, started_at, ended_at FROM sessions WHERE id IN ({ph})",
            tuple(sess_ids), db_path=ctx.db_path,
        ):
            sessions_meta[s["id"]] = s
        if has_null:
            sess_cond = f"(session_id IN ({ph}) OR session_id IS NULL)"
        else:
            sess_cond = f"session_id IN ({ph})"
        sess_params: list = list(sess_ids)
    else:
        sess_cond = "session_id IS NULL"
        sess_params = []

    win_rows = await db.fetchall(
        f"SELECT session_id, COUNT(*) AS n FROM windows"
        f" WHERE {sess_cond} GROUP BY session_id",
        tuple(sess_params), db_path=ctx.db_path,
    )
    window_counts = {r["session_id"]: int(r["n"]) for r in win_rows}

    inc_where = [sess_cond]
    inc_params = list(sess_params)
    if not include_benign:
        inc_where.append("severity != 'benign'")
    if severity:
        inc_where.append("severity = ?")
        inc_params.append(severity)
    inc_rows = await db.fetchall(
        f"SELECT session_id, COUNT(*) AS n FROM incidents"
        f" WHERE {' AND '.join(inc_where)} GROUP BY session_id",
        tuple(inc_params), db_path=ctx.db_path,
    )
    incident_counts = {r["session_id"]: int(r["n"]) for r in inc_rows}

    for g in groups:
        sid = g["session_id"]
        meta = sessions_meta.get(sid) if sid is not None else None
        g["has_meta"] = meta is not None
        g["started_at"] = meta["started_at"] if meta else None
        g["ended_at"] = meta["ended_at"] if meta else None
        g["window_count"] = window_counts.get(sid, 0)
        g["incident_count"] = incident_counts.get(sid, len(g["incidents"]))
    return groups


def _audit_summary(audit: dict) -> dict:
    raw_findings = audit.get("findings_json") or []
    findings = [f for f in raw_findings if isinstance(f, dict)]
    review = audit.get("review_json") or {}
    if not isinstance(review, dict):
        review = {}
    return {
        "id": audit.get("id"),
        "created_at": audit.get("created_at"),
        "kind": audit.get("kind") or "full",
        "label": review.get("label"),
        "overall_risk": _displayed_overall_risk(findings, review),
        "n_findings": len(raw_findings),
        "n_major": sum(
            1 for f in findings if f.get("severity") in ("critical", "high")
        ),
    }


# Inventory display cap per section (values are already scrubbed).
INVENTORY_DISPLAY_CAP = 40
CHANGES_DISPLAY_CAP = 60


def _inventory_view(flat: dict | None) -> list[dict]:
    if not isinstance(flat, dict) or not flat:
        return []
    return [
        {
            "section": section,
            "entries": entries[:INVENTORY_DISPLAY_CAP],
            "total": len(entries),
            "more": max(0, len(entries) - INVENTORY_DISPLAY_CAP),
        }
        for section, entries in configscan.section_inventory(flat).items()
    ]


def _changes_view(flat_changes: dict | None) -> list[dict]:
    """Change list grouped by section, display-capped."""
    if not isinstance(flat_changes, dict):
        return []
    grouped: dict[str, list] = {}
    for kind in ("changed", "added", "removed"):
        for entry in flat_changes.get(kind) or []:
            grouped.setdefault(entry.get("section") or "other", []).append(
                {**entry, "kind": kind}
            )
    out = []
    for section in configscan.SECTIONS:
        items = grouped.get(section)
        if items:
            out.append({
                "section": section,
                "entries": items[:CHANGES_DISPLAY_CAP],
                "more": max(0, len(items) - CHANGES_DISPLAY_CAP),
            })
    return out


# One merged list per section — critical rows go under High.
_GROUP_OF = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}


def _norm_title(text) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).strip()


def _obs_duplicates_finding(obs: dict, findings: list[dict]) -> bool:
    """An observation is a duplicate when it targets the same rule/config key
    as a deterministic finding (shared uuid, path/key prefix) or repeats a
    finding's title. The deterministic finding wins."""
    path = str(obs.get("path") or "")
    title = _norm_title(obs.get("title"))
    identities = set(re.findall(r"\[([^\]]+)\]", path))
    # Container segments only: a short config-key ref (ssh, webgui, wan)
    # matches a finding subject, but a LEAF named the same is a different
    # setting and must not swallow an unrelated observation.
    segments = set(re.sub(r"\[[^\]]*\]", "", path).split("/")) - {
        path.rsplit("/", 1)[-1]
    }
    for finding in findings:
        if title and title == _norm_title(finding.get("title")):
            return True
        ref = str(finding.get("rule_ref") or "")
        if not ref or not path:
            continue
        if path == ref or path.startswith(ref + "/") or ref.startswith(path + "/"):
            return True
        if ref in identities:  # rule uuid / tracker inside path brackets
            return True
        if "/" not in ref and ref in segments:  # config key like webgui, ssh
            return True
    return False


def _dedup_observations(findings: list[dict], review: dict) -> list[dict]:
    """Return displayed model observation rows after deduplicating against
    findings and earlier observations, with severity clamped to low|medium|high."""
    if not isinstance(review, dict):
        return []
    seen_titles = {_norm_title(f.get("title")) for f in findings}
    rows: list[dict] = []
    for section in review.get("section_reviews") or []:
        if not isinstance(section, dict):
            continue
        for obs in section.get("observations") or []:
            if not isinstance(obs, dict) or _obs_duplicates_finding(obs, findings):
                continue
            norm = _norm_title(obs.get("title"))
            if norm and norm in seen_titles:
                continue
            seen_titles.add(norm)
            severity = obs.get("severity")
            obs_sev = severity if severity in ("low", "medium", "high") else "low"
            rows.append({
                "severity": obs_sev,
                "title": obs.get("title") or "",
                "detail": obs.get("detail") or "",
                "rule_ref": obs.get("path") or "",
                "ui_path": obs.get("ui_path") or "",
                "steps": [],
                "risk_if_ignored": "",
                "priority": 999,
            })
    return rows


def _displayed_overall_risk(findings: list[dict], review: dict) -> str | None:
    """Highest severity among stored overall_risk (or highest finding fallback)
    and the displayed model observations."""
    clean_findings = [f for f in (findings or []) if isinstance(f, dict)]
    clean_review = review if isinstance(review, dict) else {}
    fallback_risk = max(
        (f.get("severity") for f in clean_findings if f.get("severity") in _SEV_RANK),
        key=_SEV_RANK.__getitem__,
        default=None,
    )
    base_risk = clean_review.get("overall_risk") or fallback_risk
    candidates = [
        sev for sev in (
            base_risk,
            *(obs["severity"] for obs in _dedup_observations(clean_findings, clean_review)),
        )
        if sev in _SEV_RANK
    ]
    return max(candidates, key=_SEV_RANK.__getitem__, default=base_risk)


def _firmware_line(firmware) -> str:
    """One plain line: up to date / N updates pending / reboot required,
    plus the check time when the firewall reports one."""
    if not isinstance(firmware, dict):
        return "Firmware: status unknown"
    count = (len(firmware.get("upgrade_packages") or [])
             + len(firmware.get("new_packages") or []))
    if _truthy(firmware.get("needs_reboot")):
        line = "Firmware: reboot required"
    elif (firmware.get("status") in ("update", "upgrade") or count
          or firmware.get("upgrade_major_version")):
        line = f"Firmware: {count} updates pending" if count else "Firmware: updates pending"
    else:
        line = "Firmware: up to date"
    last = firmware.get("last_check")
    if last:
        line += f" (checked {last})"
    return line


def _not_analyzed_view(info) -> dict | None:
    """Stored not-analyzed paths grouped by section; None = not recorded."""
    if not isinstance(info, dict):
        return None
    paths = [str(p) for p in (info.get("paths") or [])]
    grouped: dict[str, list] = {}
    for path in paths:
        grouped.setdefault(configscan.section_of(path), []).append(path)
    more = int(info.get("more") or 0)
    return {
        "groups": [
            {"section": s, "paths": grouped[s]}
            for s in configscan.SECTIONS if s in grouped
        ],
        "total": len(paths) + more,
        "more": more,
    }


async def _shape_audit(audit: dict, db_path: str) -> dict:
    """Report: findings + observations merged into High/Medium/Low
    (deduplicated, no source labels), fix steps without labels, one firmware
    line, coverage hint and the collapsed analyzed/not-analyzed inventories."""
    findings = [f for f in (audit.get("findings_json") or []) if isinstance(f, dict)]
    review = audit.get("review_json") or {}
    if not isinstance(review, dict):
        review = {}
    fixes = {
        f.get("finding_id"): f
        for f in (review.get("prioritized_fixes") or [])
        if isinstance(f, dict)
    }
    rows = []
    for finding in findings:
        fix = fixes.get(finding.get("id")) or {}
        severity = finding.get("severity")
        rows.append({
            "severity": severity if severity in _SEV_RANK else "low",
            "title": finding.get("title") or "",
            "detail": finding.get("detail") or "",
            "rule_ref": finding.get("rule_ref") or "",
            "ui_path": fix.get("ui_path") or "",
            # The review's steps when present, else the finding's own.
            "steps": fix.get("steps") or finding.get("fix_steps") or [],
            "risk_if_ignored": fix.get("risk_if_ignored") or finding.get("title") or "",
            "priority": fix.get("priority") or 999,
        })
    rows.extend(_dedup_observations(findings, review))
    evidence = await rulehits.rule_evidence_for_findings(db_path)
    for row in rows:
        row["observed"] = rulehits.match_finding_evidence(row.get("rule_ref"), evidence)

    groups = []
    for severity in ("high", "medium", "low"):
        items = [r for r in rows if _GROUP_OF[r["severity"]] == severity]
        # Critical rows first inside High, then review-priority order.
        items.sort(key=lambda r: (-_SEV_RANK[r["severity"]], r["priority"]))
        if items:
            groups.append({"severity": severity, "findings": items})
    note = review.get("firmware_check")
    firmware_note = (
        note.get("reason")
        if isinstance(note, dict) and note.get("checked_now") is False else None
    )
    baseline_deleted = False
    if audit.get("diff_from_id"):
        row = await db.fetchone(
            "SELECT id FROM audits WHERE id = ?",
            (audit["diff_from_id"],), db_path=db_path,
        )
        baseline_deleted = row is None
    return {
        "audit": audit,
        "kind": audit.get("kind") or "full",
        "groups": groups,
        "overall_risk": _displayed_overall_risk(findings, review),
        "narrative": review.get("narrative"),
        "review_error": review.get("error"),
        "scrub": review.get("scrub") or {},
        "firmware_line": _firmware_line(audit.get("firmware_json")),
        "firmware_note": firmware_note,
        "label": review.get("label"),
        "coverage": review.get("coverage"),
        "not_analyzed": _not_analyzed_view(review.get("not_analyzed")),
        "inventory": _inventory_view(audit.get("flat_json")),
        # Change audit view.
        "changes": _changes_view(review.get("flat_changes")),
        "baseline_deleted": baseline_deleted,
        "findings_diff": review.get("findings_diff") or {},
    }


def create_ui_router(templates: Jinja2Templates) -> APIRouter:
    # Deferred import: app.main imports this module inside create_app.
    from app.main import (
        NO_BASELINE_REASON,
        RUNTIME_KEYS,
        RuntimeSettings,
        _get_incident_or_404,
        _idle_audit_run,
        apply_runtime_updates,
        budget_snapshot,
        count_incidents,
        diagnostics_payload,
        find_incident_rank,
        perform_clear_incidents,
        perform_deep_dive,
        perform_dismiss_incident,
        perform_monitor_start,
        perform_monitor_stop,
        perform_reevaluate,
        query_incidents,
        resolve_session_filter,
        send_discord_test,
        start_audit_run,
        telemetry_snapshot,
    )

    templates.env.filters.update(reltime=_reltime, dt=_dt, pct=_pct, duration=_duration)
    router = APIRouter()

    def _ctx(request: Request):
        return request.app.state.ctx

    def _render(request: Request, name: str, **extra):
        ctx = _ctx(request)
        context = {
            "llm_mode": ctx.settings.llm_mode,
            "monitor": ctx.monitor_status(),
            **extra,
        }
        return templates.TemplateResponse(request, name, context)

    async def _history_context(ctx) -> dict:
        audits = await ctx.audit.list_audits(limit=20)
        summaries = [_audit_summary(a) for a in audits]
        return {
            "audits": summaries,
            # default compare = latest vs previous
            "compare_b": summaries[0]["id"] if summaries else None,
            "compare_a": summaries[1]["id"] if len(summaries) > 1 else None,
        }

    async def _run_context(ctx) -> dict:
        """Run-area buttons: change audit needs a flat baseline
        in the LATEST audit; otherwise disabled with the 409 reason."""
        latest = await db.fetchone(
            "SELECT id, flat_json IS NOT NULL AS has_flat FROM audits"
            " ORDER BY created_at DESC, id DESC LIMIT 1",
            db_path=ctx.db_path,
        )
        enabled = bool(latest and latest["has_flat"])
        return {
            "change_enabled": enabled,
            "change_reason": None if enabled else NO_BASELINE_REASON,
        }

    def _audit_running_view(ctx) -> dict | None:
        run = ctx.audit_run
        if run.get("state") != "running":
            return None
        started = run.get("started_at")
        elapsed = max(0, int(time.time() - started)) if started else 0
        return {
            "mode": run.get("mode") or "full",
            "elapsed_sec": elapsed,
            "elapsed_label": _duration(elapsed),
            "stage": run.get("stage") or "",
        }

    def _diagnostics_context(payload: dict) -> dict:
        """Group the checks in the order they were produced (OPNsense → App)."""
        grouped: dict[str, list] = {}
        for check in payload["checks"]:
            grouped.setdefault(check["group"], []).append(check)
        return {
            "groups": [{"name": name, "checks": items} for name, items in grouped.items()],
            "summary": payload["summary"],
            "smoke": payload["smoke"],
        }

    # ---- dashboard card contexts (shared by the page and the 5 s partials) ----

    async def _monitor_card_context(ctx) -> dict:
        status = ctx.monitor_status()
        last_session = None
        if status["state"] != "running":
            last_session = await db.latest_session(db_path=ctx.db_path)
        return {"last_session": last_session}

    async def _incident_card_context(ctx) -> dict:
        session_id = await resolve_session_filter(ctx, None)
        row = await db.fetchone(
            "SELECT COUNT(*) AS n FROM sessions", db_path=ctx.db_path
        )
        return {
            "inc_card": await dashboard.incident_card(ctx.db_path, session_id),
            "has_sessions": bool(row and row["n"]),
        }

    async def _traffic_card_context(ctx) -> dict:
        session_id = await resolve_session_filter(ctx, None)
        return {"traffic": await dashboard.traffic_card(ctx.db_path, session_id)}

    async def _audit_card_context(ctx, error: str | None = None) -> dict:
        return {
            "audit_info": await dashboard.audit_card(ctx.db_path),
            "audit_error": error,
        }

    async def _health_card_context(ctx) -> dict:
        session_id = await resolve_session_filter(ctx, None)
        return {
            "health": await dashboard.health_card(ctx.db_path, ctx.settings, session_id)
        }

    async def _hosts_card_context(ctx) -> dict:
        return {"hosts_card": await dashboard.hosts_card(ctx.db_path, ctx.settings)}

    async def _hosts_context(
        ctx,
        *,
        zone: str | None = None,
        state: str | None = None,
        q: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict:
        clean_state = (state or "").strip().lower()
        if clean_state not in hosts.HOST_STATES:
            clean_state = ""
        clean_zone = (zone or "").strip().upper()
        clean_q = (q or "").strip()
        payload = await hosts.query_hosts(
            ctx.db_path,
            zone=clean_zone or None,
            state=clean_state or None,
            q=clean_q or None,
            limit=limit,
            offset=offset,
            min_windows=ctx.settings.host_baseline_min_windows,
            learning_hours=ctx.settings.host_learning_hours,
        )
        sess_row = await db.fetchone("SELECT COUNT(*) AS n FROM sessions", db_path=ctx.db_path)
        win_row = await db.fetchone("SELECT COUNT(*) AS n FROM windows", db_path=ctx.db_path)
        return {
            "summary": payload["summary"],
            "hosts": payload["hosts"],
            "zones": payload["zones"],
            "filter_zone": clean_zone,
            "filter_state": clean_state,
            "filter_q": clean_q,
            "host_tracking": ctx.settings.host_tracking,
            "host_learning_hours": ctx.settings.host_learning_hours,
            "host_baseline_min_windows": ctx.settings.host_baseline_min_windows,
            "now": payload["now"],
            "has_sessions": bool(sess_row and sess_row["n"]),
            "has_windows": bool(win_row and win_row["n"]),
        }

    def _is_wan_pass_rule(rule: dict, wan_device: str) -> bool:
        if (rule.get("action") or "").lower() != "pass":
            return False
        cfg_ifaces = {
            p.strip().lower()
            for p in str(rule.get("interface") or "").split(",")
            if p.strip()
        }
        if "wan" in cfg_ifaces:
            return True
        hit_ifaces = {i.lower() for i in (rule.get("interfaces") or [])}
        return "wan" in hit_ifaces or (bool(wan_device) and wan_device in hit_ifaces)

    async def _exposure_context(ctx, hours: int) -> dict:
        payload = await rulehits.rules_hits_payload(ctx.db_path, hours=hours)
        wan_device = payload["wan_device"]
        sess_row = await db.fetchone("SELECT COUNT(*) AS n FROM sessions", db_path=ctx.db_path)
        win_row = await db.fetchone("SELECT COUNT(*) AS n FROM windows", db_path=ctx.db_path)
        hit_row = await db.fetchone("SELECT COUNT(*) AS n FROM rule_hits", db_path=ctx.db_path)

        exposed_rules = []
        new_source_rules = []
        for rule in payload["rules"]:
            joined = "description" in rule
            display_name = rule.get("label") or rule.get("description") or rule["rid"]
            display_iface = (
                rule["interface"].upper()
                if joined and rule.get("interface")
                else ", ".join(rule.get("interfaces") or []) or "any"
            )
            enriched = {
                **rule,
                "joined": joined,
                "display_name": display_name,
                "display_interface": display_iface,
            }
            if _is_wan_pass_rule(rule, wan_device):
                exposed_rules.append(enriched)
            if rule.get("action") == "pass" and rule["new_sources"]["count"] > 0:
                new_source_rules.append(enriched)

        hours_labels = {1: "1 h", 24: "24 h", 168: "7 d"}
        return {
            "hours": hours,
            "hours_label": hours_labels.get(hours, f"{hours} h"),
            "coverage": payload["coverage"],
            "has_audit": payload["has_audit"],
            "has_sessions": bool(sess_row and sess_row["n"]),
            "has_windows": bool(win_row and win_row["n"]),
            "has_any_rule_hits": bool(hit_row and hit_row["n"]),
            "all_rules": payload["rules"],
            "exposed_rules": exposed_rules,
            "logging_off": payload["logging_off"],
            "no_traffic": payload["no_traffic"],
            "new_source_rules": new_source_rules,
        }

    # ---- full pages ----

    @router.get("/")
    async def dashboard_page(request: Request):
        ctx = _ctx(request)
        context: dict = {}
        for builder in (_monitor_card_context, _incident_card_context,
                        _traffic_card_context, _audit_card_context,
                        _health_card_context, _hosts_card_context):
            context.update(await builder(ctx))
        return _render(request, "dashboard.html", **context)

    @router.get("/incidents")
    async def incidents_page(
        request: Request,
        severity: str | None = None,
        include_benign: str | None = None,
        session: str | None = None,
        page: str | None = None,
        page_size: str | None = None,
        open_incident: int | None = Query(None, ge=1, le=MAX_SQLITE_INT, alias="open"),
    ):
        severity = severity if severity in FILTER_SEVERITIES else None
        return _render(
            request, "incidents.html",
            filter_severity=severity or "",
            filter_include_benign=_truthy(include_benign),
            filter_session=_clean_session_param(session) or "",
            page=_parse_page(page),
            page_size=_parse_page_size(page_size),
            page_sizes=INCIDENT_PAGE_SIZES,
            open_incident=open_incident,
        )

    # ---- dashboard card partials (polled every 5 s; DB-only, no probes) ----

    @router.get("/partials/dashboard/monitor")
    async def dashboard_monitor_partial(request: Request):
        return _render(
            request, "partials/monitor_card.html",
            **await _monitor_card_context(_ctx(request)),
        )

    @router.get("/partials/dashboard/incidents")
    async def dashboard_incidents_partial(request: Request):
        return _render(
            request, "partials/dash_incidents.html",
            **await _incident_card_context(_ctx(request)),
        )

    @router.get("/partials/dashboard/traffic")
    async def dashboard_traffic_partial(request: Request):
        return _render(
            request, "partials/dash_traffic.html",
            **await _traffic_card_context(_ctx(request)),
        )

    @router.get("/partials/dashboard/audit")
    async def dashboard_audit_partial(request: Request):
        return _render(
            request, "partials/dash_audit.html",
            **await _audit_card_context(_ctx(request)),
        )

    @router.get("/partials/dashboard/health")
    async def dashboard_health_partial(request: Request):
        return _render(
            request, "partials/dash_health.html",
            **await _health_card_context(_ctx(request)),
        )

    @router.get("/partials/dashboard/hosts")
    async def dashboard_hosts_partial(request: Request):
        return _render(
            request, "partials/dash_hosts.html",
            **await _hosts_card_context(_ctx(request)),
        )

    # ---- manual monitoring control (same-origin enforced by middleware) ----

    @router.post("/partials/monitor/start")
    async def monitor_start_partial(request: Request):
        ctx = _ctx(request)
        try:
            await perform_monitor_start(ctx)
        except HTTPException:
            pass  # cannot start: the card shows the reason (disabled_reason)
        return _render(
            request, "partials/monitor_card.html", **await _monitor_card_context(ctx),
        )

    @router.post("/partials/monitor/stop")
    async def monitor_stop_partial(request: Request):
        ctx = _ctx(request)
        await perform_monitor_stop(ctx)
        return _render(
            request, "partials/monitor_card.html", **await _monitor_card_context(ctx),
        )

    @router.get("/audit")
    async def audit_page(request: Request):
        ctx = _ctx(request)
        history = await _history_context(ctx)
        latest = {}
        if history["audits"]:
            latest = await _shape_audit(
                await ctx.audit.get_audit(history["audits"][0]["id"]), ctx.db_path
            )
        return _render(
            request, "audit.html",
            has_latest=bool(latest),
            audit_running=_audit_running_view(ctx),
            **latest, **history, **await _run_context(ctx),
        )

    @router.get("/exposure")
    async def exposure_page(
        request: Request,
        hours: int = Query(24, ge=1, le=168),
    ):
        return _render(
            request, "exposure.html",
            **await _exposure_context(_ctx(request), hours),
        )

    @router.get("/partials/exposure")
    async def exposure_partial(
        request: Request,
        hours: int = Query(24, ge=1, le=168),
    ):
        return _render(
            request, "partials/exposure.html",
            **await _exposure_context(_ctx(request), hours),
        )

    @router.get("/hosts")
    async def hosts_page(
        request: Request,
        zone: str | None = None,
        state: str | None = None,
        q: str | None = Query(None, max_length=200),
        limit: int = Query(100, ge=1, le=500),
        offset: OffsetQuery = 0,
    ):
        return _render(
            request, "hosts.html",
            **await _hosts_context(
                _ctx(request), zone=zone, state=state, q=q, limit=limit, offset=offset,
            ),
        )

    @router.get("/partials/hosts")
    async def hosts_partial(
        request: Request,
        zone: str | None = None,
        state: str | None = None,
        q: str | None = Query(None, max_length=200),
        limit: int = Query(100, ge=1, le=500),
        offset: OffsetQuery = 0,
    ):
        return _render(
            request, "partials/hosts.html",
            **await _hosts_context(
                _ctx(request), zone=zone, state=state, q=q, limit=limit, offset=offset,
            ),
        )

    @router.get("/settings")
    async def settings_page(request: Request):
        ctx = _ctx(request)
        public = ctx.settings.public_dict()
        secrets_set = {
            key: bool(value.get("set"))
            for key, value in public.items()
            if isinstance(value, dict) and "set" in value
        }
        runtime = {key: getattr(ctx.settings, key) for key in sorted(RUNTIME_KEYS)}
        return _render(
            request, "settings.html",
            runtime=runtime, secrets_set=secrets_set,
        )

    # ---- status (polled 3 s) ----

    @router.get("/partials/status")
    async def status_partial(request: Request):
        ctx = _ctx(request)
        settings = ctx.settings
        budget = await budget_snapshot(ctx)
        return _render(
            request, "partials/status.html",
            budget_exhausted=budget["exhausted"],
            condense_mode=settings.condense_mode,
            window_sec=settings.window_sec,
            sample_interval_sec=settings.sample_interval_sec,
            sample_duration_sec=settings.sample_duration_sec,
            poll_sec=settings.poll_sec,
        )

    # ---- incidents ----

    async def _incidents_list_context(
        ctx,
        *,
        severity: str | None = None,
        include_benign: bool = False,
        session: str | None = None,
        page: int = 1,
        page_size: int = DEFAULT_PAGE_SIZE,
        open_incident: int | None = None,
        action_error: str | None = None,
        action_notice: str | None = None,
    ) -> dict:
        severity = severity if severity in FILTER_SEVERITIES else None
        session = _clean_session_param(session)
        matching = await count_incidents(
            ctx, severity=severity, include_benign=include_benign, session=session,
        )
        total = min(matching, INCIDENT_CAP)
        total_pages = max(1, (total + page_size - 1) // page_size)
        open_notice = None
        if open_incident is not None:
            rank = (
                await find_incident_rank(
                    ctx, open_incident,
                    severity=severity, include_benign=include_benign,
                    session=session, cap=INCIDENT_CAP,
                )
                if total > 0 else None
            )
            if rank is not None:
                page = (rank // page_size) + 1
            else:
                exists = await db.fetchone(
                    "SELECT id FROM incidents WHERE id = ?",
                    (open_incident,), db_path=ctx.db_path,
                )
                if exists is not None:
                    open_notice = (
                        f"Incident #{open_incident} is not in the current view"
                        " (filtered out or older than the newest 100 incidents)."
                    )
                else:
                    open_notice = f"Incident #{open_incident} was not found."
        page = max(1, min(page, total_pages))
        offset = (page - 1) * page_size
        fetch_limit = min(page_size, max(0, total - offset))
        rows = (
            await query_incidents(
                ctx, severity=severity, include_benign=include_benign,
                limit=fetch_limit, offset=offset, session=session,
            )
            if fetch_limit > 0 else []
        )
        await _attach_flow_context(ctx, rows)
        groups = await _group_incidents_by_session(
            ctx, rows, severity=severity, include_benign=include_benign,
        )
        start_idx = offset + 1 if rows else 0
        end_idx = offset + len(rows)
        extra = {}
        if not rows:
            # Empty state must say WHY it is empty: monitor learning,
            # monitor running and quiet, or monitor stopped/broken.
            extra = {
                "filters_active": bool(severity) or include_benign,
            }
        return {
            "incidents": rows,
            "groups": groups,
            "severity": severity or "",
            "include_benign": include_benign,
            "session": session or "",
            "open_incident": open_incident,
            "open_notice": open_notice,
            "page": page,
            "page_size": page_size,
            "total": total,
            "matching": matching,
            "total_pages": total_pages,
            "start_idx": start_idx,
            "end_idx": end_idx,
            "action_error": action_error,
            "action_notice": action_notice,
            **extra,
        }

    async def _incident_post_params(
        request: Request,
    ) -> tuple[str | None, bool, str | None, int, int, int | None]:
        form = await request.form()
        qp = request.query_params
        sev_raw = form.get("severity") if "severity" in form else qp.get("severity")
        benign_raw = (
            form.get("include_benign") if "include_benign" in form else qp.get("include_benign")
        )
        sess_raw = form.get("session") if "session" in form else qp.get("session")
        page_raw = form.get("page") if "page" in form else qp.get("page")
        size_raw = form.get("page_size") if "page_size" in form else qp.get("page_size")
        exp_raw = form.get("expected") if "expected" in form else qp.get("expected")
        expected = None
        if exp_raw is not None and exp_raw != "":
            try:
                val = int(exp_raw)
            except ValueError:
                raise HTTPException(422, "expected must be an integer") from None
            if not 0 <= val <= MAX_SQLITE_INT:
                raise HTTPException(422, "expected out of range")
            expected = val
        return (
            sev_raw if sev_raw in FILTER_SEVERITIES else None,
            _truthy(benign_raw),
            _clean_session_param(sess_raw),
            _parse_page(page_raw),
            _parse_page_size(size_raw),
            expected,
        )

    @router.get("/partials/incidents")
    async def incidents_partial(
        request: Request,
        severity: str | None = None,
        include_benign: str | None = None,
        session: str | None = None,
        page: str | None = None,
        page_size: str | None = None,
        open_incident: int | None = Query(None, ge=1, le=MAX_SQLITE_INT, alias="open"),
    ):
        ctx = _ctx(request)
        context = await _incidents_list_context(
            ctx,
            severity=severity,
            include_benign=_truthy(include_benign),
            session=session,
            page=_parse_page(page),
            page_size=_parse_page_size(page_size),
            open_incident=open_incident,
        )
        return _render(request, "partials/incident_list.html", **context)

    # Registered BEFORE /partials/incidents/{incident_id} so "clear" isn't an int.
    @router.post("/partials/incidents/clear")
    async def incidents_clear_partial(request: Request):
        ctx = _ctx(request)
        sev, inc_benign, sess, pg, pg_size, expected = await _incident_post_params(request)
        action_error = None
        action_notice = None
        try:
            result = await perform_clear_incidents(
                ctx, severity=sev, include_benign=inc_benign,
                session=sess, expected=expected,
            )
            if result["skipped"]:
                action_notice = (
                    f"Deleted {result['deleted']} finding(s); "
                    f"{result['skipped']} busy incident(s) skipped."
                )
        except HTTPException as exc:
            if exc.status_code == 409:
                action_error = f"Could not clear findings ({exc.detail})."
            else:
                raise
        context = await _incidents_list_context(
            ctx, severity=sev, include_benign=inc_benign,
            session=sess, page=pg, page_size=pg_size,
            action_error=action_error, action_notice=action_notice,
        )
        return _render(request, "partials/incident_list.html", **context)

    async def _detail_response(request: Request, incident_id: int,
                               deep_error: str | None = None,
                               reeval_error: str | None = None):
        ctx = _ctx(request)
        incident = await _get_incident_or_404(ctx, incident_id)
        await _attach_flow_context(ctx, [incident])
        return _render(
            request, "partials/incident_detail.html",
            inc=incident, deep_error=deep_error, reeval_error=reeval_error,
        )

    @router.get("/partials/incidents/{incident_id}")
    async def incident_detail_partial(request: Request, incident_id: IdPath):
        return await _detail_response(request, incident_id)

    @router.post("/partials/incidents/{incident_id}/deep")
    async def incident_deep_partial(request: Request, incident_id: IdPath):
        ctx = _ctx(request)
        try:
            await perform_deep_dive(ctx, incident_id)
        except HTTPException as exc:
            if exc.status_code == 404:
                raise
            error = (
                "LLM budget reached" if exc.status_code == 429
                else f"Deep analysis failed ({exc.detail})"
            )
            return await _detail_response(request, incident_id, deep_error=error)
        return await _detail_response(request, incident_id)

    @router.post("/partials/incidents/{incident_id}/reevaluate")
    async def incident_reevaluate_partial(request: Request, incident_id: IdPath):
        ctx = _ctx(request)
        try:
            await perform_reevaluate(ctx, incident_id)
        except HTTPException as exc:
            if exc.status_code == 404:
                raise
            error = (
                "LLM budget reached" if exc.status_code == 429
                else f"Re-evaluation failed ({exc.detail})"
            )
            return await _detail_response(request, incident_id, reeval_error=error)
        return await _detail_response(request, incident_id)

    @router.post("/partials/incidents/{incident_id}/dismiss")
    async def incident_dismiss_partial(request: Request, incident_id: IdPath):
        ctx = _ctx(request)
        sev, inc_benign, sess, pg, pg_size, _ = await _incident_post_params(request)
        action_error = None
        try:
            await perform_dismiss_incident(ctx, incident_id)
        except HTTPException as exc:
            if exc.status_code == 404:
                raise
            if exc.status_code == 409:
                action_error = f"Cannot dismiss incident #{incident_id} ({exc.detail})."
            else:
                raise
        context = await _incidents_list_context(
            ctx, severity=sev, include_benign=inc_benign,
            session=sess, page=pg, page_size=pg_size,
            action_error=action_error,
        )
        return _render(request, "partials/incident_list.html", **context)

    # ---- audit ----

    @router.get("/partials/audit/history")
    async def audit_history_partial(request: Request):
        return _render(
            request, "partials/audit_history.html",
            **await _history_context(_ctx(request)),
        )

    @router.post("/partials/audit/run")
    async def audit_run_partial(
        request: Request,
        mode: str | None = Form(None),
    ):
        ctx = _ctx(request)
        mode = mode or "full"
        if mode not in ("full", "change"):
            return _render(
                request, "partials/audit_result.html",
                audit_error="Invalid audit mode (expected full or change)",
            )
        start_audit_run(ctx, mode)
        return _render(
            request, "partials/audit_result.html",
            audit_running=_audit_running_view(ctx),
            refresh_run=True,
            **await _run_context(ctx),
        )

    @router.get("/partials/audit/status")
    async def audit_status_partial(request: Request):
        ctx = _ctx(request)
        state = ctx.audit_run.get("state")
        if state == "running":
            return _render(
                request, "partials/audit_result.html",
                audit_running=_audit_running_view(ctx),
                refresh_run=True,
                **await _run_context(ctx),
            )
        if state == "done":
            audit_id = ctx.audit_run.get("audit_id")
            ctx.audit_run.update(_idle_audit_run())
            try:
                audit = await ctx.audit.get_audit(audit_id)
            except ValueError:
                return _render(
                    request, "partials/audit_result.html",
                    audit_error="Audit result is no longer available",
                    refresh_history=True, refresh_run=True,
                    **await _history_context(ctx), **await _run_context(ctx),
                )
            view = await _shape_audit(audit, ctx.db_path)
            return _render(
                request, "partials/audit_result.html",
                refresh_history=True, refresh_run=True, **view,
                **await _history_context(ctx), **await _run_context(ctx),
            )
        if state == "error":
            message = ctx.audit_run.get("error") or "Audit failed"
            ctx.audit_run.update(_idle_audit_run())
            return _render(
                request, "partials/audit_result.html",
                audit_error=message,
                refresh_run=True,
                **await _run_context(ctx),
            )
        return HTMLResponse("")

    # Registered BEFORE /partials/audit/{audit_id} so "diff" isn't an int.
    @router.get("/partials/audit/diff")
    async def audit_diff_partial(
        request: Request, a: IdQuery, b: IdQuery,
    ):
        ctx = _ctx(request)
        try:
            result = await ctx.audit.diff_audits(a, b)
        except ValueError:
            # A missing (e.g. deleted) audit is a swap-in message, not a
            # silent HTMX error — the JSON /api/audit/diff still 404s.
            return _render(
                request, "partials/audit_diff.html",
                diff_error="One of the selected audits no longer exists"
                           " (it may have been deleted).",
            )
        return _render(request, "partials/audit_diff.html", result=result)

    @router.get("/partials/audit/{audit_id}")
    async def audit_result_partial(request: Request, audit_id: IdPath):
        ctx = _ctx(request)
        try:
            audit = await ctx.audit.get_audit(audit_id)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from None
        return _render(
            request, "partials/audit_result.html",
            **await _shape_audit(audit, ctx.db_path),
        )

    @router.post("/partials/audit/{audit_id}/delete")
    async def audit_delete_partial(
        request: Request, audit_id: IdPath, loaded: str | None = Form(None),
    ):
        """Delete one audit; returns the refreshed history (and re-evaluates
        the change-audit button). Clears the result panel only when the
        deleted audit was the one loaded (hidden `loaded` form field)."""
        ctx = _ctx(request)
        try:
            await ctx.audit.delete_audit(audit_id)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from None
        return _render(
            request, "partials/audit_history.html",
            clear_result=(loaded == str(audit_id)), oob_run=True,
            **await _history_context(ctx), **await _run_context(ctx),
        )

    # ---- telemetry (polled 10 s) ----

    @router.get("/partials/telemetry")
    async def telemetry_partial(request: Request):
        ctx = _ctx(request)
        snapshot = await telemetry_snapshot(ctx)
        lemonade = snapshot.get("lemonade") or {}
        reachable = bool(lemonade.get("reachable"))
        system_info = lemonade.get("system_info") or {}
        devices = system_info.get("devices") or {}
        providers = (system_info.get("cloud") or {}).get("providers") or []
        aliases_raw = lemonade.get("aliases") or {}
        alias_rows = [
            {"alias": alias, "entry": aliases_raw.get(alias)}
            for alias in (ctx.settings.fast_model, ctx.settings.deep_model)
        ]
        budget = snapshot.get("budget") or {}
        bars = [
            {
                "label": "LLM calls (last hour)",
                "value": budget.get("calls_last_hour"),
                "cap": budget.get("max_calls_per_hour"),
            },
            {
                "label": "Tokens (last 24 h)",
                "value": budget.get("tokens_last_24h"),
                "cap": budget.get("daily_token_budget"),
            },
        ]
        for bar in bars:
            bar["width"] = _bar_width(bar["value"], bar["cap"])
            bar["color"] = _bar_class(bar["value"], bar["cap"])
        return _render(
            request, "partials/telemetry.html",
            reachable=reachable, lemonade=lemonade,
            health=lemonade.get("health") or {},
            devices=devices, providers=providers, alias_rows=alias_rows,
            stats=lemonade.get("stats") or {},
            measured=snapshot.get("measured") or {},
            bars=bars,
        )

    # ---- connection check (read-only; the /llm variant is opt-in) ----

    @router.get("/partials/diagnostics")
    async def diagnostics_partial(request: Request):
        payload = await diagnostics_payload(_ctx(request))
        return _render(
            request, "partials/diagnostics.html", **_diagnostics_context(payload),
        )

    @router.post("/partials/diagnostics/llm")
    async def diagnostics_llm_partial(request: Request):
        payload = await diagnostics_payload(_ctx(request), smoke=True)
        return _render(
            request, "partials/diagnostics.html", **_diagnostics_context(payload),
        )

    # ---- settings form / discord ----

    @router.post("/partials/settings")
    async def settings_form_partial(request: Request):
        ctx = _ctx(request)
        form = await request.form()
        # Hidden "false" + checkbox "true" pattern: last value wins.
        data = {key: form.getlist(key)[-1] for key in RUNTIME_KEYS if key in form}
        try:
            body = RuntimeSettings(**data)
        except ValidationError as exc:
            errors = [
                f"{'.'.join(str(p) for p in err['loc']) or '(form)'}: {err['msg']}"
                for err in exc.errors()
            ]
            return _render(
                request, "partials/toast.html", ok=False,
                message="Settings not saved", errors=errors,
            )
        await apply_runtime_updates(ctx, body.model_dump(exclude_none=True))
        return _render(
            request, "partials/toast.html", ok=True,
            message="Settings saved (monitor restarted if it was running).",
        )

    @router.post("/partials/discord-test")
    async def discord_test_partial(request: Request):
        result = await send_discord_test(_ctx(request))
        return _render(
            request, "partials/toast.html",
            ok=result["ok"], message=f"Discord test: {result['detail']}",
        )

    return router