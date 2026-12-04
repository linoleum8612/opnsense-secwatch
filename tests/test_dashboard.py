"""Dashboard aggregation functions (seeded + empty DB) and the
card templates/partials. Fully offline: no telemetry, no OPNsense calls — the
health card must come from the DB and the cached Connection-check summary."""

import asyncio
import json
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app import dashboard, db, diagnostics
from app.main import create_app


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(start_background=False, **settings_kw):
        return create_app(
            make_settings(db_path=db_path, **settings_kw),
            start_background=start_background,
        )

    return _make


def run(coro):
    """Works from sync tests AND from async tests (pytest-asyncio runs those
    inside a loop, where asyncio.run refuses — use a private loop thread)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def add_session(db_path, started=None, ended="keep-open"):
    session_id = run(db.create_session(started or time.time(), db_path=db_path))
    if ended != "keep-open":
        run(db.close_session(session_id, ended or time.time(), db_path=db_path))
    return session_id


def add_window(db_path, session_id=None, *, block=0, status="quiet",
               per_src=None, flows=None, digest="default"):
    if digest == "default":
        digest = {
            "totals": {"block": block, "pass": 0},
            "per_src": per_src or [],
            "flows": flows or [],
        }
    return run(db.execute(
        "INSERT INTO windows (start, end, mode, digest_json, flags_json, status,"
        " session_id) VALUES (?, ?, 'window', ?, '[]', ?, ?)",
        ("2026-12-01T09:00:00", "2026-12-01T09:01:00",
         json.dumps(digest) if digest is not None else None, status, session_id),
        db_path=db_path,
    ))


def add_incident(db_path, session_id=None, severity="high", title="incident",
                 created_at=None, window_id=None, sent=None, flags=None):
    now = time.time()
    if flags is not None and window_id is None:
        window_id = run(db.execute(
            "INSERT INTO windows (mode, flags_json, status, session_id)"
            " VALUES ('window', ?, 'evaluated', ?)",
            (json.dumps(flags), session_id), db_path=db_path,
        ))
    return run(db.execute(
        "INSERT INTO incidents (window_id, signature, src_ip, severity, title,"
        " created_at, last_seen, session_id, discord_sent_at)"
        " VALUES (?, 'sig', '192.168.1.50', ?, ?, ?, ?, ?, ?)",
        (window_id, severity, title, created_at or now, now, session_id, sent),
        db_path=db_path,
    ))


def add_audit(db_path, *, created_at=None, findings=None, firmware=None,
              diff_from_id=None, diff_text=None):
    return run(db.execute(
        "INSERT INTO audits (created_at, snapshot_json, findings_json, review_json,"
        " firmware_json, diff_from_id, diff_text) VALUES (?, '{}', ?, '{}', ?, ?, ?)",
        (created_at or time.time(),
         json.dumps(findings or []),
         json.dumps(firmware) if firmware is not None else None,
         diff_from_id, diff_text),
        db_path=db_path,
    ))


# ---- sparkline ----

def test_sparkline_points_empty_single_and_scaled():
    assert dashboard.sparkline_points([]) == ""
    single = dashboard.sparkline_points([7])
    assert len(single.split(" ")) == 2          # flat line for one window
    points = dashboard.sparkline_points([0, 5, 10], width=200, height=40)
    coords = [tuple(map(float, p.split(","))) for p in points.split(" ")]
    assert coords[0] == (0.0, 38.0)             # zero → bottom
    assert coords[1] == (100.0, 20.0)           # half of peak → middle
    assert coords[2] == (200.0, 2.0)            # peak → top
    # all-zero series must not divide by zero
    assert dashboard.sparkline_points([0, 0]) == "0.0,38.0 200.0,38.0"


# ---- incident card ----

async def test_incident_card_empty_db(db_path):
    card = await dashboard.incident_card(db_path, None)
    assert card["top"] == []
    assert all(card["counts"][s] == 0 for s in dashboard.SEVERITY_BUCKETS)
    assert card["counts"]["total"] == 0


async def test_incident_counts_and_top_ordering(db_path):
    session = add_session(db_path)
    now = time.time()
    add_incident(db_path, session, "low", "low-a", created_at=now)
    add_incident(db_path, session, "critical", "crit-old", created_at=now - 100)
    add_incident(db_path, session, "critical", "crit-new", created_at=now)
    add_incident(db_path, session, "unknown", "needs-reeval", created_at=now)
    add_incident(db_path, session, "benign", "noise", created_at=now)
    add_incident(db_path, session, "medium", "med", created_at=now)
    add_incident(db_path, session, "high", "high-a", created_at=now)
    add_incident(db_path, None, "critical", "other-session")  # legacy NULL

    card = await dashboard.incident_card(db_path, session)
    assert card["counts"] == {
        "critical": 2, "high": 1, "medium": 1, "low": 1,
        "info": 0, "benign": 1, "unknown": 1, "total": 7,
    }
    titles = [r["title"] for r in card["top"]]
    # severity rank first (recency breaks ties); unknown sits below low,
    # benign last — top 5 only.
    assert titles == ["crit-new", "crit-old", "high-a", "med", "low-a"]
    assert len(titles) == 5
    # unscoped view sees the legacy row too
    unscoped = await dashboard.incident_counts(db_path, None)
    assert unscoped["critical"] == 3


# ---- traffic card ----

async def test_traffic_card_empty_db(db_path):
    card = await dashboard.traffic_card(db_path, None)
    assert card["has_windows"] is False
    assert card["spark_points"] == ""
    assert card["top_sources"] == [] and card["top_ports"] == []
    assert card["status_counts"] == {"quiet": 0, "evaluated": 0, "skipped_budget": 0}


async def test_traffic_card_aggregates_digests(db_path):
    session = add_session(db_path)
    per_src = [{"src": f"10.0.0.{i}", "blocks": i * 10, "passes": 0} for i in range(1, 7)]
    flows = [
        {"src": "10.0.0.6", "dport": 22, "action": "block", "count": 30},
        {"src": "10.0.0.5", "dport": 22, "action": "block", "count": 20},
        {"src": "10.0.0.4", "dport": 445, "action": "block", "count": 25},
        {"src": "10.0.0.3", "dport": None, "action": "block", "count": 99},  # ICMP
        {"src": "10.0.0.2", "dport": 80, "action": "pass", "count": 99},     # not blocked
    ]
    add_window(db_path, session, block=5, status="quiet", per_src=per_src, flows=flows)
    add_window(db_path, session, block=15, status="evaluated", per_src=per_src, flows=flows)
    add_window(db_path, session, block=10, status="skipped_budget")
    add_window(db_path, None, block=999)        # other session — excluded

    card = await dashboard.traffic_card(db_path, session)
    assert card["has_windows"] is True
    assert card["blocked_total"] == 30
    assert card["status_counts"] == {"quiet": 1, "evaluated": 1, "skipped_budget": 1}
    assert len(card["spark_points"].split(" ")) == 3
    assert [r["src"] for r in card["top_sources"]] == [
        "10.0.0.6", "10.0.0.5", "10.0.0.4", "10.0.0.3", "10.0.0.2",
    ]
    assert card["top_sources"][0]["blocks"] == 120  # 60 per window × 2
    assert card["top_ports"] == [
        {"port": 22, "blocks": 100}, {"port": 445, "blocks": 50},
    ]


async def test_traffic_card_degrades_on_missing_digest_fields(db_path):
    add_window(db_path, None, digest=None)               # no digest at all
    add_window(db_path, None, digest={"totals": {}})     # no block field
    add_window(db_path, None, digest={"flows": [
        {"src": "1.1.1.1", "dport": 23, "action": "block", "count": 4},
    ]})                                                  # no per_src → flows fallback
    run(db.execute(
        "UPDATE windows SET digest_json = 'not-json' WHERE id = 1", db_path=db_path
    ))
    card = await dashboard.traffic_card(db_path, None)
    assert card["blocked_total"] == 4
    assert card["passed_total"] == 0
    assert card["has_zones"] is False
    assert card["top_sources"] == [{"src": "1.1.1.1", "blocks": 4}]
    assert card["top_ports"] == [{"port": 23, "blocks": 4}]


async def test_traffic_card_splits_pass_and_wan_lan_blocks(db_path):
    session = add_session(db_path)
    per_src = [
        {"src": "203.0.113.5", "zone": "WAN", "blocks": 400, "passes": 10},
        {"src": "192.168.1.50", "zone": "LAN", "blocks": 12, "passes": 90},
    ]
    flows = [
        {"src": "203.0.113.5", "src_zone": "WAN", "dport": 23, "action": "block", "count": 400},
        {"src": "192.168.1.50", "src_zone": "LAN", "dport": 4444, "action": "block", "count": 12},
        {"src": "192.168.1.50", "src_zone": "LAN", "dport": 443, "action": "pass", "count": 90},
    ]
    digest = {
        "totals": {"pass": 100, "block": 412},
        "per_src": per_src,
        "flows": flows,
    }
    add_window(db_path, session, status="evaluated", digest=digest)

    card = await dashboard.traffic_card(db_path, session)
    assert card["has_zones"] is True
    assert card["passed_total"] == 100
    assert card["blocked_total"] == 412
    assert card["blocked_wan"] == 400
    assert card["blocked_lan"] == 12
    assert card["lan_sources"] == [{"src": "192.168.1.50", "blocks": 12}]
    assert card["lan_ports"] == [{"port": 4444, "blocks": 12}]
    assert card["wan_sources"] == [{"src": "203.0.113.5", "blocks": 400}]
    assert card["wan_ports"] == [{"port": 23, "blocks": 400}]


def test_traffic_partial_shows_zone_split_and_wan_noise_label(make_app, db_path):
    session = add_session(db_path, ended=time.time())
    digest = {
        "totals": {"pass": 25, "block": 412},
        "per_src": [
            {"src": "203.0.113.5", "zone": "WAN", "blocks": 400, "passes": 0},
            {"src": "192.168.1.50", "zone": "LAN", "blocks": 12, "passes": 25},
        ],
        "flows": [
            {"src": "203.0.113.5", "src_zone": "WAN", "dport": 23,
             "action": "block", "count": 400},
            {"src": "192.168.1.50", "src_zone": "LAN", "dport": 4444,
             "action": "block", "count": 12},
        ],
    }
    add_window(db_path, session, status="evaluated", digest=digest)
    app = make_app()
    with TestClient(app) as client:
        html = client.get("/partials/dashboard/traffic").text
        assert "Passed:" in html and ">25<" in html
        assert "Blocked:" in html and "(WAN 400 — not alerted, LAN 12)" in html
        assert "LAN / other blocked" in html
        assert "WAN noise (not alerted)" in html
        assert html.index("LAN / other blocked") < html.index("WAN noise (not alerted)")


def test_traffic_no_pass_logging_notice_conditions(make_app, db_path, monkeypatch):
    session = add_session(db_path)
    for _ in range(5):
        add_window(db_path, session, block=10, status="quiet")
    app = make_app()
    ctx = app.state.ctx
    ctx.session_id = session
    notice_text = "No passed traffic has been logged in this session."

    with TestClient(app) as client:
        # Stopped: notice hidden even with 5 zero-pass windows
        assert notice_text not in client.get("/partials/dashboard/traffic").text

        # Running with >= 5 windows and 0 passes: notice shown
        monkeypatch.setattr(ctx, "monitor_status", lambda: {
            "state": "running", "windows_processed": 5, "session_id": session,
            "started_at": time.time(), "uptime_sec": 300, "last_poll_at": time.time(),
            "last_error": None, "disabled_reason": None,
        })
        running_html = client.get("/partials/dashboard/traffic").text
        assert notice_text in running_html
        assert "Setup §5" in running_html
        assert 'href="/settings#connection-check"' in running_html
        assert "bg-amber-50" in running_html

        # Running with < 5 windows: notice hidden
        s2 = add_session(db_path)
        for _ in range(4):
            add_window(db_path, s2, block=10, status="quiet")
        ctx.session_id = s2
        monkeypatch.setattr(ctx, "monitor_status", lambda: {
            "state": "running", "windows_processed": 4, "session_id": s2,
            "started_at": time.time(), "uptime_sec": 240, "last_poll_at": time.time(),
            "last_error": None, "disabled_reason": None,
        })
        assert notice_text not in client.get("/partials/dashboard/traffic").text

        # Running with >= 5 windows and passes present: notice hidden
        add_window(db_path, s2, status="quiet", digest={"totals": {"block": 5, "pass": 1}})
        monkeypatch.setattr(ctx, "monitor_status", lambda: {
            "state": "running", "windows_processed": 5, "session_id": s2,
            "started_at": time.time(), "uptime_sec": 300, "last_poll_at": time.time(),
            "last_error": None, "disabled_reason": None,
        })
        assert notice_text not in client.get("/partials/dashboard/traffic").text


# ---- audit card ----

async def test_audit_card_empty_and_staleness(db_path):
    now = time.time()
    empty = await dashboard.audit_card(db_path, now=now)
    assert empty["has_audit"] is False and empty["stale"] is False
    assert empty["top_findings"] == [] and empty["change_summary"] is None

    findings = [
        {"id": f"F{i}", "severity": sev, "title": f"finding {i}"}
        for i, sev in enumerate(["low", "critical", "high", "medium", "critical"])
    ]
    add_audit(db_path, created_at=now - 6 * 86400,
              findings=[{"id": "OLD", "severity": "low", "title": "old"}])
    add_audit(db_path, created_at=now - 6 * 86400, findings=findings,
              firmware={"status": "update"}, diff_from_id=1, diff_text="One rule tightened.")
    card = await dashboard.audit_card(db_path, now=now)
    assert card["has_audit"] is True
    assert card["counts"] == {"critical": 2, "high": 1, "medium": 1, "low": 1}
    assert [f["severity"] for f in card["top_findings"]] == ["critical", "critical", "high"]
    assert card["change_summary"] == "One rule tightened."
    assert card["firmware_pending"] is True
    assert card["stale"] is False and int(card["age_days"]) == 6

    stale = await dashboard.audit_card(db_path, now=now + 2 * 86400)  # 8 days
    assert stale["stale"] is True and int(stale["age_days"]) == 8


async def test_audit_card_no_change_summary_without_previous(db_path):
    add_audit(db_path, findings=[], firmware={"status": "ok"})
    card = await dashboard.audit_card(db_path)
    assert card["change_summary"] is None
    assert card["firmware_pending"] is False


# ---- health card ----

async def test_health_card_empty_db(db_path, make_settings):
    card = await dashboard.health_card(db_path, make_settings(), None)
    assert card["connection"] is None
    assert card["bars"][0]["value"] == 0 and card["bars"][0]["color"] == "bg-emerald-500"
    assert card["bars"][1]["value"] == 0
    assert all(v is None for v in card["median_latency_ms"].values())
    assert card["discord"] == {"sent": 0, "suppressed": 0}


async def test_health_card_budgets_medians_and_discord(db_path, make_settings):
    session = add_session(db_path)
    settings = make_settings(llm_max_calls_per_hour=10, llm_daily_token_budget=1000)
    now = time.time()
    for latency in (100.0, 300.0, 200.0):
        run(db.record_llm_usage("opnsense-fast", 60, 40, latency, ts=now, db_path=db_path))
    run(db.record_llm_usage("opnsense-fast", 0, 0, 0.0, cached=True, ts=now, db_path=db_path))
    run(db.record_llm_usage("opnsense-deep", 10, 10, 5000.0, ts=now, db_path=db_path))
    await db.set_setting("diagnostics_summary",
                         {"ok": 9, "warn": 1, "fail": 2, "skipped": 3, "ts": now},
                         db_path=db_path)
    add_incident(db_path, session, "high", sent=now)                    # sent
    add_incident(db_path, session, "critical")                          # suppressed
    add_incident(db_path, session, "unknown", flags=["port_scan"])      # medium-rank → suppressed
    add_incident(db_path, session, "low")                               # below threshold
    add_incident(db_path, session, "benign")                            # never notified

    card = await dashboard.health_card(db_path, settings, session)
    assert card["connection"]["ok"] == 9 and card["connection"]["fail"] == 2
    calls_bar, tokens_bar = card["bars"]
    assert calls_bar["value"] == 4 and calls_bar["cap"] == 10      # cached excluded
    assert calls_bar["color"] == "bg-emerald-500"
    assert tokens_bar["value"] == 320 and tokens_bar["width"] == 32
    assert card["median_latency_ms"]["opnsense-fast"] == 200.0
    assert card["median_latency_ms"]["opnsense-deep"] == 5000.0
    # default threshold=high: only the critical is "suppressed" — the unknown
    # incident is promoted to medium by port_scan, still below the threshold.
    assert card["discord"] == {"sent": 1, "suppressed": 1}
    medium = await dashboard.health_card(
        db_path, make_settings(discord_min_severity="medium"), session)
    assert medium["discord"] == {"sent": 1, "suppressed": 2}


def test_bar_helpers_thresholds():
    assert dashboard.bar_class(7, 10) == "bg-emerald-500"
    assert dashboard.bar_class(8, 10) == "bg-amber-500"
    assert dashboard.bar_class(12, 10) == "bg-red-500"
    assert dashboard.bar_width(12, 10) == 100
    assert dashboard.bar_class(None, 0) == "bg-emerald-500"
    assert dashboard.bar_width("junk", 10) == 0


# ---- routes & templates ----

def test_dashboard_page_mobile_stacking_and_cards(make_app):
    app = make_app()
    with TestClient(app) as client:
        text = client.get("/").text
        assert "grid grid-cols-1 lg:grid-cols-2" in text     # stacks below sm
        assert "min-w-[" not in text                          # no horizontal scroll
        for card_id in ("monitor-card", "dash-incidents-card", "dash-traffic-card",
                        "dash-audit-card", "dash-health-card"):
            assert f'id="{card_id}"' in text
        assert text.count('hx-trigger="every 5s"') >= 5       # cards poll, not the page
        for partial in ("monitor", "incidents", "traffic", "audit", "health"):
            assert f'hx-get="/partials/dashboard/{partial}"' in text
        assert "Never audited" in text
        assert "No incidents in this session" in text
        assert "Start monitoring" in text                     # empty + stopped hint
        assert 'href="/incidents?severity=unknown"' in text   # needs re-evaluation link
        assert 'href="/settings#connection-check"' in text


def test_dashboard_card_partials_render(make_app, db_path):
    session = add_session(db_path, ended=time.time())
    add_window(db_path, session, block=3, status="evaluated",
               per_src=[{"src": "10.0.0.1", "blocks": 3}],
               flows=[{"src": "10.0.0.1", "dport": 23, "action": "block", "count": 3}])
    add_incident(db_path, session, "critical", title="LAN scan")
    app = make_app()
    with TestClient(app) as client:
        traffic = client.get("/partials/dashboard/traffic").text
        assert "<svg" in traffic and "<polyline" in traffic
        assert "10.0.0.1" in traffic and ">23<" in traffic
        incidents = client.get("/partials/dashboard/incidents").text
        assert "LAN scan" in incidents
        assert 'href="/incidents?open=' in incidents          # link to the detail
        monitor = client.get("/partials/dashboard/monitor").text
        assert "Stopped" in monitor and "Last session:" in monitor
        audit = client.get("/partials/dashboard/audit").text
        assert 'hx-post="/partials/audit/run"' in audit       # existing audit route
        health = client.get("/partials/dashboard/health").text
        assert "Connection check has not been run yet" in health
        assert "Discord this session" in health


def test_dashboard_audit_stale_is_amber(make_app, db_path):
    add_audit(db_path, created_at=time.time() - 8 * 86400,
              findings=[{"id": "F1", "severity": "high", "title": "Exposed SSH"}])
    app = make_app()
    with TestClient(app) as client:
        text = client.get("/partials/dashboard/audit").text
        assert "text-amber-700" in text and "8 days ago" in text
        assert "Exposed SSH" in text


def test_dashboard_never_probes_and_hides_raw_error_class(make_app):
    app = make_app()
    ctx = app.state.ctx

    async def forbidden():
        raise AssertionError("the dashboard must not call Lemonade/OPNsense")

    ctx.lem.telemetry = forbidden
    ctx.last_error_class = "UnreachableError"
    with TestClient(app) as client:
        for path in ("/", "/partials/dashboard/monitor", "/partials/dashboard/health",
                     "/partials/dashboard/incidents", "/partials/dashboard/traffic",
                     "/partials/dashboard/audit"):
            response = client.get(path)
            assert response.status_code == 200, path
            assert "UnreachableError" not in response.text    # plain sentence only
        text = client.get("/partials/dashboard/monitor").text
        assert "server did not respond" in text


def test_dashboard_connection_summary_uses_cached_result(make_app, db_path, monkeypatch):
    app = make_app()

    async def fake_checks(ctx):
        return [
            diagnostics.Check("a", "App", "A", "ok", "fine"),
            diagnostics.Check("b", "App", "B", "warn", "hmm"),
        ]

    monkeypatch.setattr(diagnostics, "run_diagnostics", fake_checks)
    with TestClient(app) as client:
        payload = client.get("/api/diagnostics").json()
        assert payload["summary"]["ok"] == 1
        text = client.get("/partials/dashboard/health").text
        assert "1 ok /" in text and "1 warn /" in text and "0 fail" in text
    cached = run(db.get_setting("diagnostics_summary", db_path=db_path))
    assert cached["ok"] == 1 and cached["ts"] > 0


def test_dashboard_shows_monitor_blocker(make_app):
    app = make_app(opnsense_api_key="", opnsense_api_secret="")
    with TestClient(app) as client:
        response = client.get("/")
        assert response.status_code == 200
        assert "Cannot start" in response.text
        assert "dashboard" in client.get("/").text.lower()


def test_incidents_page_open_and_severity_link(make_app, db_path):
    incident = add_incident(db_path, None, "unknown", title="needs reeval")
    app = make_app()
    with TestClient(app) as client:
        page = client.get("/incidents", params={"severity": "unknown", "open": incident}).text
        assert '<option value="unknown" selected>' in page
        assert f'name="open" value="{incident}"' in page
        feed = client.get("/partials/incidents", params={"open": incident}).text
        assert "open" in feed and "needs reeval" in feed
        assert client.get("/incidents", params={"open": "abc"}).status_code == 422


def test_dashboard_secrets_never_rendered(make_app):
    app = make_app(lemonade_api_key="sk-PLANTED-DASH-42",
                   discord_webhook_url="https://discord.test/api/webhooks/1/PLANTED-DASH")
    with TestClient(app) as client:
        text = client.get("/").text
        assert "PLANTED-DASH" not in text