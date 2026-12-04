"""Web UI: pages, HTMX partials, badges, XSS escaping, secret hygiene,
telemetry/budget rendering, settings form, CDN allowlist.
Fully offline: TestClient + temp DB + MockRegistry / monkeypatched telemetry.
"""

import asyncio
import json
import re
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient

from app import db
from app.lemonade import LLMBudgetExceeded, MockRegistry
from app.main import create_app

FIXTURES = Path(__file__).resolve().parent / "fixtures"

DEEP = {
    "root_cause": "Compromised host",
    "attack_stage": "recon",
    "affected_assets": ["192.168.50.23"],
    "evidence": ["port scan"],
    "risk": "Reconnaissance",
    "manual_remediation": [
        {"step": 1, "where": "Firewall → Rules → LAN", "action": "Isolate host"}
    ],
    "false_positive_likelihood": "low",
}
REVIEW = {
    "overall_risk": "high",
    "narrative": "Synthetic review.",
    "prioritized_fixes": [{
        "finding_id": "FW_PENDING-firmware",
        "priority": 1,
        "ui_path": "System → Firmware → Updates",
        "steps": ["Apply the pending update"],
        "risk_if_ignored": "Known vulnerabilities stay unpatched",
    }],
    "additional_risks": [{
        "title": "Contextual risk from AI",
        "rule_ref": "system",  # a ConfigSummary section — survives validation
        "detail": "Watch the admin surface",
        "ui_path": "System → Settings → Administration",
    }],
}
NARRATION = {
    "summary": "Rules changed between the two snapshots.",
    "security_impact": "mixed",
    "notable_changes": [{"change": "rule tightened", "risk": "low"}],
}


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(start_background=False, **settings_kw):
        settings = make_settings(db_path=db_path, **settings_kw)
        return create_app(settings, start_background=start_background)

    return _make


def seed(db_path, sql, params=()):
    return asyncio.run(db.execute(sql, params, db_path=db_path))


def seed_incident(db_path, severity="high", *, fast=True, deep=None, hit_count=1,
                  title=None, summary="summary", flags=("port_scan",),
                  digest=None, confidence=0.9, session_id=None, created_at=None):
    window_id = seed(
        db_path,
        "INSERT INTO windows (start, end, mode, digest_json, flags_json, status, session_id)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("2026-01-01T00:00:00", "2026-01-01T00:01:00", "window",
         json.dumps(digest) if digest is not None else None,
         json.dumps(list(flags)), "evaluated", session_id),
    )
    now = time.time() if created_at is None else created_at
    return seed(
        db_path,
        "INSERT INTO incidents (window_id, signature, src_ip, severity, category,"
        " confidence, title, summary, fast_json, deep_json, created_at, hit_count,"
        " last_seen, session_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (window_id, f"sig-{severity}-{now}", "192.168.50.23", severity, "port_scan",
         confidence, title if title is not None else f"{severity} incident", summary,
         json.dumps({"severity": severity, "category": "port_scan",
                     "confidence": confidence, "escalate_to_deep": False,
                     "title": "t", "summary": "s"}) if fast else None,
         json.dumps(deep) if deep is not None else None,
         now, hit_count, now, session_id),
    )


def seed_many_incidents(db_path, count: int, *, severity="high", session_id=None,
                        base_ts=1_700_000_000.0):
    """Bulk-insert `count` incidents cleanly for pagination/cap tests."""
    ids = []
    for i in range(count):
        ts = base_ts + i
        inc_id = seed(
            db_path,
            "INSERT INTO incidents (signature, src_ip, severity, category,"
            " confidence, title, summary, created_at, hit_count, last_seen, session_id)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
            (f"sig-bulk-{i}", "192.168.50.23", severity, "port_scan",
             0.85, f"incident #{i}", "bulk summary", ts, ts, session_id),
        )
        ids.append(inc_id)
    return ids


DIGEST = {
    "window": {"start": "2026-01-01T00:00:00", "end": "2026-01-01T00:01:00",
               "seconds": 60, "mode": "window"},
    "totals": {},
    "flows": [
        {"src": "192.168.50.23", "src_zone": "LAN", "src_host": "lab-pc",
         "dst": "192.168.50.1", "dst_zone": "LAN", "proto": "tcp",
         "dport": 22, "action": "block", "count": 40, "iface": "em1"},
        {"src": "203.0.113.9", "src_zone": "WAN", "src_host": None,
         "dst": "203.0.113.2", "dst_zone": "WAN", "proto": "tcp",
         "dport": 23, "action": "block", "count": 5, "iface": "em0"},
    ],
}


# ---- pages, nav, badges ----

def test_pages_nav_and_badges(make_app):
    app = make_app()
    assert app.state.templates.env.autoescape is True
    with TestClient(app) as client:
        for path in ("/", "/incidents", "/audit", "/settings"):
            response = client.get(path)
            assert response.status_code == 200
            text = response.text
            for link in ('href="/"', 'href="/incidents"', 'href="/audit"',
                         'href="/settings"'):
                assert link in text
            assert "Dashboard" in text and "Incidents" in text
            assert "Audit" in text and "Settings" in text
            assert "Auditor" not in text  # renamed page
            assert "LLM: mock" in text and "not live" in text


def test_llm_badge_absent_in_live(make_app):
    app = make_app(llm_mode="live")
    with TestClient(app) as client:
        for path in ("/", "/incidents", "/audit", "/settings"):
            text = client.get(path).text
            assert "LLM:" not in text


def test_status_partial_monitor_and_mode(make_app):
    app = make_app(window_sec=90)
    with TestClient(app) as client:
        text = client.get("/partials/status").text
        assert "condense mode" in text and "window" in text
        assert "90s" in text
        assert "windows processed" in text
        # Manual sessions: stopped is normal, not "disabled".
        assert "monitor stopped" in text and "Start monitoring" in text


def test_status_partial_cannot_start_reason(make_app):
    app = make_app(opnsense_api_key="", opnsense_api_secret="")
    with TestClient(app) as client:
        text = client.get("/partials/status").text
        assert "monitor cannot start" in text and "not configured" in text


# ---- incident feed ----

def test_incident_feed_order_filters_and_badges(make_app, db_path):
    benign = seed_incident(db_path, "benign")
    high = seed_incident(db_path, "high", hit_count=4, deep=DEEP, digest=DIGEST)
    seed_incident(db_path, "medium", fast=False)
    app = make_app()
    with TestClient(app) as client:
        text = client.get("/partials/incidents").text
        ids = [int(i) for i in re.findall(r'data-id="(\d+)"', text)]
        assert benign not in ids
        assert ids == sorted(ids, reverse=True)  # newest first
        assert "×4" in text
        assert "port_scan" in text          # flag chip
        assert "deep analysed" in text
        assert "lab-pc" in text and "LAN" in text  # host/zone from the digest

        text = client.get(
            "/partials/incidents", params={"include_benign": "true"}
        ).text
        assert benign in [int(i) for i in re.findall(r'data-id="(\d+)"', text)]

        text = client.get("/partials/incidents", params={"severity": "high"}).text
        assert [int(i) for i in re.findall(r'data-id="(\d+)"', text)] == [high]

        seed_incident(db_path, "unknown", fast=False)
        text = client.get("/partials/incidents", params={"severity": "unknown"}).text
        assert ">model unavailable<" in text and ">high<" not in text
        expected_title = (
            'title="The model did not respond; Stage 1 flags are shown. Use Re-evaluate."'
        )
        assert expected_title in text
        assert "border-dashed" in text
        api_rows = client.get("/api/incidents", params={"severity": "unknown"}).json()
        assert api_rows[0]["severity"] == "unknown"


def test_incident_detail_none_safe_and_deep(make_app, db_path):
    bare = seed_incident(db_path, "low", fast=False)   # no fast, no deep, no digest
    rich = seed_incident(db_path, "critical", deep=DEEP, digest=DIGEST)
    app = make_app()
    with TestClient(app) as client:
        text = client.get(f"/partials/incidents/{bare}").text
        assert "Deep Dive" in text and "Re-run" not in text
        assert "Fast verdict" not in text

        text = client.get(f"/partials/incidents/{rich}").text
        assert "Deep Dive" in text and "Re-run Deep Dive" not in text
        assert 'title="A deep-dive report already exists"' in text
        assert "disabled" in text
        assert "Compromised host" in text
        assert "Firewall → Rules → LAN" in text  # manual remediation UI path
        assert "<ol" in text                      # ordered remediation list
        assert "192.168.50.1" in text             # flow table filtered to src_ip
        assert "203.0.113.2" not in text          # other actor's flow excluded

        assert client.get("/partials/incidents/99999").status_code == 404


def test_xss_escaping(make_app, db_path):
    payload = '<script>alert(1)</script>'
    img = '"><img src=x onerror=alert(1)>'
    deep = dict(DEEP, root_cause=payload, evidence=[img],
                manual_remediation=[{"step": 1, "where": img, "action": payload}])
    incident = seed_incident(db_path, "high", title=payload, summary=img,
                             deep=deep, flags=[payload])
    app = make_app()
    with TestClient(app) as client:
        # The "/" shell loads the feed via HTMX; it must not leak the payload.
        shell = client.get("/").text
        assert "<script>alert" not in shell and "<img src=x" not in shell
        for path in ("/partials/incidents", f"/partials/incidents/{incident}"):
            text = client.get(path).text
            assert "&lt;script&gt;" in text
            assert "<script>alert" not in text
            assert "<img src=x" not in text


def test_deep_dive_partial_success_and_error_banners(make_app, db_path):
    incident = seed_incident(db_path)
    incident2 = seed_incident(db_path)
    app = make_app()
    MockRegistry.register("opnsense-deep", DEEP)
    with TestClient(app) as client:
        response = client.post(f"/partials/incidents/{incident}/deep")
        assert response.status_code == 200
        assert "Compromised host" in response.text
        assert "Re-run Deep Dive" not in response.text
        assert 'title="A deep-dive report already exists"' in response.text

        # Second attempt on the same incident returns inline 409 notice.
        again = client.post(f"/partials/incidents/{incident}/deep")
        assert again.status_code == 200
        assert "Deep analysis failed (deep-dive report already exists)" in again.text

        assert client.post("/partials/incidents/99999/deep").status_code == 404

        # No mock registered → LLMMockMiss, HTTP 200 with inline error banner.
        MockRegistry.clear()
        response = client.post(f"/partials/incidents/{incident2}/deep")
        assert response.status_code == 200
        assert "Deep analysis failed (LLMMockMiss)" in response.text

        async def over_budget(_id):
            raise LLMBudgetExceeded("cap reached")

        app.state.ctx.pipeline.deep_dive = over_budget
        response = client.post(f"/partials/incidents/{incident2}/deep")
        assert response.status_code == 200
        assert "LLM budget reached" in response.text


# ---- auditor ----

def _poll_audit_status(client, *, timeout: float = 5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get("/partials/audit/status")
        assert response.status_code == 200
        if 'id="audit-status"' not in response.text:
            return response
        time.sleep(0.02)
    raise AssertionError("audit did not finish in time")


class _OpnAuditStub:
    def __init__(self):
        self._xmls = [
            (FIXTURES / "config_v1.xml").read_text(encoding="utf-8"),
            (FIXTURES / "config_v2.xml").read_text(encoding="utf-8"),
        ]
        self._firmware = json.loads(
            (FIXTURES / "firmware_pending.json").read_text(encoding="utf-8")
        )
        self._calls = 0

    async def download_config(self):
        idx = min(self._calls, len(self._xmls) - 1)
        self._calls += 1
        return self._xmls[idx]

    async def firmware_check(self):
        return self._firmware

    async def firmware_status(self):
        return self._firmware

    async def aclose(self):
        pass


def _run_two_audits(app, client):
    app.state.ctx.opn = _OpnAuditStub()
    MockRegistry.register("opnsense-deep", REVIEW)
    MockRegistry.register("opnsense-fast", NARRATION)
    assert client.post("/partials/audit/run").status_code == 200
    first = _poll_audit_status(client)
    assert client.post("/partials/audit/run").status_code == 200
    second = _poll_audit_status(client)
    audits = client.get("/api/audit").json()
    return first, second, audits[1]["id"], audits[0]["id"]  # id1 (v1), id2 (v2)


def test_audit_run_history_grouped_findings_and_diff(make_app):
    app = make_app()
    with TestClient(app) as client:
        first, second, id1, id2 = _run_two_audits(app, client)

        assert re.search(r"[1-9]\d* secret fields redacted before analysis", second.text)
        assert "finding(s)" in second.text            # grouped severity cards
        assert "System → Firmware → Updates" in second.text  # review ui_path
        assert "Apply the pending update" in second.text     # review fix steps
        # No source labels, no additional-risks section in the report
        assert "AI #" not in second.text
        assert "Additional risks" not in second.text
        assert "Contextual risk from AI" not in second.text
        assert 'hx-swap-oob="true"' in second.text     # triggers history refresh
        # firmware_pending fixture: 3 upgrades + 1 new package pending
        assert "Firmware: 4 updates pending" in second.text

        history = client.get("/partials/audit/history").text
        assert f'hx-get="/partials/audit/{id1}"' in history
        assert f'hx-get="/partials/audit/{id2}"' in history
        # default compare = latest vs previous
        assert re.search(rf'value="{id1}" selected', history)
        assert re.search(rf'value="{id2}" selected', history)

        result = client.get(f"/partials/audit/{id1}")
        assert result.status_code == 200 and "Audit #" in result.text
        assert client.get("/partials/audit/99999").status_code == 404

        diff = client.get("/partials/audit/diff", params={"a": id1, "b": id2})
        assert diff.status_code == 200
        assert "New findings" in diff.text and "Resolved findings" in diff.text
        assert re.search(r"(New findings \([1-9]|Resolved findings \([1-9]|changed:)",
                         diff.text)  # v1→v2 really changed something
        # A missing (deleted) compare target is a swap-in message;
        # the JSON API still returns 404.
        missing = client.get(
            "/partials/audit/diff", params={"a": 99999, "b": id2}
        )
        assert missing.status_code == 200
        assert "no longer exists" in missing.text
        assert client.get(
            "/api/audit/diff", params={"a": 99999, "b": id2}
        ).status_code == 404


def test_audit_review_failure_banner_and_conflict(make_app):
    app = make_app()
    app.state.ctx.opn = _OpnAuditStub()
    with TestClient(app) as client:
        assert client.post("/partials/audit/run").status_code == 200
        response = _poll_audit_status(client)
        assert "Review guidance unavailable (LLMMockMiss)" in response.text
        assert "finding(s)" in response.text

        lock = app.state.ctx.audit_lock
        client.portal.call(lock.acquire)
        try:
            assert client.post("/partials/audit/run").status_code == 200
            response = _poll_audit_status(client)
            assert "already running" in response.text
        finally:
            client.portal.call(lock.release)

        response = client.post("/partials/audit/run", data={"mode": "weird"})
        assert response.status_code == 200
        assert "Invalid audit mode" in response.text


def test_audit_no_creds_error_banner(make_app):
    app = make_app(opnsense_api_key="", opnsense_api_secret="")
    with TestClient(app) as client:
        assert client.post("/partials/audit/run").status_code == 200
        response = _poll_audit_status(client)
        assert "not configured" in response.text


# ---- telemetry & budgets ----

def _lemonade_payload(load_fixture, aliases_resolved=True):
    aliases = {
        row["alias"]: {"target": row["target"], "recipe": row["recipe"],
                       "downloaded": row["downloaded"]}
        for row in load_fixture("lemonade_aliases.json")["aliases"]
    }
    if not aliases_resolved:
        aliases = {alias: None for alias in aliases}
    return {
        "system_info": load_fixture("lemonade_system-info.json"),
        "models": [],
        "aliases": aliases,
        "stats": load_fixture("lemonade_stats.json"),
        "health": load_fixture("lemonade_health.json"),
        "reachable": True,
        "errors": {},
    }


def test_telemetry_healthy_cloud_null_stats(make_app, load_fixture):
    app = make_app()
    payload = _lemonade_payload(load_fixture)

    async def fake_telemetry():
        return payload

    app.state.ctx.lem.telemetry = fake_telemetry
    with TestClient(app) as client:
        text = client.get("/partials/telemetry").text
        assert "reachable" in text and "unreachable" not in text
        assert "2026.48.3" in text                     # version from /health
        assert "2 cores" in text
        assert "No NPU device found with amdxdna driver" in text  # plainly shown
        assert "No NVIDIA discrete GPU found" in text
        assert "30 models discovered" in text
        assert "examplecloud.glm-5p3" in text             # alias target
        assert ">cloud<" in text                       # recipe badge
        assert "n/a (cloud)" in text                   # null tokens_per_second


def test_telemetry_unresolved_alias_and_unreachable(make_app, load_fixture, db_path):
    app = make_app()
    payload = _lemonade_payload(load_fixture, aliases_resolved=False)

    async def unresolved():
        return payload

    app.state.ctx.lem.telemetry = unresolved
    with TestClient(app) as client:
        assert "unresolved" in client.get("/partials/telemetry").text

    async def broken():
        raise RuntimeError("connection refused")

    app.state.ctx.lem.telemetry = broken
    with TestClient(app) as client:
        response = client.get("/partials/telemetry")
        assert response.status_code == 200  # never a crash
        assert "Lemonade Server unreachable" in response.text


def test_budget_bar_thresholds(make_app):
    app = make_app(llm_max_calls_per_hour=10, llm_daily_token_budget=1000)

    async def broken():
        raise RuntimeError("down")

    app.state.ctx.lem.telemetry = broken

    def add_calls(db_path, n):
        for _ in range(n):
            seed(db_path,
                 "INSERT INTO llm_usage (ts, model, prompt_tokens,"
                 " completion_tokens, latency_ms, cached, ok)"
                 " VALUES (?, ?, ?, ?, ?, ?, ?)",
                 (time.time(), "opnsense-fast", 60, 40, 1000.0, 0, 1))

    with TestClient(app) as client:
        text = client.get("/partials/telemetry").text
        assert "bg-emerald-500" in text and "bg-amber-500" not in text
        add_calls(app.state.ctx.db_path, 8)   # 80 % of both caps
        text = client.get("/partials/telemetry").text
        assert "bg-amber-500" in text and "bg-red-500" not in text
        assert "8 / 10" in text and "800 / 1000" in text
        add_calls(app.state.ctx.db_path, 2)   # 100 %
        text = client.get("/partials/telemetry").text
        assert "bg-red-500" in text


# ---- settings form ----

def test_settings_form_success_persists_and_validates(make_app, db_path):
    app = make_app()
    form = {
        "condense_mode": "sample", "window_sec": "120",
        "sample_interval_sec": "600", "sample_duration_sec": "90",
        "always_evaluate": ["false", "true"],  # hidden false + checked true
        "attach_raw_lines": "3", "attach_raw_always": "false",
        "discord_min_severity": "medium", "discord_cooldown_sec": "60",
    }
    with TestClient(app) as client:
        response = client.post("/partials/settings", data=form)
        assert response.status_code == 200
        assert "Settings saved" in response.text
        assert app.state.ctx.settings.window_sec == 120
        assert app.state.ctx.settings.always_evaluate is True

        page = client.get("/settings").text
        assert 'value="120"' in page
        assert 'value="sample" checked' in page

        bad = client.post("/partials/settings", data={"window_sec": "5"})
        assert bad.status_code == 200
        assert "Settings not saved" in bad.text and "window_sec" in bad.text
        assert app.state.ctx.settings.window_sec == 120  # unchanged

        # unchecked checkbox (hidden false only) persists False
        client.post("/partials/settings", data={"always_evaluate": "false"})
        assert app.state.ctx.settings.always_evaluate is False

    app2 = make_app()  # restart on the same DB: overrides re-applied
    with TestClient(app2) as client:
        assert app2.state.ctx.settings.window_sec == 120
        assert 'value="120"' in client.get("/settings").text


def test_discord_test_toast(make_app):
    app = make_app()
    with TestClient(app) as client:
        response = client.post("/partials/discord-test")
        assert response.status_code == 200
        assert "no webhook configured" in response.text
        assert 'class="toast' in response.text


# ---- secrets hygiene ----

PLANTED = {
    "lemonade_api_key": "sk-PLANTED-LLM-42",
    "opnsense_api_key": "OPNKEY-PLANTED-42",
    "opnsense_api_secret": "OPNSEC-PLANTED-42",
    "discord_webhook_url": "https://discord.test/api/webhooks/42/PLANTED-WEBHOOK-42",
}


def test_no_secret_value_in_any_page_or_partial(make_app, db_path):
    seed_incident(db_path)
    app = make_app(**PLANTED)

    async def broken():
        raise RuntimeError("down")

    app.state.ctx.lem.telemetry = broken
    with TestClient(app) as client:
        paths = ["/", "/audit", "/settings", "/partials/status",
                 "/partials/incidents", "/partials/audit/history",
                 "/partials/telemetry"]
        for path in paths:
            response = client.get(path)
            assert response.status_code == 200
            for secret in PLANTED.values():
                assert secret not in response.text
        assert ">set<" in client.get("/settings").text


# ---- CDN allowlist ----

ALLOWED_CDN_HOSTS = {"cdn.tailwindcss.com", "unpkg.com"}


def test_only_allowed_cdn_hosts_in_rendered_html(make_app, db_path, load_fixture):
    seed_incident(db_path, deep=DEEP, digest=DIGEST)
    app = make_app()
    payload = _lemonade_payload(load_fixture)

    async def fake_telemetry():
        return payload

    app.state.ctx.lem.telemetry = fake_telemetry
    with TestClient(app) as client:
        _run_two_audits(app, client)
        audits = client.get("/api/audit").json()
        id1, id2 = audits[1]["id"], audits[0]["id"]
        paths = ["/", "/audit", "/settings", "/partials/status",
                 "/partials/incidents", "/partials/audit/history",
                 f"/partials/audit/{id2}",
                 f"/partials/audit/diff?a={id1}&b={id2}",
                 "/partials/telemetry"]
        incident_id = client.get("/api/incidents").json()[0]["id"]
        paths.append(f"/partials/incidents/{incident_id}")
        for path in paths:
            response = client.get(path)
            assert response.status_code == 200
            # Inline data: URIs (the §15 favicon) are not external fetches —
            # their SVG xmlns namespace string is not a URL request. The URI
            # lives in a double-quoted href, so strip up to the closing quote.
            text = re.sub(r'data:[^"]*', "", response.text)
            for url in re.findall(r'https?://[^\s"\'<>)]+', text):
                assert urlparse(url).hostname in ALLOWED_CDN_HOSTS, (path, url)


# ---- §15 mobile polish: favicon + stacking ----

def test_inline_favicon_link_in_every_page(make_app):
    app = make_app()
    with TestClient(app) as client:
        for path in ("/", "/audit", "/settings"):
            text = client.get(path).text
            assert 'rel="icon"' in text
            assert 'href="data:image/svg+xml,' in text  # no /favicon.ico 404


def test_diagnostics_partial_stacks_on_mobile(make_app):
    app = make_app()
    with TestClient(app) as client:
        text = client.get("/partials/diagnostics").text
        assert "block sm:table" in text
        assert "flex flex-wrap sm:table-row" in text
        assert "w-full sm:w-auto" in text          # detail full-width beneath
        assert "min-w-[24rem]" not in text          # no forced horizontal scroll


# ---- §15 re-evaluate button + partial ----

def test_reevaluate_button_only_for_unknown(make_app, db_path):
    unknown = seed_incident(db_path, "unknown", fast=False, digest=DIGEST)
    known = seed_incident(db_path, "high", digest=DIGEST)
    app = make_app()
    with TestClient(app) as client:
        text = client.get(f"/partials/incidents/{unknown}").text
        assert "Re-evaluate" in text
        assert f'hx-post="/partials/incidents/{unknown}/reevaluate"' in text
        assert f'id="reeval-spin-{unknown}"' in text   # spinner
        assert 'hx-disabled-elt="this"' in text
        text = client.get(f"/partials/incidents/{known}").text
        assert "Re-evaluate" not in text


def test_reevaluate_partial_success_and_error_banners(make_app, db_path):
    incident = seed_incident(db_path, "unknown", fast=False, digest=DIGEST)
    app = make_app()
    with TestClient(app) as client:
        assert client.post("/partials/incidents/99999/reevaluate").status_code == 404

        # No mock registered → LLMMockMiss → HTTP 200 with inline error banner
        response = client.post(f"/partials/incidents/{incident}/reevaluate")
        assert response.status_code == 200
        assert "Re-evaluation failed (LLMMockMiss)" in response.text
        assert "Re-evaluate" in response.text  # still unknown → button stays

        fast = {
            "severity": "medium", "category": "port_scan", "confidence": 0.9,
            "escalate_to_deep": False, "title": "LAN scan", "summary": "scan",
        }
        MockRegistry.register("opnsense-fast", fast)
        response = client.post(f"/partials/incidents/{incident}/reevaluate")
        assert response.status_code == 200
        assert "Fast verdict" in response.text            # row now classified
        assert "Re-evaluate" not in response.text         # button gone
        assert "Re-evaluation failed" not in response.text

        # non-unknown → inline 409 banner, not a hard error
        response = client.post(f"/partials/incidents/{incident}/reevaluate")
        assert response.status_code == 200
        assert "Re-evaluation failed (incident is not unknown)" in response.text

        async def over_budget(_id):
            raise LLMBudgetExceeded("cap reached")

        app.state.ctx.pipeline.reevaluate = over_budget
        response = client.post(f"/partials/incidents/{incident}/reevaluate")
        assert response.status_code == 200
        assert "LLM budget reached" in response.text


def test_unknown_pill_label_and_filters_consistent(make_app, db_path):
    seed_incident(db_path, "unknown", fast=False, digest=DIGEST)
    app = make_app()
    with TestClient(app) as client:
        page = client.get("/incidents", params={"severity": "unknown"}).text
        assert '<option value="unknown" selected>model unavailable</option>' in page

        dash = client.get("/partials/dashboard/incidents").text
        assert 'href="/incidents?severity=unknown"' in dash
        assert ">model unavailable<" in dash
        assert "needs re-evaluation" in dash


# ---- Incidents rework ----

def test_incident_chevrons_and_closed_by_default(make_app, db_path):
    first = seed_incident(db_path, "high", title="first row")
    second = seed_incident(db_path, "medium", title="second row")
    app = make_app()
    with TestClient(app) as client:
        text = client.get("/partials/incidents").text
        # Group header is open by default with chevron first inside <summary>.
        assert 'data-id="sess-earlier"' in text
        assert re.search(
            r'<details open data-id="sess-earlier"[^>]*>\s*<summary[^>]*>\s*<svg class="chevron',
            text,
        )
        # Incident rows are closed by default with chevron first inside <summary>.
        for inc_id in (first, second):
            assert re.search(
                rf'<details data-id="{inc_id}"\s+class="bg-white[^>]*>'
                rf'\s*<summary[^>]*>\s*<svg class="chevron',
                text,
            )
        # Deep-link ?open= opens only the targeted row.
        opened = client.get("/partials/incidents", params={"open": first}).text
        assert f'<details data-id="{first}" open' in opened
        assert f'<details data-id="{second}" open' not in opened


@pytest.mark.parametrize("count,page_size,page,expected_range,expected_total,has_cap_note", [
    (1, 20, 1, "1–1", 1, False),
    (10, 10, 1, "1–10", 10, False),
    (100, 20, 5, "81–100", 100, False),
    (101, 20, 6, "81–100", 100, True),     # clamped from page 6 → page 5
    (250, 50, 2, "51–100", 100, True),
    (250, 100, 99, "1–100", 100, True),    # clamped from page 99 → page 1
])
def test_incident_pagination_maths_and_cap(
    make_app, db_path, count, page_size, page, expected_range, expected_total, has_cap_note
):
    seed_many_incidents(db_path, count)
    app = make_app()
    with TestClient(app) as client:
        text = client.get(
            "/partials/incidents", params={"page": page, "page_size": page_size}
        ).text
        assert f"Showing {expected_range} of {expected_total}" in text
        if has_cap_note:
            assert f"(newest 100 of {count} shown; older incidents remain stored)" in text
        else:
            assert "older incidents remain stored" not in text


def test_incident_pagination_invalid_params_controls_and_poll(make_app, db_path):
    seed_many_incidents(db_path, 45)
    app = make_app()
    with TestClient(app) as client:
        page_html = client.get("/incidents").text
        assert 'id="incident-controls"' in page_html
        assert 'hx-include="#incident-controls"' in page_html
        assert 'hx-trigger="load, every 5s"' in page_html
        assert 'name="page_size"' in page_html
        for opt in ("10", "20", "50", "100"):
            assert f'value="{opt}"' in page_html
        assert '<option value="20" selected>20</option>' in page_html
        assert 'id="incident-page" type="hidden" name="page" value="1"' in page_html
        assert "secwatch_incidents_page_size" in page_html

        # Invalid/out-of-range params never 422 on page or partial; fall back to defaults.
        for bad in (
            {"page": "abc", "page_size": "33"},
            {"page": "0", "page_size": "abc"},
            {"page": "-5", "page_size": "0"},
            {"page": str(10**30), "severity": "nope", "include_benign": "wat", "session": "bad"},
        ):
            assert client.get("/incidents", params=bad).status_code == 200
            partial = client.get("/partials/incidents", params=bad)
            assert partial.status_code == 200
            if bad.get("page") == str(10**30):
                # valid large page clamps to last page (page 3 for 45 rows @ 20/page)
                assert "Showing 41–45 of 45" in partial.text
            else:
                assert "Showing 1–20 of 45" in partial.text

        # Simulated 5 s poll carrying #incident-controls inputs stays on page 2.
        poll = client.get("/partials/incidents", params={"page": 2, "page_size": 10}).text
        assert "Showing 11–20 of 45" in poll
        oob = '<input id="incident-page" type="hidden" name="page" value="2" hx-swap-oob="true">'
        assert oob in poll
        assert 'data-incident-page="5"' in poll


def test_incident_open_deep_link_paging_and_notice(make_app, db_path):
    ids = seed_many_incidents(db_path, 110)
    # Newest first: rank 0 = ids[109]; rank 25 = ids[84] → page 2 with page_size=20.
    target_page2 = ids[84]
    outside_cap = ids[0]  # rank 109 → outside newest 100
    low_id = seed_incident(db_path, "low", title="filtered row", created_at=1_800_000_000.0)
    app = make_app()
    with TestClient(app) as client:
        text = client.get(
            "/partials/incidents", params={"open": target_page2, "page_size": 20}
        ).text
        assert "Showing 21–40 of 100" in text
        assert f'<details data-id="{target_page2}" open' in text
        assert 'value="2" hx-swap-oob="true"' in text

        capped = client.get("/partials/incidents", params={"open": outside_cap}).text
        assert f"Incident #{outside_cap} is not in the current view" in capped

        filtered = client.get(
            "/partials/incidents", params={"open": low_id, "severity": "high"}
        ).text
        assert f"Incident #{low_id} is not in the current view" in filtered

        missing = client.get("/partials/incidents", params={"open": 999999}).text
        assert "Incident #999999 was not found." in missing


def test_confidence_pill_levels_and_no_scroll_or_demo(make_app, db_path):
    seed_incident(db_path, "high", title="conf-hi", confidence=0.92)
    seed_incident(db_path, "medium", title="conf-mid", confidence=0.65)
    seed_incident(db_path, "low", title="conf-lo", confidence=0.35)
    seed_incident(db_path, "unknown", fast=False, title="conf-null", confidence=None)
    app = make_app()
    with TestClient(app) as client:
        page = client.get("/incidents").text
        partial = client.get("/partials/incidents").text
        for html in (page, partial):
            assert "min-w-[" not in html
            assert "overflow-x-auto" not in html
            assert "demo" not in html.lower()
        assert "bg-emerald-100 text-emerald-900 border-emerald-300" in partial
        assert ">92%<" in partial
        assert "bg-amber-100 text-amber-900 border-amber-300" in partial and ">65%<" in partial
        assert "bg-red-100 text-red-900 border-red-300" in partial and ">35%<" in partial
        assert "bg-slate-100 text-slate-600 border-slate-300" in partial and ">—<" in partial


def test_incident_busy_ui_and_survives_fresh_render(make_app, db_path):
    inc_id = seed_incident(db_path, "unknown", fast=False, digest=DIGEST)
    app = make_app()
    with TestClient(app) as client:
        app.state.ctx.incident_busy[inc_id] = "deep"
        try:
            for path in (f"/partials/incidents/{inc_id}", "/partials/incidents"):
                html = client.get(path).text
                assert "analysing…" in html
                assert "animate-spin" in html
                # Spinner shown directly without htmx-indicator hiding it.
                assert 'class="inline-flex items-center gap-1 text-xs text-slate-600"' in html
                # Deep Dive, Re-evaluate, and Dismiss all have disabled attribute while busy.
                disabled_btns = re.findall(r"<button\b[^>]*\sdisabled(?:[\s>])", html)
                assert len(disabled_btns) == 3

            for action in ("deep", "reevaluate"):
                res = client.post(f"/partials/incidents/{inc_id}/{action}")
                assert res.status_code == 200
                assert "analysis already running for this incident" in res.text

            dismiss = client.post(f"/partials/incidents/{inc_id}/dismiss")
            assert dismiss.status_code == 200
            assert "analysis already running for this incident" in dismiss.text
        finally:
            app.state.ctx.incident_busy.pop(inc_id, None)

        after = client.get(f"/partials/incidents/{inc_id}").text
        assert "htmx-indicator" in after


def test_incident_session_grouping_headers_and_counts(make_app, db_path):
    now = time.time()
    s1 = asyncio.run(db.create_session(now - 3600, db_path=db_path))
    asyncio.run(db.close_session(s1, now - 1800, db_path=db_path))
    # Session 1: 3 windows, 2 high + 1 benign
    seed_incident(db_path, "high", title="s1-a", session_id=s1, created_at=now - 200)
    seed_incident(db_path, "high", title="s1-b", session_id=s1, created_at=now - 190)
    seed_incident(db_path, "benign", title="s1-benign", session_id=s1, created_at=now - 180)
    # Legacy row: 1 window, 1 low
    seed_incident(db_path, "low", title="legacy-a", session_id=None, created_at=now - 300)

    app = make_app()
    with TestClient(app) as client:
        # Open running session after startup so lifespan orphan-close doesn't close it.
        s2 = asyncio.run(db.create_session(now - 600, db_path=db_path))
        seed_incident(db_path, "medium", title="s2-a", session_id=s2, created_at=now - 100)

        default_html = client.get("/partials/incidents").text
        assert f'data-id="sess-{s2}"' in default_html
        assert f"Session #{s2}" in default_html
        assert "running" in default_html
        assert "1 window" in default_html and "1 incident (in this view)" in default_html
        assert f"Session #{s1}" not in default_html

        all_html = client.get("/partials/incidents", params={"session": "all"}).text
        assert f'data-id="sess-{s2}"' in all_html
        assert f'data-id="sess-{s1}"' in all_html
        assert 'data-id="sess-earlier"' in all_html
        assert "stopped " in all_html
        assert "3 windows" in all_html and "2 incidents (in this view)" in all_html
        assert "Earlier data" in all_html

        with_benign = client.get(
            "/partials/incidents", params={"session": "all", "include_benign": "true"}
        ).text
        assert "3 incidents (in this view)" in with_benign


def test_incident_dismiss_and_clear_all_partials(make_app, db_path):
    seed_incident(db_path, "high", title="keep-me-first")
    id2 = seed_incident(db_path, "high", title="dismiss-me")
    seed_incident(db_path, "low", title="other-sev")
    app = make_app()
    with TestClient(app) as client:
        detail = client.get(f"/partials/incidents/{id2}").text
        assert "Dismiss" in detail
        assert 'hx-confirm="Delete this incident? It is removed permanently."' in detail
        assert "border-red-300 text-red-700" in detail

        feed = client.get("/partials/incidents").text
        assert "Clear all findings" in feed
        assert 'hx-confirm="Delete 3 findings? This cannot be undone."' in feed

        # Dismiss one row → removed and count updates to 2.
        after_dismiss = client.post(f"/partials/incidents/{id2}/dismiss").text
        assert "dismiss-me" not in after_dismiss
        assert "Showing 1–2 of 2" in after_dismiss
        assert client.post("/partials/incidents/99999/dismiss").status_code == 404

        # Clear with stale expected count → inline 409 notice, nothing deleted.
        stale = client.post("/partials/incidents/clear", params={"expected": 99}).text
        assert "list changed, review again" in stale
        assert "keep-me-first" in stale

        # Clear scoped to severity=high → only id1 deleted, id3 remains.
        cleared_high = client.post(
            "/partials/incidents/clear", params={"severity": "high", "expected": 1}
        ).text
        assert "keep-me-first" not in cleared_high
        assert "Clear all findings" not in cleared_high
        remaining = client.get("/partials/incidents").text
        assert "other-sev" in remaining and "Showing 1–1 of 1" in remaining