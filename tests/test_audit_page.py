"""Audit page UI — rename, Load/Delete history actions, delete
semantics (404, same-origin, baseline-deleted, cache purge, dashboard
fallback, change-button re-evaluation), chevron affordance, mobile stacking."""

import asyncio
import json
import logging
import re
import time
from pathlib import Path

from fastapi.testclient import TestClient

import app.main as main_mod
from app.lemonade import MockRegistry
from app.main import create_app
from app.opnsense import UnreachableError

FIXTURES = Path(__file__).resolve().parent / "fixtures"

REVIEW = {
    "overall_risk": "high", "narrative": "n", "prioritized_fixes": [],
    "additional_risks": [],
}


class _OpnStub:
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


def make_client_app(make_settings, db_path, **kw):
    settings = make_settings(db_path=db_path, **kw)
    app = create_app(settings, start_background=False)
    app.state.ctx.opn = _OpnStub()
    return app


def poll_audit_status(client, *, timeout: float = 5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get("/partials/audit/status")
        assert response.status_code == 200
        if 'id="audit-status"' not in response.text:
            return response
        time.sleep(0.02)
    raise AssertionError("audit did not finish in time")


def run_two_audits(client):
    MockRegistry.register("opnsense-deep", REVIEW)
    assert client.post("/partials/audit/run").status_code == 200
    assert "Audit #" in poll_audit_status(client).text
    assert client.post("/partials/audit/run").status_code == 200
    assert "Audit #" in poll_audit_status(client).text
    audits = client.get("/api/audit").json()
    return audits[1]["id"], audits[0]["id"]  # older (v1), newer (v2)


# ---- rename + description ----

def test_page_title_h1_and_nav(make_settings, db_path):
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        text = client.get("/audit").text
        assert "<title>Audit — SecWatch for OPNsense</title>" in text
        assert re.search(r"<h1[^>]*>Audit</h1>", text)
        assert "Review your OPNsense configuration. A full audit checks every" in text
        assert "a change audit reviews what changed since your last audit" in text
        assert "Auditor" not in text
        assert "Config &amp; rule auditor" not in text
        # dashboard card heading renamed too
        card = client.get("/partials/dashboard/audit").text
        assert ">Audit</h2>" in card


# ---- history: Load / Delete markup ----

def test_history_load_and_delete_markup(make_settings, db_path):
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        id1, id2 = run_two_audits(client)
        history = client.get("/partials/audit/history").text
        assert ">Load</button>" in history and ">View</button>" not in history
        assert f'hx-get="/partials/audit/{id1}"' in history
        assert f'hx-post="/partials/audit/{id1}/delete"' in history
        assert 'hx-confirm="Delete audit #' in history
        assert "hx-include=\"#audit-result input[name='loaded']\"" in history


# ---- delete semantics ----

def test_delete_api_and_404(make_settings, db_path):
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        id1, _id2 = run_two_audits(client)
        response = client.delete(f"/api/audit/{id1}")
        assert response.status_code == 200
        assert response.json() == {"ok": True, "deleted": id1}
        assert client.delete(f"/api/audit/{id1}").status_code == 404
        assert client.get(f"/api/audit/{id1}").status_code == 404


def test_delete_partial_refreshes_history_and_clears_loaded_result(
    make_settings, db_path
):
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        id1, id2 = run_two_audits(client)
        # deleted audit WAS loaded → result panel cleared out-of-band
        response = client.post(f"/partials/audit/{id1}/delete",
                               data={"loaded": str(id1)})
        assert response.status_code == 200
        assert 'id="audit-history"' in response.text
        assert f"/partials/audit/{id1}/delete" not in response.text  # row gone
        assert '<div id="audit-result" hx-swap-oob="true"></div>' in response.text
        # deleted audit NOT loaded → panel untouched
        response = client.post(f"/partials/audit/{id2}/delete",
                               data={"loaded": "999"})
        assert 'id="audit-result" hx-swap-oob' not in response.text
        assert client.post("/partials/audit/99999/delete").status_code == 404


def test_delete_purges_diff_cache_and_marks_baseline_deleted(make_settings, db_path):
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        id1, id2 = run_two_audits(client)
        diff = client.get("/partials/audit/diff", params={"a": id1, "b": id2})
        assert diff.status_code == 200
        cache = app.state.ctx.audit._diff_cache
        assert (id1, id2) in cache
        assert client.post(f"/partials/audit/{id1}/delete").status_code == 200
        assert not any(id1 in key for key in cache)
        # newer audit keeps its stored change text, marked "baseline deleted"
        audit = client.get(f"/api/audit/{id2}").json()
        assert audit["diff_from_id"] == id1 and audit["diff_text"]
        result = client.get(f"/partials/audit/{id2}").text
        assert "baseline deleted" in result
        # compare against the missing id is handled in the UI…
        missing = client.get("/partials/audit/diff", params={"a": id1, "b": id2})
        assert missing.status_code == 200 and "no longer exists" in missing.text
        # …and still 404 on the JSON API
        assert client.get(
            "/api/audit/diff", params={"a": id1, "b": id2}
        ).status_code == 404


def test_dashboard_falls_back_to_latest_remaining(make_settings, db_path):
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        id1, id2 = run_two_audits(client)
        assert client.delete(f"/api/audit/{id2}").status_code == 200
        card = client.get("/partials/dashboard/audit").text
        assert "Never audited" not in card
        assert "Last audited" in card  # falls back to the remaining audit id1
        assert client.delete(f"/api/audit/{id1}").status_code == 200
        card = client.get("/partials/dashboard/audit").text
        assert "Never audited" in card


def test_change_button_reevaluated_after_delete(make_settings, db_path):
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        id1, id2 = run_two_audits(client)
        # delete the newer audit: baseline (id1) still has a flat snapshot
        response = client.post(f"/partials/audit/{id2}/delete")
        assert 'id="audit-run"' in response.text  # OOB run-area refresh
        assert 'disabled title="no baseline' not in response.text
        # delete the last audit: change audit becomes disabled again
        response = client.post(f"/partials/audit/{id1}/delete")
        assert 'disabled title="no baseline: run a full audit first"' in response.text


def test_delete_same_origin_enforced(make_settings, db_path):
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        id1, id2 = run_two_audits(client)
        headers = {"Sec-Fetch-Site": "cross-site"}
        assert client.post(f"/partials/audit/{id1}/delete",
                           headers=headers).status_code == 403
        assert client.delete(f"/api/audit/{id2}",
                             headers=headers).status_code == 403
        # nothing was deleted
        assert len(client.get("/api/audit").json()) == 2


def test_retention_unaffected_by_delete(make_settings, db_path):
    """Deleting does not renumber or touch the other audits."""
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        id1, id2 = run_two_audits(client)
        client.delete(f"/api/audit/{id1}")
        remaining = client.get("/api/audit").json()
        assert [a["id"] for a in remaining] == [id2]
        assert remaining[0]["findings_json"]


# ---- chevron affordance + mobile ----

def test_every_collapsible_has_a_chevron(make_settings, db_path):
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        _id1, id2 = run_two_audits(client)
        for text in (client.get("/audit").text,
                     client.get(f"/partials/audit/{id2}").text):
            summaries = re.findall(r"<summary[^>]*>.*?</summary>", text, re.S)
            assert summaries
            for summary in summaries:
                assert 'class="chevron' in summary, summary[:120]
            assert "cursor-pointer" in text
        page = client.get("/audit").text
        # pure-CSS rotation + visible focus live in base.html
        assert "details[open] > summary .chevron" in page
        assert "summary:focus-visible" in page
        # inline SVG needs no xmlns fetch (strip the favicon data: URI first)
        assert "http://www.w3.org" not in re.sub(r'data:[^"]*', "", page)


def test_mobile_no_forced_horizontal_scroll(make_settings, db_path):
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        _id1, id2 = run_two_audits(client)
        for text in (client.get("/audit").text,
                     client.get(f"/partials/audit/{id2}").text):
            assert "min-w-[24rem]" not in text
            assert "break-all" in text            # long paths wrap
            assert "flex-col sm:flex-row" in text  # rows stack below sm


# ---- background audit task + status polling ----

def test_background_audit_running_page_load_second_start_and_done_resets(
    make_settings, db_path
):
    app = make_client_app(make_settings, db_path)
    ctx = app.state.ctx
    real_run_audit = ctx.audit.run_audit
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def gated_run_audit(xml, firmware=None, label=None, *, mode="full",
                              firmware_note=None, progress=None):
        nonlocal calls
        calls += 1
        if progress is not None:
            progress("Running deterministic checks…")
        started.set()
        await release.wait()
        return await real_run_audit(
            xml, firmware, label=label, mode=mode,
            firmware_note=firmware_note, progress=progress,
        )

    ctx.audit.run_audit = gated_run_audit
    with TestClient(app) as client:
        # idle status is empty
        idle = client.get("/partials/audit/status")
        assert idle.status_code == 200 and idle.text == ""

        start_resp = client.post("/partials/audit/run")
        assert start_resp.status_code == 200
        assert 'id="audit-status"' in start_resp.text
        assert 'hx-get="/partials/audit/status"' in start_resp.text
        assert 'hx-trigger="every 2s"' in start_resp.text
        assert "Running full audit" in start_resp.text
        assert 'disabled title="An audit is already running"' in start_resp.text

        client.portal.call(started.wait)
        first_task = ctx.audit_task

        status_resp = client.get("/partials/audit/status")
        assert status_resp.status_code == 200
        assert 'id="audit-status"' in status_resp.text
        assert "Running deterministic checks…" in status_resp.text
        assert 'disabled title="An audit is already running"' in status_resp.text

        # Page load while running renders the running panel and disabled buttons.
        page = client.get("/audit").text
        assert 'id="audit-status"' in page
        assert 'hx-trigger="every 2s"' in page
        assert "Running deterministic checks…" in page
        assert page.count('disabled title="An audit is already running"') == 2

        # Second start while running returns running panel and spawns no second task.
        second = client.post("/partials/audit/run")
        assert second.status_code == 200
        assert 'id="audit-status"' in second.text
        assert ctx.audit_task is first_task
        assert calls == 1

        # JSON /api/audit returns 409 while a UI-started run is active.
        conflict = client.post("/api/audit", json={})
        assert conflict.status_code == 409
        assert conflict.json()["detail"] == "an audit is already running"

        client.portal.call(release.set)
        done = poll_audit_status(client)
        assert "Audit #" in done.text
        assert 'id="audit-history" hx-swap-oob="true"' in done.text
        assert 'id="audit-run" hx-swap-oob="true"' in done.text
        assert 'disabled title="An audit is already running"' not in done.text

        # Once consumed, status resets to idle and page load no longer shows running.
        assert client.get("/partials/audit/status").text == ""
        after_page = client.get("/audit").text
        assert 'id="audit-status"' not in after_page
        assert 'disabled title="An audit is already running"' not in after_page


def test_background_audit_error_mapping(make_settings, db_path, monkeypatch, caplog):
    # 1) 409 no-baseline on change audit
    app = make_client_app(make_settings, db_path)
    with TestClient(app) as client:
        assert client.post("/partials/audit/run", data={"mode": "change"}).status_code == 200
        err = poll_audit_status(client)
        assert "no baseline: run a full audit first" in err.text
        assert 'id="audit-run" hx-swap-oob="true"' in err.text
        assert client.get("/partials/audit/status").text == ""

    # 2) 502 config download failure (no raw URL/secret in error text)
    class BadOpn:
        async def download_config(self):
            raise UnreachableError("https://fw.secret.internal/api failed")

        async def firmware_check(self):
            return {"status": "none"}

        async def firmware_status(self):
            return {"status": "none"}

        async def aclose(self):
            pass

    live_app = create_app(make_settings(db_path=db_path), start_background=False)
    live_app.state.ctx.opn = BadOpn()
    with TestClient(live_app) as client:
        assert client.post("/partials/audit/run").status_code == 200
        err = poll_audit_status(client)
        assert "Config download failed (UnreachableError)" in err.text
        assert "fw.secret.internal" not in err.text
        assert client.get("/partials/audit/status").text == ""

    # 3) Unexpected exception → class name only, logged
    async def boom(ctx, mode="full"):
        raise RuntimeError("secret-boom-token")

    monkeypatch.setattr(main_mod, "perform_audit", boom)
    crash_app = make_client_app(make_settings, db_path)
    with caplog.at_level(logging.ERROR), TestClient(crash_app) as client:
        assert client.post("/partials/audit/run").status_code == 200
        err = poll_audit_status(client)
        assert "RuntimeError" in err.text
        assert "secret-boom-token" not in err.text
        assert client.get("/partials/audit/status").text == ""
    assert any("RuntimeError" in rec.message and "secret-boom-token" not in rec.message
               for rec in caplog.records)


def test_background_audit_downloading_stage_and_cancellation(make_settings, db_path):
    started = asyncio.Event()
    release = asyncio.Event()

    class GatedOpn:
        async def download_config(self):
            started.set()
            await release.wait()
            return "<opnsense/>"

        async def firmware_check(self):
            return {"status": "none"}

        async def firmware_status(self):
            return {"status": "none"}

        async def aclose(self):
            pass

    app = create_app(make_settings(db_path=db_path), start_background=False)
    ctx = app.state.ctx
    ctx.opn = GatedOpn()

    with TestClient(app) as client:
        assert client.post("/partials/audit/run").status_code == 200
        client.portal.call(started.wait)
        status = client.get("/partials/audit/status")
        assert "Downloading configuration…" in status.text
        assert ctx.audit_run["state"] == "running"

        async def cancel_and_wait():
            task = ctx.audit_task
            assert task is not None
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

        client.portal.call(cancel_and_wait)
        assert ctx.audit_run["state"] == "idle"
        assert ctx.audit_task is None
        assert client.get("/partials/audit/status").text == ""
        page = client.get("/audit").text
        assert 'id="audit-status"' not in page
        assert 'disabled title="An audit is already running"' not in page

    # Lifespan shutdown while running also cancels cleanly and resets state.
    app2 = create_app(make_settings(db_path=db_path), start_background=False)
    started2 = asyncio.Event()

    class NeverFinishOpn(GatedOpn):
        async def download_config(self):
            started2.set()
            await asyncio.Event().wait()
            return "<opnsense/>"

    app2.state.ctx.opn = NeverFinishOpn()
    with TestClient(app2) as client:
        assert client.post("/partials/audit/run").status_code == 200
        client.portal.call(started2.wait)
    assert app2.state.ctx.audit_run["state"] == "idle"
    assert app2.state.ctx.audit_task is None