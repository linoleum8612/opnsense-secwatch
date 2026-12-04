"""Onboarding/empty states and accessibility.

Offline: TestClient + temp DB (no OPNsense, no LLM spend).
"""

import re
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.condenser import RollingBaseline
from app.main import create_app


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(**settings_kw):
        return create_app(make_settings(db_path=db_path, **settings_kw),
                          start_background=False)

    return _make


class _FakeTask:
    """Looks like a live asyncio task to monitor_status()/stop_monitor()
    without owning a loop (the TestClient runs its own)."""

    def done(self):
        return False

    def cancel(self):
        return True

    def __await__(self):
        return iter(())


def running_monitor(ctx, *, processed=7, samples=3, cold_start=10, age=12):
    """A monitor that looks alive without starting any background task."""
    baseline = RollingBaseline(30, cold_start)
    for _ in range(samples):
        baseline.update(5)
    ctx.monitor = SimpleNamespace(
        windows_processed=processed, last_window_at=time.time() - age,
        baseline=baseline, stop=lambda: None,
    )
    ctx.monitor_task = _FakeTask()
    ctx.disabled_reason = None


# ---- live empty states ----

def test_live_running_and_learning_is_not_a_bare_no_incidents_line(make_app):
    app = make_app()
    running_monitor(app.state.ctx, processed=7, samples=3)
    with TestClient(app) as client:
        text = client.get("/partials/incidents").text
        assert "Monitoring is running" in text
        assert "all quiet" in text
        assert "7 windows evaluated" in text
        assert "last window 12s ago" in text
        assert "Learning baseline:" in text
        assert "3/10" in text
        assert "(benign hidden)" in text


def test_live_warm_baseline_drops_the_learning_line(make_app):
    app = make_app()
    running_monitor(app.state.ctx, processed=42, samples=10)
    with TestClient(app) as client:
        text = client.get("/partials/incidents").text
        assert "Monitoring is running" in text
        assert "42 windows evaluated" in text
        assert "Learning baseline" not in text


def test_live_disabled_points_at_the_connection_check(make_app):
    app = make_app(opnsense_api_key="", opnsense_api_secret="")
    with TestClient(app) as client:
        text = client.get("/partials/incidents").text
        assert "Nothing is being monitored yet" in text
        assert "not configured" in text
        assert 'href="/settings#connection-check"' in text
        assert "Connection check" in text
        assert "Monitoring is running" not in text


def test_live_last_error_class_is_prominent(make_app):
    app = make_app()
    ctx = app.state.ctx
    ctx.disabled_reason = None
    ctx.last_error_class = "AuthError"
    with TestClient(app) as client:
        text = client.get("/partials/incidents").text
        assert "AuthError" in text
        assert 'href="/settings#connection-check"' in text


@pytest.mark.parametrize("params,expected", [
    ({"severity": "high"}, "with severity high"),
    ({"include_benign": "true"}, "(benign hidden)"),
])
def test_filter_wording_survives_the_empty_state(make_app, params, expected):
    app = make_app()
    running_monitor(app.state.ctx)
    with TestClient(app) as client:
        text = client.get("/partials/incidents", params=params).text
        assert "No incidents" in text
        if params.get("include_benign"):
            assert "(benign hidden)" not in text  # benign are shown now
        else:
            assert expected in text
        assert "Monitoring is running" in text


def test_no_empty_state_when_incidents_exist(make_app, db_path):
    from tests.test_ui import seed_incident

    seed_incident(db_path)
    app = make_app()
    with TestClient(app) as client:
        text = client.get("/partials/incidents").text
        assert "Nothing is being monitored yet" not in text
        assert "Monitoring is running" not in text
        assert "data-id=" in text


# ---- auditor onboarding ----

def test_auditor_live_empty_hint(make_app):
    app = make_app()
    with TestClient(app) as client:
        text = client.get("/audit").text
        assert "Run your first audit" in text
        assert "read-only" in text and "scrubs secrets" in text
        assert "manual fix steps" in text


def test_healthz_exposes_baseline_progress(make_app):
    app = make_app()
    running_monitor(app.state.ctx, samples=4, cold_start=10)
    with TestClient(app) as client:
        monitor = client.get("/healthz").json()["monitor"]
        assert monitor["baseline_windows"] == 4
        assert monitor["baseline_cold_start"] == 10
        assert monitor["baseline_ready"] is False
        for _ in range(6):
            app.state.ctx.monitor.baseline.update(1)
        monitor = client.get("/healthz").json()["monitor"]
        assert monitor["baseline_windows"] == 10
        assert monitor["baseline_ready"] is True


def test_healthz_baseline_defaults_without_a_monitor(make_app):
    app = make_app()
    with TestClient(app) as client:
        monitor = client.get("/healthz").json()["monitor"]
        assert monitor["baseline_windows"] == 0
        assert monitor["baseline_ready"] is False


# ---- accessibility / responsive ----

def test_live_regions_and_focus_styles(make_app):
    app = make_app()
    with TestClient(app) as client:
        for path in ("/", "/audit", "/settings"):
            text = client.get(path).text
            assert '<div id="budget-banner" aria-live="polite">' in text
            assert 'id="toasts" aria-live="polite"' in text
            assert ":focus-visible" in text
            assert "summary:focus-visible" in text
            assert 'name="viewport"' in text
        status = client.get("/partials/status").text
        assert 'id="budget-banner" hx-swap-oob="true" aria-live="polite"' in status


def test_toasts_are_announced(make_app):
    app = make_app()
    with TestClient(app) as client:
        text = client.post("/partials/discord-test").text
        assert 'class="toast' in text
        shell = client.get("/settings").text
        assert re.search(r'id="toasts"[^>]*aria-live="polite"', shell)


def test_buttons_keep_text_labels(make_app):
    """No icon-only controls: every <button> in the rendered pages has text."""
    app = make_app()
    with TestClient(app) as client:
        for path in ("/", "/audit", "/settings", "/partials/incidents"):
            text = client.get(path).text
            for button in re.findall(r"<button\b[^>]*>(.*?)</button>", text, re.S):
                label = re.sub(r"<[^>]+>", "", button).strip()
                assert label, (path, button)


def test_tables_and_forms_are_narrow_viewport_safe(make_app, load_fixture):
    app = make_app()

    async def fake_telemetry():
        return {
            "system_info": load_fixture("lemonade_system-info.json"),
            "models": [], "aliases": {},
            "stats": load_fixture("lemonade_stats.json"),
            "health": load_fixture("lemonade_health.json"),
            "reachable": True, "errors": {},
        }

    app.state.ctx.lem.telemetry = fake_telemetry
    with TestClient(app) as client:
        telemetry = client.get("/partials/telemetry").text
        # Every table sits inside a horizontal-scroll wrapper.
        assert telemetry.count("overflow-x-auto") >= telemetry.count("<table")
        settings_page = client.get("/settings").text
        assert 'class="grid sm:grid-cols-2 gap-3 text-sm"' in settings_page  # stacks
        assert "max-w-[calc(100vw-2rem)]" in settings_page  # toasts never overflow
        diagnostics = client.get("/partials/diagnostics").text
        # §15: the Connection-check table STACKS below sm instead of scrolling —
        # label + status on the first line, detail/hint full-width beneath.
        assert "block sm:table" in diagnostics
        assert "flex flex-wrap sm:table-row" in diagnostics
        assert "w-full sm:w-auto" in diagnostics
