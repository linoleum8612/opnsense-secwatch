"""Sync tests for user-facing settings validation and INTERNAL_SETTINGS boundaries."""

import os
import subprocess
import sys

import pytest

from app.config import (
    INTERNAL_SETTINGS,
    SECRET_FIELDS,
    SETTING_RANGES,
    Settings,
    get_settings,
    validate_settings,
)
from app.main import RuntimeSettings, create_app


@pytest.fixture
def isolated_env(monkeypatch):
    """Clear settings env overrides and cache before and after the test."""
    for name in Settings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)
    monkeypatch.setenv("LLM_MODE", "mock")
    monkeypatch.setattr(Settings, "model_config", {**Settings.model_config, "env_file": None})
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_defaults_pass_validation(isolated_env):
    validate_settings(Settings())


def test_internal_and_range_sets_partition():
    assert len(INTERNAL_SETTINGS) == 31
    assert set(SETTING_RANGES) <= set(Settings.model_fields)
    assert not (set(SETTING_RANGES) & INTERNAL_SETTINGS)
    assert SECRET_FIELDS.isdisjoint(INTERNAL_SETTINGS)
    assert len(set(Settings.model_fields) - INTERNAL_SETTINGS) == 45


def test_setting_ranges_match_runtime_settings_bounds():
    runtime_bounded = (
        "window_sec",
        "sample_interval_sec",
        "sample_duration_sec",
        "attach_raw_lines",
        "host_learning_hours",
    )
    for name in runtime_bounded:
        meta = RuntimeSettings.model_fields[name].metadata
        ge = next(m.ge for m in meta if hasattr(m, "ge"))
        le = next(m.le for m in meta if hasattr(m, "le"))
        assert SETTING_RANGES[name] == (ge, le), name


@pytest.mark.parametrize("field,bounds", list(SETTING_RANGES.items()))
def test_range_boundaries(field, bounds):
    lo, hi = bounds
    validate_settings(Settings(**{field: lo}))
    validate_settings(Settings(**{field: hi}))

    with pytest.raises(ValueError, match=field.upper()):
        validate_settings(Settings(**{field: lo - 1}))
    with pytest.raises(ValueError, match=field.upper()):
        validate_settings(Settings(**{field: hi + 1}))


def test_multiple_offenders_listed_in_one_message():
    bad = Settings(
        window_sec=5,
        poll_sec=0,
        fast_model="",
        discord_min_severity="loud",
        lemonade_base_url="ftp://localhost:13305",
    )
    with pytest.raises(ValueError) as exc_info:
        validate_settings(bad)
    msg = str(exc_info.value)
    assert msg.startswith("Invalid settings: ")
    for token in (
        "WINDOW_SEC=5 (must be 10-3600)",
        "POLL_SEC=0 (must be 1-300)",
        "FAST_MODEL",
        "DISCORD_MIN_SEVERITY",
        "LEMONADE_BASE_URL",
    ):
        assert token in msg


@pytest.mark.parametrize("mode", ["window", "sample"])
def test_condense_mode_valid(mode):
    validate_settings(Settings(condense_mode=mode))


def test_condense_mode_invalid():
    s = Settings()
    s.condense_mode = "burst"  # type: ignore[assignment]
    with pytest.raises(ValueError, match="CONDENSE_MODE"):
        validate_settings(s)


@pytest.mark.parametrize("sev", ["benign", "low", "medium", "high", "critical"])
def test_discord_min_severity_valid(sev):
    validate_settings(Settings(discord_min_severity=sev))


@pytest.mark.parametrize("sev", ["", "loud", "HIGH", "info"])
def test_discord_min_severity_invalid(sev):
    with pytest.raises(ValueError, match="DISCORD_MIN_SEVERITY"):
        validate_settings(Settings(discord_min_severity=sev))


@pytest.mark.parametrize("level", ["debug", "info", "warning", "error", "INFO", " debug "])
def test_log_level_valid(level):
    validate_settings(Settings(log_level=level))


@pytest.mark.parametrize("level", ["", "loud", "warn", "critical", "trace"])
def test_log_level_invalid(level):
    with pytest.raises(ValueError, match="LOG_LEVEL"):
        validate_settings(Settings(log_level=level))


@pytest.mark.parametrize("spec", ["22", "22, 80, 443", "1,65535"])
def test_auth_ports_remote_valid(spec):
    validate_settings(Settings(auth_ports_remote=spec))


@pytest.mark.parametrize("spec", ["", "   ", "0", "65536", "-1", "22,abc", "22,,443", ","])
def test_auth_ports_remote_invalid(spec):
    with pytest.raises(ValueError, match="AUTH_PORTS_REMOTE"):
        validate_settings(Settings(auth_ports_remote=spec))


@pytest.mark.parametrize("spec", ["", "   ", "445", "22, 445, 3389", "1,65535"])
def test_egress_risky_ports_valid(spec):
    validate_settings(Settings(egress_risky_ports=spec))


@pytest.mark.parametrize("spec", ["0", "65536", "-5", "445,nope", "445,,53", ","])
def test_egress_risky_ports_invalid(spec):
    with pytest.raises(ValueError, match="EGRESS_RISKY_PORTS"):
        validate_settings(Settings(egress_risky_ports=spec))


@pytest.mark.parametrize("field", ["lemonade_base_url", "opnsense_base_url"])
def test_base_urls_require_http_or_https(field):
    validate_settings(Settings(**{field: "http://example.local:8080"}))
    validate_settings(Settings(**{field: "https://example.local/api/v1"}))
    for bad in ("", "192.168.1.1", "ftp://example.local", " https://example.local"):
        with pytest.raises(ValueError, match=field.upper()):
            validate_settings(Settings(**{field: bad}))


@pytest.mark.parametrize("field", ["fast_model", "deep_model"])
def test_models_must_be_non_empty(field):
    for bad in ("", "   "):
        with pytest.raises(ValueError, match=field.upper()):
            validate_settings(Settings(**{field: bad}))


def test_webhook_url_validation_never_leaks_secret():
    validate_settings(Settings(discord_webhook_url=""))
    validate_settings(Settings(discord_webhook_url="https://discord.example/api/webhooks/1/ok"))

    secret = "http://discord.example/api/webhooks/42/SUPER-SECRET-TOKEN"
    with pytest.raises(ValueError) as exc_info:
        validate_settings(Settings(discord_webhook_url=secret))
    msg = str(exc_info.value)
    assert "DISCORD_WEBHOOK_URL (must start with https://)" in msg
    assert "SUPER-SECRET-TOKEN" not in msg
    assert "discord.example" not in msg


def test_get_settings_validates_env_and_ignores_internal(monkeypatch, isolated_env):
    monkeypatch.setenv("EGRESS_MIN_CONNS", "0")
    monkeypatch.setenv("SIGMA_FLOOR", "0")
    monkeypatch.setenv("HOSTS_MAX", "1")
    get_settings.cache_clear()
    assert get_settings().egress_min_conns == 0

    monkeypatch.setenv("WINDOW_SEC", "5")
    get_settings.cache_clear()
    with pytest.raises(ValueError, match=r"Invalid settings: WINDOW_SEC=5 \(must be 10-3600\)"):
        get_settings()


def test_settings_init_and_create_app_allow_out_of_range_values(tmp_path):
    s = Settings(
        window_sec=1,
        poll_sec=0,
        llm_daily_token_budget=10,
        db_path=str(tmp_path / "test.db"),
    )
    app = create_app(s, start_background=False)
    assert app.state.ctx.settings.window_sec == 1
    assert app.state.ctx.settings.poll_sec == 0
    assert app.state.ctx.settings.llm_daily_token_budget == 10


def test_main_startup_fails_with_clear_line_on_invalid_env(tmp_path):
    env = {
        **os.environ,
        "LLM_MODE": "mock",
        "WINDOW_SEC": "5",
        "DB_PATH": str(tmp_path / "startup.db"),
    }
    result = subprocess.run(
        [sys.executable, "-c", "import app.main"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1
    assert result.stderr.strip() == "Invalid settings: WINDOW_SEC=5 (must be 10-3600)"
    assert "Traceback" not in result.stderr
