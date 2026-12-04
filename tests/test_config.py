"""Settings defaults, env overrides, caching, secret masking."""

import pytest
from pydantic import ValidationError

from app.config import SECRET_FIELDS, Settings, get_settings


@pytest.fixture
def clean_env(monkeypatch):
    """Remove every settings env var so defaults are observable."""
    for name in Settings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)
    monkeypatch.setattr(Settings, "model_config", {**Settings.model_config, "env_file": None})
    get_settings.cache_clear()


def test_defaults(clean_env):
    s = Settings()
    assert s.lemonade_base_url == "http://localhost:13305/api/v1"
    assert s.fast_model == "opnsense-fast"
    assert s.deep_model == "opnsense-deep"
    assert s.llm_mode == "live"  # default is live everywhere except tests
    assert s.llm_max_calls_per_hour == 60
    assert s.llm_daily_token_budget == 1_000_000_000
    assert s.discord_min_severity == "high"
    assert s.discord_cooldown_sec == 900
    assert s.condense_mode == "window"
    assert s.window_sec == 60
    assert s.sample_interval_sec == 300
    assert s.sample_duration_sec == 60
    assert s.always_evaluate is False
    assert s.auth_ports_remote == "22,23,21,3389"
    assert s.auth_ports_web == "80,443"
    assert s.egress_risky_ports == (
        "23,135,137,138,139,445,1433,3306,3389,4444,5432,5900,6667,31337"
    )
    assert s.egress_min_conns == 3
    assert s.egress_dns_check is False
    assert s.wan_noise_spike_x == 5
    assert s.benign_reeval_sec == 1800
    assert s.attach_raw_lines == 5
    assert s.db_path == "data/app.db"


def test_every_architecture_env_var_present():
    expected = {
        "lemonade_base_url", "lemonade_api_key", "fast_model", "deep_model",
        "llm_mode", "llm_max_calls_per_hour", "llm_daily_token_budget",
        "opnsense_base_url", "opnsense_api_key", "opnsense_api_secret",
        "opnsense_verify_ssl", "discord_webhook_url", "discord_min_severity",
        "discord_cooldown_sec", "condense_mode", "window_sec",
        "sample_interval_sec", "sample_duration_sec", "always_evaluate",
        "auth_ports_remote", "auth_ports_web", "wan_noise_spike_x",
        "benign_reeval_sec", "attach_raw_lines",
        "db_path",
    }
    assert expected <= set(Settings.model_fields)


def test_env_overrides(monkeypatch, clean_env):
    monkeypatch.setenv("LLM_MODE", "mock")
    monkeypatch.setenv("WINDOW_SEC", "120")
    monkeypatch.setenv("ALWAYS_EVALUATE", "true")
    monkeypatch.setenv("OPNSENSE_VERIFY_SSL", "true")
    monkeypatch.setenv("LEMONADE_API_KEY", "sk-secret-value")
    s = Settings()
    assert s.llm_mode == "mock"
    assert s.window_sec == 120
    assert s.always_evaluate is True
    assert s.opnsense_verify_ssl is True
    assert s.lemonade_api_key.get_secret_value() == "sk-secret-value"


def test_empty_env_overrides_reasoning_effort(monkeypatch, clean_env):
    monkeypatch.setenv("FAST_REASONING_EFFORT", "")
    monkeypatch.setenv("DEEP_REASONING_EFFORT", "")
    s = Settings()
    assert s.fast_reasoning_effort == ""
    assert s.deep_reasoning_effort == ""


def test_llm_mode_rejects_cache(monkeypatch, clean_env):
    monkeypatch.setenv("LLM_MODE", "cache")
    with pytest.raises(ValidationError, match="live.*mock"):
        Settings()


def test_get_settings_cached(clean_env):
    assert get_settings() is get_settings()
    first = get_settings()
    get_settings.cache_clear()
    assert get_settings() is not first


def test_public_dict_masks_secrets(make_settings):
    s = make_settings(
        lemonade_api_key="sk-lemonade",
        opnsense_api_key="opn-key",
        opnsense_api_secret="opn-secret",
        discord_webhook_url="https://discord.example/hook/token",
    )
    public = s.public_dict()
    for name in SECRET_FIELDS:
        assert public[name] == {"set": True}
    blob = repr(public)
    for secret in ("sk-lemonade", "opn-key", "opn-secret", "hook/token"):
        assert secret not in blob
    assert public["window_sec"] == 60
    assert "llm_mode" not in public
    assert "egress_min_conns" not in public
    assert public["egress_dns_check"] is False
    assert "445" in public["egress_risky_ports"]


def test_public_dict_unset_secrets(make_settings):
    public = make_settings().public_dict()
    assert public["lemonade_api_key"] == {"set": False}
    assert public["discord_webhook_url"] == {"set": False}