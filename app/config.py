"""Environment-driven settings (ARCHITECTURE §3).

All knobs come from env vars (optionally a `.env` file). Secrets are held as
``SecretStr`` and must never be logged or returned by :meth:`Settings.public_dict`.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# Fields masked by public_dict() as {"set": bool} — never expose values.
SECRET_FIELDS = frozenset(
    {
        "lemonade_api_key",
        "opnsense_api_key",
        "opnsense_api_secret",
        "discord_webhook_url",
    }
)

# Tuning constants and test hooks; still overridable by environment variable
# but unsupported and undocumented (omitted from public_dict() and docs).
INTERNAL_SETTINGS: frozenset[str] = frozenset(
    {
        "llm_mode",
        "fast_max_tokens",
        "deep_max_tokens",
        "audit_max_tokens",
        "firmware_check_timeout_sec",
        "hosts_max",
        "host_baseline_min_windows",
        "host_ephemeral_port_floor",
        "host_fanout_sigma",
        "host_fanout_std_floor",
        "host_profile_max_ports",
        "fw_log_fetch_limit",
        "context_refresh_sec",
        "ingest_backlog",
        "auth_ports_web",
        "wan_noise_spike_x",
        "benign_reeval_sec",
        "egress_min_conns",
        "anomaly_sigma",
        "sigma_floor",
        "delta_floor",
        "anomaly_min_actor_share",
        "anomaly_min_actor_blocks",
        "baseline_windows",
        "baseline_cold_start",
        "max_candidates",
        "top_flows",
        "retention_quiet_windows_days",
        "retention_windows_days",
        "retention_llm_usage_days",
        "db_path",
    }
)

# Inclusive bounds for user-facing numeric settings (validated in get_settings()).
SETTING_RANGES: dict[str, tuple[int, int]] = {
    "llm_max_calls_per_hour": (1, 100_000),
    "llm_daily_token_budget": (1, 10_000_000_000),
    "deep_timeout_sec": (10, 3600),
    "poll_sec": (1, 300),
    "window_sec": (10, 3600),
    "sample_interval_sec": (30, 86400),
    "sample_duration_sec": (10, 3600),
    "attach_raw_lines": (0, 20),
    "audit_section_max_entries": (10, 1000),
    "port_scan_min_ports": (2, 1000),
    "host_sweep_min_ips": (2, 1000),
    "auth_burst_min": (1, 10000),
    "outbound_lan_block_min": (1, 10000),
    "incident_dedup_sec": (0, 86400),
    "host_learning_hours": (0, 720),
    "host_new_port_min": (1, 100),
    "host_fanout_min_ips": (1, 1000),
    "discord_cooldown_sec": (0, 86400),
    "retention_incidents_days": (0, 3650),
    "retention_hosts_days": (0, 3650),
    "keep_audits": (0, 1000),
}

_CONDENSE_MODES = ("window", "sample")
_DISCORD_SEVERITIES = ("benign", "low", "medium", "high", "critical")
_LOG_LEVELS = ("debug", "info", "warning", "error")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Lemonade (all LLM traffic goes here — never to a cloud provider directly)
    lemonade_base_url: str = "http://localhost:13305/api/v1"
    lemonade_api_key: SecretStr = SecretStr("")
    fast_model: str = "opnsense-fast"
    deep_model: str = "opnsense-deep"
    llm_mode: Literal["live", "mock"] = "live"
    llm_max_calls_per_hour: int = 60
    llm_daily_token_budget: int = 1_000_000_000
    # Live finding: GLM burns thousands of tokens on hidden reasoning;
    # a small max_tokens makes lemond return content=null → HTTP 500.
    fast_max_tokens: int = 1500
    deep_max_tokens: int = 6000
    audit_max_tokens: int = 8000
    # Settings sent per config section to the section review model.
    audit_section_max_entries: int = 120
    # Live finding (§0): reasoning_effort passes through Lemonade to the model backend and
    # cuts hidden reasoning ~28×. Empty string = omit the parameter.
    fast_reasoning_effort: str = "low"
    deep_reasoning_effort: str = "low"
    deep_timeout_sec: int = 180

    # OPNsense (stock REST API, strictly read-only)
    opnsense_base_url: str = "https://192.168.1.1"
    opnsense_api_key: SecretStr = SecretStr("")
    opnsense_api_secret: SecretStr = SecretStr("")
    opnsense_verify_ssl: bool = False
    # How long an audit waits for the live firmware update CHECK
    # (metadata refresh only); on timeout it uses the cached status.
    firmware_check_timeout_sec: int = 60

    # Notifications
    discord_webhook_url: SecretStr = SecretStr("")
    discord_min_severity: str = "high"
    discord_cooldown_sec: int = 900
    new_device_alerts: bool = True

    # Host inventory
    host_tracking: bool = True
    host_learning_hours: int = 24
    hosts_max: int = 2000

    # Per-host behaviour profile: new_dest_port / host_fanout
    host_baseline_min_windows: int = 10
    host_new_port_min: int = 3
    host_ephemeral_port_floor: int = 49152
    host_fanout_sigma: float = 3.0
    host_fanout_std_floor: float = 2.0
    host_fanout_min_ips: int = 20
    host_profile_max_ports: int = 200
    host_alerts_discord: bool = True

    # OPNsense polling (limit=100 verified ~0% chunked-encoding failures, §0)
    fw_log_fetch_limit: int = 100
    poll_sec: int = 10
    context_refresh_sec: int = 300
    # §14 "start from now": the first firewall-log fetch only primes the digest
    # cursor; historical entries are discarded (also at each sample start).
    ingest_backlog: bool = False
    # Manual sessions: the monitor only starts at boot when AUTOSTART=true;
    # otherwise the operator presses "Start monitoring" on the dashboard.
    autostart: bool = False

    # Condensation / detection
    condense_mode: Literal["window", "sample"] = "window"
    window_sec: int = 60
    sample_interval_sec: int = 300
    sample_duration_sec: int = 60
    always_evaluate: bool = False
    auth_ports_remote: str = "22,23,21,3389"
    auth_ports_web: str = "80,443"
    wan_noise_spike_x: float = 5
    benign_reeval_sec: int = 1800
    incident_dedup_sec: int = 600
    attach_raw_lines: int = 5

    # Stage 1 gatekeeper thresholds (ARCHITECTURE §4)
    port_scan_min_ports: int = 15
    host_sweep_min_ips: int = 10
    auth_burst_min: int = 20
    outbound_lan_block_min: int = 10
    egress_risky_ports: str = (
        "23,135,137,138,139,445,1433,3306,3389,4444,5432,5900,6667,31337"
    )
    egress_min_conns: int = 3
    egress_dns_check: bool = False
    anomaly_sigma: float = 3.0
    sigma_floor: float = 5.0
    delta_floor: int = 30
    # §15 anomaly fan-out guard: the flag attaches only to actors with a
    # meaningful share of the window's blocks, never to UNKNOWN-zone sources.
    anomaly_min_actor_share: float = 0.3
    anomaly_min_actor_blocks: int = 5
    baseline_windows: int = 30
    baseline_cold_start: int = 10
    max_candidates: int = 3
    top_flows: int = 25
    attach_raw_always: bool = False

    # Browser boundary (§14): extra hostnames accepted besides IP literals,
    # localhost and host.docker.internal (comma-separated, no scheme/port).
    allowed_hosts: str = ""

    # Bounded storage (§14). Days; 0 or negative disables that rule.
    retention_quiet_windows_days: int = 1
    retention_windows_days: int = 7
    retention_llm_usage_days: int = 30
    retention_incidents_days: int = 90
    retention_hosts_days: int = 90
    keep_audits: int = 50

    # Observability (§14): info = one line per window/incident/audit; debug also
    # logs per-LLM-call summaries and the UI-poll access lines.
    log_level: str = "info"

    # Misc
    db_path: str = "data/app.db"

    def public_dict(self) -> dict:
        """Settings safe for the UI: skips internal fields and masks secrets."""
        out: dict = {}
        for name in type(self).model_fields:
            if name in INTERNAL_SETTINGS:
                continue
            value = getattr(self, name)
            if name in SECRET_FIELDS:
                out[name] = {"set": bool(value.get_secret_value())}
            else:
                out[name] = value
        return out


def _valid_port_list(spec: str, *, allow_empty: bool) -> bool:
    if not spec.strip():
        return allow_empty
    for raw in spec.split(","):
        token = raw.strip()
        if not re.fullmatch(r"[0-9]+", token):
            return False
        if not (1 <= int(token) <= 65535):
            return False
    return True


def validate_settings(settings: Settings) -> None:
    """Validate user-facing settings; raises ValueError listing all offenders."""
    errors: list[str] = []

    for name, (lo, hi) in SETTING_RANGES.items():
        val = getattr(settings, name)
        if isinstance(val, bool) or not (lo <= val <= hi):
            errors.append(f"{name.upper()}={val} (must be {lo}-{hi})")

    if settings.condense_mode not in _CONDENSE_MODES:
        errors.append(
            f"CONDENSE_MODE={settings.condense_mode!r} (must be window or sample)"
        )
    if settings.discord_min_severity not in _DISCORD_SEVERITIES:
        errors.append(
            f"DISCORD_MIN_SEVERITY={settings.discord_min_severity!r}"
            " (must be benign, low, medium, high, or critical)"
        )
    if settings.log_level.strip().lower() not in _LOG_LEVELS:
        errors.append(
            f"LOG_LEVEL={settings.log_level!r} (must be debug, info, warning, or error)"
        )

    if not _valid_port_list(settings.auth_ports_remote, allow_empty=False):
        errors.append(
            f"AUTH_PORTS_REMOTE={settings.auth_ports_remote!r}"
            " (must be comma-separated ports 1-65535)"
        )
    if not _valid_port_list(settings.egress_risky_ports, allow_empty=True):
        errors.append(
            f"EGRESS_RISKY_PORTS={settings.egress_risky_ports!r}"
            " (must be empty or comma-separated ports 1-65535)"
        )

    if not settings.lemonade_base_url.startswith(("http://", "https://")):
        errors.append(
            f"LEMONADE_BASE_URL={settings.lemonade_base_url!r}"
            " (must start with http:// or https://)"
        )
    if not settings.opnsense_base_url.startswith(("http://", "https://")):
        errors.append(
            f"OPNSENSE_BASE_URL={settings.opnsense_base_url!r}"
            " (must start with http:// or https://)"
        )

    webhook = settings.discord_webhook_url.get_secret_value()
    if webhook and not webhook.startswith("https://"):
        errors.append("DISCORD_WEBHOOK_URL (must start with https://)")

    if not settings.fast_model.strip():
        errors.append("FAST_MODEL (must be non-empty)")
    if not settings.deep_model.strip():
        errors.append("DEEP_MODEL (must be non-empty)")

    if errors:
        raise ValueError("Invalid settings: " + "; ".join(errors))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    validate_settings(settings)
    return settings