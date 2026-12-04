"""Operator connection diagnostics (read-only, self-service).

``run_diagnostics(ctx)`` answers "is my lab wired up?" without a single LLM
call, without a single write to OPNsense, and without ever raising. Every
check is bounded by :data:`CHECK_TIMEOUT_SEC`; failures are plain sentences
(exception class names go to the log only, §15). No secret, credential,
endpoint URL or ``config.xml`` body ever reaches ``detail``/``hint`` —
exception text is never copied there, and
:func:`_sanitize` scrubs configured secrets/URLs as a second line of defence.

``run_llm_smoke(ctx)`` is the ONLY part that spends tokens; it is opt-in
(separate route + confirm step in the UI) and skipped outside ``LLM_MODE=live``.

:data:`OPNSENSE_PRIVILEGES` is the single source of truth for the read-only
privilege list in ``docs/SETUP.md §1`` — ``tests/test_docs.py`` asserts the two
never drift.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from typing import Literal

from pydantic import BaseModel

from app import db
from app.lemonade import LLMBudgetExceeded
from app.opnsense import AuthError, UnreachableError

logger = logging.getLogger(__name__)

CHECK_TIMEOUT_SEC = 5.0
SMOKE_TIMEOUT_SEC = 60.0  # opt-in: reasoning models need more than a probe budget
SMOKE_MAX_TOKENS = 512
SETUP_REF = " — see docs/SETUP.md §1"
DETAIL_MAX = 300
MIN_REDACT_LEN = 8  # below this a value is not credential-shaped (see _sensitive_values)

Status = Literal["ok", "warn", "fail", "skipped"]

# Privilege id → UI label, in the order docs/SETUP.md §1 lists them.
OPNSENSE_PRIVILEGES: dict[str, str] = {
    "page-diagnostics-arptable": "Diagnostics: ARP Table",
    "page-diagnostics-configurationhistory": "Diagnostics: Configuration History",
    "page-diagnostics-backup-restore": "Diagnostics: Backup/Restore",
    "page-diagnostics-logs-firewall-general": "Diagnostics: Logs: Firewall General",
    "page-diagnostics-logs-firewall-dynamic": "Diagnostics: Logs: Firewall Live View",
    "page-diagnostics-logs-firewall-plain": "Diagnostics: Logs: Firewall Plain View",
    "page-diagnostics-logs-firewall-summary": "Diagnostics: Logs: Firewall Summary",
    "page-diagnostics-logs-system": "Diagnostics: Logs: System",
    "page-status-interfaces": "Status: Interfaces",
    "page-system-firmware-manualupdate": "System: Firmware",
}

# Endpoint the app really uses → the privilege that unlocks it. The firewall
# log is served by several views, hence the wildcard (all of them are listed
# in OPNSENSE_PRIVILEGES above).
ENDPOINT_PRIVILEGES: dict[str, str] = {
    "arp": "page-diagnostics-arptable",
    "interfaces": "page-status-interfaces",
    "firewall_log": "page-diagnostics-logs-firewall-*",
    "firmware": "page-system-firmware-manualupdate",
    "config_download": "page-diagnostics-backup-restore",
}
FIREWALL_LOG_LABEL = "Diagnostics: Logs: Firewall"

LEMONADE_HINT = "check LEMONADE_BASE_URL / that lemond is running"
# §15: a 401 PROVES the server answered — report a key problem, not "unreachable".
LEMONADE_KEY_DETAIL = "API key missing or rejected (HTTP 401)"
LEMONADE_KEY_HINT = (
    "set LEMONADE_API_KEY to the key configured on the Lemonade server;"
    " see docs/SETUP.md §2"
)
LEMONADE_KEY_SKIP_DETAIL = "skipped — API key rejected (see the Lemonade API key check)"
OPN_AUTH_DETAIL = "API key/secret rejected"
OPN_AUTH_SKIP_DETAIL = "skipped — authentication failed (see the first OPNsense check)"
ALIAS_HINT = "create the aliases with lemonade alias add or scripts/set-aliases.sh; see SETUP §2"

# §15: expected failures map to plain sentences — a raw exception class name
# is never user-facing detail (class names go to the log only).
_ERROR_SENTENCES = {
    "AuthError": "authentication failed",
    "UnreachableError": "server did not respond",
    "BadPayload": "server returned an unexpected response",
    "OpnsenseError": "server returned an error",
    "ReadOnlyViolation": "request blocked by the read-only guard",
    "LemonadeError": "server did not respond or returned an error",
    "LLMInvalidJSON": "model did not return valid JSON",
    "LLMMockMiss": "no mock response registered for this call",
    "OperationalError": "database is not readable/writable",
    "IsADirectoryError": "database path is a directory, not a file",
    "PermissionError": "database file is not accessible",
}


def _describe_error_class(name: str) -> str:
    """Human sentence for a stored exception CLASS name (monitor status)."""
    return _ERROR_SENTENCES.get(name, "unexpected failure — see the app log")


def _failure_detail(exc: Exception) -> str:
    """Plain-sentence detail for an unexpected check failure; the exception
    class is logged, never shown to the user (§15)."""
    logger.warning("diagnostic check failed (%s)", type(exc).__name__)
    return _describe_error_class(type(exc).__name__)
RULE_LOG_DETAIL = (
    "no passed traffic is logged — without pass-rule logs, SecWatch cannot "
    "detect exposed-service abuse or LAN behaviour; enable logging on WAN allow, "
    "port-forward, and LAN/OPT pass rules (docs/SETUP.md §5)"
)


def privilege_hint(endpoint: str) -> str:
    """Exact 403 remediation text for one endpoint (§1 privilege list)."""
    spec = ENDPOINT_PRIVILEGES[endpoint]
    label = FIREWALL_LOG_LABEL if spec.endswith("*") else OPNSENSE_PRIVILEGES[spec]
    return f"{label} ({spec}){SETUP_REF}"


@dataclass
class Check:
    id: str
    group: str
    label: str
    status: Status
    detail: str
    hint: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)


def summarize(checks: list[Check]) -> dict:
    counts = {"ok": 0, "warn": 0, "fail": 0, "skipped": 0}
    for check in checks:
        counts[check.status] = counts.get(check.status, 0) + 1
    return counts


# ---- guard rails ----

def _sensitive_values(ctx) -> list[str]:
    settings = ctx.settings
    values = [
        settings.opnsense_api_key.get_secret_value(),
        settings.opnsense_api_secret.get_secret_value(),
        settings.lemonade_api_key.get_secret_value(),
        settings.discord_webhook_url.get_secret_value(),
        settings.opnsense_base_url,
        settings.lemonade_base_url,
    ]
    # Only credential-shaped values: redacting a 1–2 character "key" would
    # replace every occurrence of those letters and make the whole report
    # unreadable, while protecting nothing (details never echo values anyway).
    return [v for v in values if len(v) >= MIN_REDACT_LEN]


def _sanitize(checks: list[Check], ctx) -> list[Check]:
    """Defence in depth: details are built from fixed sentences and counters,
    but a hostile server string must still never echo a configured secret."""
    sensitive = _sensitive_values(ctx)
    for check in checks:
        for field in ("detail", "hint"):
            text = getattr(check, field)
            if not text:
                continue
            for value in sensitive:
                text = text.replace(value, "[redacted]")
            setattr(check, field, text[:DETAIL_MAX])
    return checks


async def _guarded(
    check_id: str,
    group: str,
    label: str,
    fn: Callable[[], Awaitable[Check]],
    *,
    on_error: Status = "fail",
    hint: str | None = None,
) -> Check:
    """One check, hard 5 s timeout, never raises. Unexpected exceptions become
    a plain sentence — never the class name and never the message (§15)."""
    try:
        return await asyncio.wait_for(fn(), CHECK_TIMEOUT_SEC)
    except TimeoutError:
        return Check(check_id, group, label, on_error,
                     f"timed out after {CHECK_TIMEOUT_SEC:g}s", hint)
    except Exception as exc:
        return Check(check_id, group, label, on_error, _failure_detail(exc), hint)


def _http_status(exc: Exception) -> int | None:
    """Status code from an OpnsenseError raised by our own client (its text is
    credential-free by construction); None when there is none."""
    status = getattr(exc, "status", None)
    return status if isinstance(status, int) else None


# ---- OPNsense ----

OPNSENSE_GROUP = "OPNsense"
_OPN_IDS = (
    ("reachable_auth", "Authenticated API read"),
    ("firewall_log", "Firewall log"),
    ("arp", "ARP table"),
    ("interfaces", "Interfaces"),
    ("firmware", "Firmware status"),
    ("config_download", "Config download (read-only)"),
    ("rule_logging", "Pass-rule logging"),
)


async def _opnsense_auth_check(ctx) -> Check:
    opn = ctx.opn
    try:
        await opn.firewall_stats()  # cheap authenticated GET
    except AuthError as exc:
        if _http_status(exc) == 401:
            return Check("reachable_auth", OPNSENSE_GROUP, "Authenticated API read",
                         "fail", OPN_AUTH_DETAIL,
                         "check OPNSENSE_API_KEY / OPNSENSE_API_SECRET" + SETUP_REF)
        return Check("reachable_auth", OPNSENSE_GROUP, "Authenticated API read",
                     "fail", "OPNsense refused the request (HTTP 403)",
                     privilege_hint("firewall_log"))
    except UnreachableError:
        return Check("reachable_auth", OPNSENSE_GROUP, "Authenticated API read",
                     "fail", "OPNsense unreachable — the server did not respond",
                     "check OPNSENSE_BASE_URL, the network path and OPNSENSE_VERIFY_SSL")
    return Check("reachable_auth", OPNSENSE_GROUP, "Authenticated API read",
                 "ok", "authenticated read succeeded")


async def _endpoint_check(ctx, endpoint: str, label: str,
                          fn: Callable[[], Awaitable[str]]) -> Check:
    """One endpoint probe: 401/403 map to the exact privilege hint, other
    errors to plain sentences. ``fn`` returns a short, non-secret summary."""
    try:
        detail = await fn()
    except AuthError as exc:
        status = _http_status(exc)
        if status == 401:
            return Check(endpoint, OPNSENSE_GROUP, label, "fail",
                         OPN_AUTH_DETAIL,
                         "check OPNSENSE_API_KEY / OPNSENSE_API_SECRET" + SETUP_REF)
        if status == 403:
            hint = privilege_hint(endpoint) if endpoint in ENDPOINT_PRIVILEGES else None
            return Check(endpoint, OPNSENSE_GROUP, label, "fail",
                         "not permitted for this API user (HTTP 403)", hint)
        return Check(endpoint, OPNSENSE_GROUP, label, "fail", _failure_detail(exc))
    except UnreachableError:
        return Check(endpoint, OPNSENSE_GROUP, label, "fail",
                     "OPNsense unreachable — the server did not respond",
                     "check OPNSENSE_BASE_URL, the network path and OPNSENSE_VERIFY_SSL")
    return Check(endpoint, OPNSENSE_GROUP, label, "ok", detail)


async def _config_download_detail(ctx) -> str:
    xml = await ctx.opn.download_config()  # client already rejects non-XML
    size = len(xml)
    # Discard immediately: never stored, never logged, never returned (§5).
    del xml
    return f"config.xml received ({size} bytes) and discarded"


async def _rule_logging_check(ctx) -> Check:
    events = await ctx.opn.firewall_log(100)
    passed = sum(1 for e in events if (e.action or "").lower() == "pass")
    blocked = sum(1 for e in events if (e.action or "").lower() == "block")
    if passed == 0:
        return Check("rule_logging", OPNSENSE_GROUP, "Pass-rule logging", "warn",
                     RULE_LOG_DETAIL)
    return Check("rule_logging", OPNSENSE_GROUP, "Pass-rule logging", "ok",
                 f"{passed} passed / {blocked} blocked of the last {len(events)} events")


async def _opnsense_checks(ctx) -> list[Check]:
    settings = ctx.settings
    if not (settings.opnsense_api_key.get_secret_value()
            and settings.opnsense_api_secret.get_secret_value()) or ctx.opn is None:
        return [Check("reachable_auth", OPNSENSE_GROUP, "Authenticated API read",
                      "fail", "credentials not set", "set OPNSENSE_API_KEY/SECRET")]

    async def firewall_log_detail():
        events = await ctx.opn.firewall_log(1)
        return f"{len(events)} event(s) returned for limit=1"

    async def arp_detail():
        return f"{len(await ctx.opn.arp())} ARP entries"

    async def interfaces_detail():
        return f"{len(await ctx.opn.interfaces())} interfaces"

    async def firmware_detail():
        payload = await ctx.opn.firmware_status()
        status = str(payload.get("status") or "unknown")
        return f"firmware status: {status}"

    first = await _guarded("reachable_auth", OPNSENSE_GROUP, "Authenticated API read",
                           lambda: _opnsense_auth_check(ctx))
    if first.status == "fail" and first.detail == OPN_AUTH_DETAIL:
        # §15: a rejected key fails EVERY endpoint identically — one clear
        # failure, the rest skipped instead of six duplicate "rejected" rows.
        # A per-endpoint 403 still runs each check (exact privilege hint).
        return [first] + [
            Check(cid, OPNSENSE_GROUP, label, "skipped", OPN_AUTH_SKIP_DETAIL)
            for cid, label in _OPN_IDS[1:]
        ]

    return [
        first,
        await _guarded("firewall_log", OPNSENSE_GROUP, "Firewall log",
                       lambda: _endpoint_check(ctx, "firewall_log", "Firewall log",
                                               firewall_log_detail),
                       hint=privilege_hint("firewall_log")),
        await _guarded("arp", OPNSENSE_GROUP, "ARP table",
                       lambda: _endpoint_check(ctx, "arp", "ARP table", arp_detail),
                       hint=privilege_hint("arp")),
        await _guarded("interfaces", OPNSENSE_GROUP, "Interfaces",
                       lambda: _endpoint_check(ctx, "interfaces", "Interfaces",
                                               interfaces_detail),
                       hint=privilege_hint("interfaces")),
        await _guarded("firmware", OPNSENSE_GROUP, "Firmware status",
                       lambda: _endpoint_check(ctx, "firmware", "Firmware status",
                                               firmware_detail),
                       hint=privilege_hint("firmware")),
        await _guarded("config_download", OPNSENSE_GROUP, "Config download (read-only)",
                       lambda: _endpoint_check(ctx, "config_download",
                                               "Config download (read-only)",
                                               lambda: _config_download_detail(ctx)),
                       hint=privilege_hint("config_download")),
        # Never a failure: missing pass-rule logging is advice, not breakage.
        await _guarded("rule_logging", OPNSENSE_GROUP, "Pass-rule logging",
                       lambda: _rule_logging_check(ctx), on_error="warn"),
    ]


# ---- Lemonade ----

LEMONADE_GROUP = "Lemonade"


def _errors_mention(errors: dict, code: str) -> bool:
    return any(code in str(value) for value in (errors or {}).values())


async def _lemonade_checks(ctx) -> list[Check]:
    settings = ctx.settings

    async def fetch():
        return await ctx.lem.telemetry()

    try:
        telemetry = await asyncio.wait_for(fetch(), CHECK_TIMEOUT_SEC)
    except TimeoutError:
        telemetry = None
        failure = f"timed out after {CHECK_TIMEOUT_SEC:g}s"
    except Exception as exc:
        telemetry = None
        failure = _failure_detail(exc)
    telemetry = telemetry if isinstance(telemetry, dict) else None
    errors = (telemetry or {}).get("errors") or {}
    needs_key = _errors_mention(errors, "401")

    # §15: an HTTP 401 proves the server ANSWERED — this is a key problem,
    # not an outage. Reachable ok, key fail, dependent rows skipped.
    if needs_key:
        return [
            Check("reachable", LEMONADE_GROUP, "Lemonade reachable", "ok",
                  "server responded (HTTP 401)"),
            Check("api_key", LEMONADE_GROUP, "Lemonade API key", "fail",
                  LEMONADE_KEY_DETAIL, LEMONADE_KEY_HINT),
            Check("version", LEMONADE_GROUP, "Lemonade version", "skipped",
                  LEMONADE_KEY_SKIP_DETAIL),
            Check("aliases", LEMONADE_GROUP, "Model aliases", "skipped",
                  LEMONADE_KEY_SKIP_DETAIL),
            Check("cloud_provider", LEMONADE_GROUP, "Cloud provider", "skipped",
                  LEMONADE_KEY_SKIP_DETAIL),
        ]

    if telemetry is None or not telemetry.get("reachable"):
        detail = (f"Lemonade unreachable — {failure}" if telemetry is None
                  else "server did not respond")
        return [
            Check("reachable", LEMONADE_GROUP, "Lemonade reachable", "fail",
                  detail, LEMONADE_HINT),
            Check("api_key", LEMONADE_GROUP, "Lemonade API key", "skipped",
                  "server unreachable"),
            Check("version", LEMONADE_GROUP, "Lemonade version", "skipped",
                  "server unreachable"),
            Check("aliases", LEMONADE_GROUP, "Model aliases", "skipped",
                  "server unreachable"),
            Check("cloud_provider", LEMONADE_GROUP, "Cloud provider", "skipped",
                  "server unreachable"),
        ]

    checks = [Check("reachable", LEMONADE_GROUP, "Lemonade reachable", "ok",
                    "server responded")]

    if settings.lemonade_api_key.get_secret_value():
        checks.append(Check("api_key", LEMONADE_GROUP, "Lemonade API key", "ok",
                            "API key configured and accepted"))
    else:
        checks.append(Check("api_key", LEMONADE_GROUP, "Lemonade API key", "ok",
                            "no API key configured — server accepted the request"))

    health = telemetry.get("health") or {}
    version = health.get("version") if isinstance(health, dict) else None
    checks.append(Check("version", LEMONADE_GROUP, "Lemonade version", "ok",
                        f"Lemonade {version}" if version else "version not reported"))

    aliases = telemetry.get("aliases") or {}
    wanted = (settings.fast_model, settings.deep_model)
    resolved = {
        alias: (aliases.get(alias) or {}).get("target")
        for alias in wanted
        if isinstance(aliases.get(alias), dict)
    }
    missing = [alias for alias in wanted if not resolved.get(alias)]
    if missing:
        checks.append(Check("aliases", LEMONADE_GROUP, "Model aliases", "fail",
                            "unresolved: " + ", ".join(missing), ALIAS_HINT))
    else:
        checks.append(Check("aliases", LEMONADE_GROUP, "Model aliases", "ok",
                            "; ".join(f"{a} → {resolved[a]}" for a in wanted)))

    system_info = telemetry.get("system_info") or {}
    cloud = system_info.get("cloud") if isinstance(system_info, dict) else None
    providers = (cloud or {}).get("providers") or []
    active = [
        p for p in providers
        if isinstance(p, dict) and (p.get("env_var_set") or p.get("models_discovered"))
    ]
    if active:
        parts = [
            f"{p.get('name')}: key {'set' if p.get('env_var_set') else 'not set'},"
            f" {p.get('models_discovered') or 0} models discovered"
            for p in active
        ]
        checks.append(Check("cloud_provider", LEMONADE_GROUP, "Cloud provider", "ok",
                            "; ".join(parts)))
    else:
        checks.append(Check("cloud_provider", LEMONADE_GROUP, "Cloud provider", "skipped",
                            "no cloud provider configured (local models only)"))
    return checks


# ---- notifications / app ----

def _discord_check(ctx) -> Check:
    configured = bool(ctx.settings.discord_webhook_url.get_secret_value())
    if configured:
        return Check("discord", "Notifications", "Discord webhook", "ok",
                     "webhook configured")
    return Check("discord", "Notifications", "Discord webhook", "skipped",
                 "not configured")


def _llm_mode_check(ctx) -> Check:
    mode = ctx.settings.llm_mode
    if mode == "live":
        return Check("llm_mode", "App", "LLM mode", "ok", "live — real model calls")
    return Check("llm_mode", "App", "LLM mode", "warn",
                 f"LLM_MODE={mode} — responses are mock",
                 "set LLM_MODE=live to exercise your models")


def _ratio(value, cap) -> float:
    try:
        return float(value or 0) / float(cap) if cap else 0.0
    except (TypeError, ValueError, ZeroDivisionError):
        return 0.0


async def _budget_check(ctx) -> Check:
    from app.main import budget_snapshot  # deferred: main imports this module

    budget = await budget_snapshot(ctx)
    calls = _ratio(budget.get("calls_last_hour"), budget.get("max_calls_per_hour"))
    tokens = _ratio(budget.get("tokens_last_24h"), budget.get("daily_token_budget"))
    detail = (
        f"{budget.get('calls_last_hour')} / {budget.get('max_calls_per_hour')} calls (1 h),"
        f" {budget.get('tokens_last_24h')} / {budget.get('daily_token_budget')} tokens (24 h)"
    )
    worst = max(calls, tokens)
    if worst >= 1.0:
        return Check("budget", "App", "LLM budget", "fail", detail,
                     "budget reached — raise LLM_MAX_CALLS_PER_HOUR / LLM_DAILY_TOKEN_BUDGET"
                     " or wait for the window to roll")
    if worst >= 0.8:
        return Check("budget", "App", "LLM budget", "warn", detail,
                     "over 80 % of the budget used")
    return Check("budget", "App", "LLM budget", "ok", detail)


def _probe_writable(db_path: str) -> str:
    """A real write transaction that leaves nothing behind: a TEMP table is
    created, written and rolled back on the same short-lived connection."""
    conn = db._connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("CREATE TEMP TABLE _diag_probe (v INTEGER)")
        conn.execute("INSERT INTO _diag_probe (v) VALUES (1)")
        row = conn.execute("SELECT v FROM _diag_probe").fetchone()
        conn.rollback()
        return "read/write OK" if row and row[0] == 1 else "read OK, write returned no row"
    finally:
        conn.close()


async def _database_check(ctx) -> Check:
    detail = await asyncio.to_thread(_probe_writable, ctx.db_path)
    return Check("database", "App", "Database", "ok", detail)


async def _monitor_check(ctx) -> Check:
    status = ctx.monitor_status()
    if status.get("running"):
        return Check("monitor", "App", "Monitor", "ok",
                     f"running — {status.get('windows_processed', 0)} windows evaluated")
    error = status.get("last_error_class")
    if error:
        # Class name is log/status material — the user sees a plain sentence.
        return Check("monitor", "App", "Monitor", "fail",
                     f"last poll failed — {_describe_error_class(error)}",
                     "check the OPNsense rows above, then run this check again")
    if status.get("disabled_reason"):
        return Check("monitor", "App", "Monitor", "warn",
                     status["disabled_reason"],
                     "set OPNSENSE_API_KEY/SECRET, then press Start monitoring "
                     "on the Dashboard")
    # Stopped is a normal state (manual sessions): advice, not a failure.
    return Check("monitor", "App", "Monitor", "warn",
                 "not running",
                 "press Start monitoring on the Dashboard to begin a session")


# ---- entry points ----

async def run_diagnostics(ctx) -> list[Check]:
    """Read-only, no LLM calls, never raises."""
    try:
        checks = await _opnsense_checks(ctx)
        checks += await _lemonade_checks(ctx)
        checks.append(_discord_check(ctx))
        checks.append(_llm_mode_check(ctx))
        checks.append(await _guarded("budget", "App", "LLM budget",
                                     lambda: _budget_check(ctx)))
        checks.append(await _guarded("database", "App", "Database",
                                     lambda: _database_check(ctx),
                                     hint="check DB_PATH and that the volume is writable"))
        checks.append(await _guarded("monitor", "App", "Monitor",
                                     lambda: _monitor_check(ctx)))
        return _sanitize(checks, ctx)
    except Exception as exc:  # pragma: no cover - last-resort guard
        logger.warning("diagnostics failed (%s)", type(exc).__name__)
        return [Check("diagnostics", "App", "Diagnostics", "fail",
                      "diagnostics could not run — see the app log")]


class _SmokeResult(BaseModel):
    ok: bool


SMOKE_SYSTEM = 'You are a connectivity test. Reply with exactly this JSON object: {"ok": true}'
SMOKE_USER = '{"ping": true}'


async def run_llm_smoke(ctx) -> list[Check]:
    """Opt-in: ONE tiny JSON call per alias. Spends tokens; ``live`` mode only."""
    settings = ctx.settings
    tiers = (
        (settings.fast_model, settings.fast_reasoning_effort),
        (settings.deep_model, settings.deep_reasoning_effort),
    )
    if settings.llm_mode != "live":
        return _sanitize([
            Check(f"llm_{alias}", "LLM smoke", alias, "skipped",
                  f"LLM_MODE={settings.llm_mode} — no live model call was made "
                  "(mock responses cannot prove the models work)")
            for alias, _ in tiers
        ], ctx)

    checks = []
    for alias, effort in tiers:
        started = time.perf_counter()

        async def call(alias=alias, effort=effort):
            return await ctx.lem.chat_json(
                alias, SMOKE_SYSTEM, SMOKE_USER, _SmokeResult,
                max_tokens=SMOKE_MAX_TOKENS, timeout=SMOKE_TIMEOUT_SEC,
                reasoning_effort=effort or None,
            )

        try:
            result = await call()
        except LLMBudgetExceeded:
            checks.append(Check(f"llm_{alias}", "LLM smoke", alias, "fail",
                                "LLM budget reached — no call was made",
                                "raise LLM_MAX_CALLS_PER_HOUR / LLM_DAILY_TOKEN_BUDGET"
                                " or wait for the window to roll"))
            continue
        except Exception as exc:
            checks.append(Check(f"llm_{alias}", "LLM smoke", alias, "fail",
                                _failure_detail(exc), LEMONADE_HINT))
            continue
        elapsed_ms = result.latency_ms or (time.perf_counter() - started) * 1000
        usage = result.usage or {}
        checks.append(Check(
            f"llm_{alias}", "LLM smoke", alias, "ok",
            f"valid JSON in {elapsed_ms:.0f} ms ·"
            f" {usage.get('prompt_tokens') or 0} in /"
            f" {usage.get('completion_tokens') or 0} out tokens",
        ))
    return _sanitize(checks, ctx)
