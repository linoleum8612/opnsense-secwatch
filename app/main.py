"""FastAPI app factory, lifespan wiring and all /api/* JSON routes.

LAN tool: no auth and no CORS in v1 (documented). HTML views live in
``app/ui.py`` and call the same shared async helpers as the JSON
routes below. Secrets never appear in any response: settings expose
``{"set": bool}``, error bodies carry exception CLASS names only (never
URLs/keys).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import sys
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field

from app import db, diagnostics, hosts, rulehits
from app.auditor import AuditService, ConfigParseError, ConfigTooLarge, NoBaselineError
from app.config import Settings, get_settings
from app.lemonade import LemonadeClient, LemonadeError, LLMBudgetExceeded
from app.notifier import DiscordNotifier
from app.opnsense import (
    AuthError,
    FirmwareCheckTimeout,
    OpnsenseClient,
    OpnsenseError,
    build_zone_map,
)
from app.pipeline import DigestMissingError, Monitor, NotUnknownError, Pipeline
from app.security import (
    MAX_SQLITE_INT,
    BodyLimitMiddleware,
    BrowserBoundaryMiddleware,
    IdPath,
    IdQuery,
    OffsetQuery,
)

logger = logging.getLogger(__name__)

VERSION = "1.0.0"  # keep in sync with pyproject.toml

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
RETENTION_INTERVAL_SEC = 6 * 3600  # §14: once at startup, then every 6 h



# ---- logging (§14: observability without leakage) ----

class QuietPollFilter(logging.Filter):
    """Drop uvicorn access lines for the UI polls (/partials/*, /healthz) —
    they fire every 3/5/10/30 s and would drown the useful lines. Kept at
    LOG_LEVEL=debug."""

    def filter(self, record: logging.LogRecord) -> bool:
        if logging.getLogger().getEffectiveLevel() <= logging.DEBUG:
            return True
        for arg in record.args or ():
            if isinstance(arg, str):
                path = arg.split("?", 1)[0]
                if path.startswith("/partials/") or path == "/healthz":
                    return False
        return True


def configure_logging(level: str = "info") -> None:
    """Idempotent: one stdout handler, one access filter, however often
    create_app runs. Never logs prompts, LLM text, config XML or secrets."""
    numeric = logging.getLevelName((level or "info").strip().upper())
    if not isinstance(numeric, int):
        numeric = logging.INFO
    root = logging.getLogger()
    handler = next((h for h in root.handlers if getattr(h, "_secwatch", False)), None)
    if handler is None:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        handler._secwatch = True
        root.addHandler(handler)
    handler.setLevel(numeric)
    root.setLevel(numeric)
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, QuietPollFilter) for f in access.filters):
        access.addFilter(QuietPollFilter())
    # httpx logs every request URL at INFO — that would leak the Discord
    # webhook URL and the Lemonade endpoint. Warnings carry no URL.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


# ---- runtime-editable settings (validated subset, persisted in sqlite) ----

class RuntimeSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")  # unknown keys → 422

    condense_mode: Literal["window", "sample"] | None = None
    window_sec: int | None = Field(None, ge=10, le=3600)
    sample_interval_sec: int | None = Field(None, ge=30, le=86400)
    sample_duration_sec: int | None = Field(None, ge=10, le=3600)
    always_evaluate: bool | None = None
    attach_raw_lines: int | None = Field(None, ge=0, le=20)
    attach_raw_always: bool | None = None
    discord_min_severity: Literal["benign", "low", "medium", "high", "critical"] | None = None
    discord_cooldown_sec: int | None = Field(None, ge=0)
    host_tracking: bool | None = None
    host_learning_hours: int | None = Field(None, ge=0, le=720)
    new_device_alerts: bool | None = None


RUNTIME_KEYS = frozenset(RuntimeSettings.model_fields)

# Same reason for the API 409 and the disabled Run-change-audit button.
NO_BASELINE_REASON = "no baseline: run a full audit first"


class AuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["full", "change"] = "full"


# ---- shared mutable context ----

class _TrackedMonitor(Monitor):
    """Monitor plus the counters /healthz reports. ``processing`` tells the
    stop path whether the run task is mid-window (an LLM call in flight): in
    that case the window must NOT be flushed a second time on stop."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.windows_processed = 0
        self.last_window_at: float | None = None
        self.processing = False

    async def close_and_process(self) -> list[int]:
        self.processing = True
        try:
            return await super().close_and_process()
        finally:
            self.processing = False
            self.windows_processed += 1
            self.last_window_at = time.time()


def _idle_audit_run() -> dict:
    return {
        "state": "idle",
        "mode": None,
        "started_at": None,
        "stage": None,
        "audit_id": None,
        "error": None,
    }


@dataclass
class AppContext:
    settings: Settings
    db_path: str
    start_background: bool = True
    http_llm: httpx.AsyncClient | None = None
    http_notify: httpx.AsyncClient | None = None
    opn: OpnsenseClient | None = None
    lem: LemonadeClient | None = None
    notifier: DiscordNotifier | None = None
    pipeline: Pipeline | None = None
    audit: AuditService | None = None
    audit_task: asyncio.Task | None = None
    audit_run: dict = field(default_factory=_idle_audit_run)
    monitor: _TrackedMonitor | None = None
    monitor_task: asyncio.Task | None = None
    retention_task: asyncio.Task | None = None
    audit_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    disabled_reason: str | None = None
    last_error_class: str | None = None
    # One monitor run = one session row. None while stopped.
    session_id: int | None = None
    session_started_at: float | None = None
    last_poll_at: float | None = None
    # Test/offline injection hooks: when set, used instead of the real
    # OPNsense-backed monitor sources (lifespan never invents network I/O
    # beyond these).
    monitor_source: object | None = None
    monitor_context_source: object | None = None
    # Cursor state survives monitor restarts (settings change) so no events
    # between the last poll and the restart are dropped or re-ingested.
    source_state: dict = field(default_factory=lambda: {"last_digest": None, "primed": False})
    incident_busy: dict[int, str] = field(default_factory=dict)
    incident_tasks: dict[int, asyncio.Task] = field(default_factory=dict)

    # ---- monitor lifecycle ----

    def _build_sources(self):
        state = self.source_state
        opn = self.opn

        async def real_source():
            events = await opn.firewall_log_since(state["last_digest"])
            if events:  # chronological order — newest last
                state["last_digest"] = events[-1].digest
            return events

        async def real_context_source():
            return build_zone_map(await opn.interfaces(), await opn.arp())

        source = self.monitor_source or real_source
        context_source = self.monitor_context_source or real_context_source

        async def tracked_source():
            try:
                events = await source()
            except Exception as exc:
                self.last_error_class = type(exc).__name__
                raise
            # §15: recovery must clear the stale error, not keep it forever.
            self.last_error_class = None
            self.last_poll_at = time.time()
            return events

        async def prime_source():
            """Fetch and hand the events to Monitor.prime(), which discards
            them: only the cursor / DigestTracker advance (§14)."""
            events = await tracked_source()
            state["primed"] = True
            return events

        async def tracked_context():
            try:
                return await context_source()
            except Exception as exc:
                self.last_error_class = type(exc).__name__
                raise

        return tracked_source, tracked_context, prime_source

    def _start_blocker(self, *, ignore_background: bool = False) -> str | None:
        """Why the monitor cannot start (reserved for real blockers — a
        stopped monitor is a normal state, not an error)."""
        if self.opn is None:
            return "OPNsense API key/secret not configured"
        if not self.start_background and not ignore_background:
            return "background monitoring disabled"
        return None

    async def start_monitor(self, *, manual: bool = False,
                            reuse_session: bool = False) -> None:
        """Start a monitor run. ``manual`` is the operator's explicit Start
        (bypasses the start_background test/offline gate). ``reuse_session``
        is the settings-change restart: same session row, same cursor."""
        if self.monitor_task is not None and not self.monitor_task.done():
            return
        self.disabled_reason = self._start_blocker(ignore_background=manual)
        if self.disabled_reason is not None:
            return
        if reuse_session and self.session_id is not None:
            pass  # settings restart: keep cursor state and the open session
        else:
            # A NEW session always re-primes the cursor to "now" (§14):
            # events from the stopped period are never ingested.
            self.source_state.update(last_digest=None, primed=False)
            self.last_poll_at = None
            self.session_started_at = time.time()
            self.session_id = await db.create_session(
                self.session_started_at, db_path=self.db_path
            )
        source, context_source, prime_source = self._build_sources()
        # Backlog priming: always at each sample start; on monitor start only
        # while the cursor is still un-primed (a settings-change restart must
        # not swallow the events that arrived since the last poll).
        prime = None
        if not self.settings.ingest_backlog and (
            self.settings.condense_mode == "sample" or not self.source_state["primed"]
        ):
            prime = prime_source
        self.monitor = _TrackedMonitor(
            self.settings, self.db_path, source, context_source,
            self.pipeline, opn=self.opn, prime=prime, session_id=self.session_id,
        )
        self.monitor_task = asyncio.create_task(self.monitor.run())
        s = self.settings
        if s.condense_mode == "sample":
            timings = (f"sample_duration_sec={s.sample_duration_sec} "
                       f"sample_interval_sec={s.sample_interval_sec}")
        else:
            timings = f"window_sec={s.window_sec}"
        logger.info(
            "monitor started mode=%s %s poll_sec=%s ingest_backlog=%s session=%s",
            s.condense_mode, timings, s.poll_sec, s.ingest_backlog, self.session_id,
        )

    async def stop_monitor(self, *, close_session: bool = True) -> None:
        monitor = self.monitor
        if monitor is not None:
            logger.info(
                "monitor stopped mode=%s windows_processed=%d",
                self.settings.condense_mode, monitor.windows_processed,
            )
            monitor.stop()
            # Close the in-flight window first so a stop must not drop the
            # events already accumulated in the condenser (§14).
            # Skipped when the run task is mid-window (LLM call in flight):
            # that window is already being processed and must not run twice.
            if not getattr(monitor, "processing", False):
                try:
                    await monitor.close_and_process()
                except Exception as exc:
                    logger.warning(
                        "window flush before monitor stop failed (%s)",
                        type(exc).__name__,
                    )
        if self.monitor_task is not None:
            self.monitor_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.monitor_task
        if close_session and self.session_id is not None:
            await db.close_session(self.session_id, time.time(), db_path=self.db_path)
            self.session_id = None
            self.session_started_at = None
        self.monitor = None
        self.monitor_task = None

    async def restart_monitor(self) -> None:
        # Settings-change restart: flush + stop, but keep the SAME session and
        # cursor so no events between the last poll and the restart are lost.
        # manual=True: the operator already started this run — the offline
        # start_background gate must not silently end it on a settings save.
        await self.stop_monitor(close_session=False)
        await self.start_monitor(manual=True, reuse_session=True)

    # ---- retention (§14 bounded storage) ----

    async def run_retention(self) -> dict:
        s = self.settings
        counts = await db.prune(
            self.db_path,
            time.time(),
            quiet_windows_days=s.retention_quiet_windows_days,
            windows_days=s.retention_windows_days,
            llm_usage_days=s.retention_llm_usage_days,
            incidents_days=s.retention_incidents_days,
            hosts_days=s.retention_hosts_days,
            keep_audits=s.keep_audits,
        )
        logger.info("retention pruned %s", " ".join(f"{k}={v}" for k, v in counts.items()))
        return counts

    async def retention_loop(self) -> None:
        while True:
            try:
                await self.run_retention()
            except Exception as exc:
                logger.error("retention failed (%s)", type(exc).__name__)
            await asyncio.sleep(RETENTION_INTERVAL_SEC)

    async def stop_retention(self) -> None:
        if self.retention_task is not None:
            self.retention_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.retention_task
        self.retention_task = None

    async def stop_audit(self) -> None:
        if self.audit_task is not None:
            self.audit_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.audit_task
        self.audit_task = None

    async def stop_incident_tasks(self) -> None:
        tasks = list(self.incident_tasks.values())
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self.incident_tasks.clear()
        self.incident_busy.clear()

    def monitor_status(self) -> dict:
        monitor = self.monitor
        baseline = monitor.baseline if monitor else None
        running = self.monitor_task is not None and not self.monitor_task.done()
        started_at = self.session_started_at
        return {
            "enabled": monitor is not None,
            "running": running,
            # running | stopped | cannot_start — "stopped" is a normal state;
            # disabled_reason stays reserved for "cannot start".
            "state": "running" if running else (
                "cannot_start" if self.disabled_reason else "stopped"
            ),
            "session_id": self.session_id,
            "started_at": started_at,
            "uptime_sec": (time.time() - started_at) if running and started_at else None,
            "last_poll_at": self.last_poll_at,
            "windows_processed": monitor.windows_processed if monitor else 0,
            "last_window_at": monitor.last_window_at if monitor else None,
            "last_error_class": self.last_error_class,
            # Plain sentence for the UI — never a raw exception class name.
            "last_error": (
                diagnostics._describe_error_class(self.last_error_class)
                if self.last_error_class else None
            ),
            "disabled_reason": self.disabled_reason,
            # Read-only baseline progress for the "learning baseline" empty
            # state; never feeds back into detection.
            "baseline_windows": baseline.count if baseline else 0,
            "baseline_cold_start": self.settings.baseline_cold_start,
            "baseline_ready": bool(baseline.ready) if baseline else False,
        }


# ---- incident shaping ----

async def _shape_incidents(ctx: AppContext, rows: list[dict]) -> list[dict]:
    """Row fields + parsed fast/deep + flags (from the window's flags_json)."""
    window_ids = sorted({r["window_id"] for r in rows if r.get("window_id") is not None})
    flags_by_window: dict[int, list] = {}
    if window_ids:
        placeholders = ",".join("?" for _ in window_ids)
        windows = await db.fetchall(
            f"SELECT id, flags_json FROM windows WHERE id IN ({placeholders})",
            tuple(window_ids), db_path=ctx.db_path,
        )
        for window in windows:
            try:
                flags_by_window[window["id"]] = json.loads(window["flags_json"] or "[]")
            except ValueError:
                flags_by_window[window["id"]] = []
    shaped = []
    for row in rows:
        item = dict(row)
        for src, dst in (("fast_json", "fast"), ("deep_json", "deep")):
            raw = item.pop(src, None)
            try:
                item[dst] = json.loads(raw) if raw else None
            except ValueError:
                item[dst] = None
        item["flags"] = flags_by_window.get(row.get("window_id"), [])
        shaped.append(item)
    return shaped


async def _get_incident_or_404(ctx: AppContext, incident_id: int) -> dict:
    row = await db.fetchone(
        "SELECT * FROM incidents WHERE id = ?", (incident_id,), db_path=ctx.db_path
    )
    if row is None:
        raise HTTPException(404, f"incident {incident_id} not found")
    return (await _shape_incidents(ctx, [row]))[0]


def _runtime_block(settings: Settings) -> dict:
    return {key: getattr(settings, key) for key in sorted(RUNTIME_KEYS)}


# ---- shared route logic (JSON routes AND app/ui.py call these) ----

async def resolve_session_filter(ctx: AppContext, session: str | None) -> int | None:
    """`session` query value → the session id to scope to, or None = unscoped.

    Default (None): the CURRENT session while running, the MOST RECENT one
    when stopped; when no session exists yet, everything (earlier data).
    `all` never scopes; a numeric id scopes to exactly that session.
    """
    if session == "all":
        return None
    if session is not None:
        try:
            value = int(session)
        except ValueError:
            raise HTTPException(422, "session must be 'all' or a session id") from None
        if not 1 <= value <= MAX_SQLITE_INT:
            raise HTTPException(422, "session id out of range")
        return value
    if ctx.session_id is not None:
        return ctx.session_id
    latest = await db.latest_session(db_path=ctx.db_path)
    return latest["id"] if latest else None


async def _incident_where(
    ctx: AppContext,
    *,
    severity: str | None = None,
    include_benign: bool = False,
    session: str | None = None,
) -> tuple[str, list]:
    session_id = await resolve_session_filter(ctx, session)
    where, params = [], []
    if not include_benign:
        where.append("severity != 'benign'")
    if severity:
        where.append("severity = ?")
        params.append(severity)
    if session_id is not None:
        where.append("session_id = ?")
        params.append(session_id)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    return clause, params


async def count_incidents(
    ctx: AppContext,
    *,
    severity: str | None = None,
    include_benign: bool = False,
    session: str | None = None,
) -> int:
    clause, params = await _incident_where(
        ctx, severity=severity, include_benign=include_benign, session=session,
    )
    row = await db.fetchone(
        f"SELECT COUNT(*) AS n FROM incidents{clause}",
        tuple(params),
        db_path=ctx.db_path,
    )
    return int(row["n"]) if row else 0


async def find_incident_rank(
    ctx: AppContext,
    incident_id: int,
    *,
    severity: str | None = None,
    include_benign: bool = False,
    session: str | None = None,
    cap: int = 100,
) -> int | None:
    clause, params = await _incident_where(
        ctx, severity=severity, include_benign=include_benign, session=session,
    )
    rows = await db.fetchall(
        f"SELECT id FROM incidents{clause} ORDER BY created_at DESC, id DESC LIMIT ?",
        (*params, cap),
        db_path=ctx.db_path,
    )
    for idx, row in enumerate(rows):
        if row["id"] == incident_id:
            return idx
    return None


async def query_incidents(
    ctx: AppContext,
    *,
    severity: str | None = None,
    include_benign: bool = False,
    limit: int = 50,
    offset: int = 0,
    session: str | None = None,
) -> list[dict]:
    clause, params = await _incident_where(
        ctx, severity=severity, include_benign=include_benign, session=session,
    )
    sql = f"SELECT * FROM incidents{clause} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
    rows = await db.fetchall(sql, (*params, limit, offset), db_path=ctx.db_path)
    return await _shape_incidents(ctx, rows)


def _consume_task_exception(task: asyncio.Task) -> None:
    if not task.cancelled():
        task.exception()


async def _run_incident_analysis(
    ctx: AppContext, incident_id: int, kind: str, work
) -> None:
    """Run deep_dive or reevaluate detached from request cancellation."""
    ctx.incident_busy[incident_id] = kind

    async def _runner() -> None:
        try:
            await work()
        finally:
            ctx.incident_busy.pop(incident_id, None)
            ctx.incident_tasks.pop(incident_id, None)

    task = asyncio.create_task(_runner())
    task.add_done_callback(_consume_task_exception)
    ctx.incident_tasks[incident_id] = task
    await asyncio.shield(task)


async def perform_deep_dive(ctx: AppContext, incident_id: int) -> dict:
    incident = await _get_incident_or_404(ctx, incident_id)
    if incident_id in ctx.incident_busy:
        raise HTTPException(409, "analysis already running for this incident")
    if incident.get("deep") is not None:
        raise HTTPException(409, "deep-dive report already exists")
    try:
        await _run_incident_analysis(
            ctx, incident_id, "deep", lambda: ctx.pipeline.deep_dive(incident_id),
        )
    except LLMBudgetExceeded as exc:
        logger.warning("deep dive refused id=%d (%s)", incident_id, type(exc).__name__)
        raise HTTPException(429, "LLMBudgetExceeded") from None
    except LemonadeError as exc:
        logger.warning("deep dive failed id=%d (%s)", incident_id, type(exc).__name__)
        raise HTTPException(502, type(exc).__name__) from None
    return await _get_incident_or_404(ctx, incident_id)


async def perform_reevaluate(ctx: AppContext, incident_id: int) -> dict:
    """§15: Stage 2A retry for an `unknown` incident (Lemonade was down)."""
    await _get_incident_or_404(ctx, incident_id)
    if incident_id in ctx.incident_busy:
        raise HTTPException(409, "analysis already running for this incident")
    try:
        await _run_incident_analysis(
            ctx, incident_id, "reevaluate", lambda: ctx.pipeline.reevaluate(incident_id),
        )
    except NotUnknownError:
        raise HTTPException(409, "incident is not unknown") from None
    except DigestMissingError:
        raise HTTPException(422, "window digest missing") from None
    except LLMBudgetExceeded:
        logger.warning("reevaluate refused id=%d (LLMBudgetExceeded)", incident_id)
        raise HTTPException(429, "LLMBudgetExceeded") from None
    except LemonadeError as exc:
        logger.warning("reevaluate failed id=%d (%s)", incident_id, type(exc).__name__)
        raise HTTPException(502, type(exc).__name__) from None
    return await _get_incident_or_404(ctx, incident_id)


async def perform_dismiss_incident(ctx: AppContext, incident_id: int) -> dict:
    await _get_incident_or_404(ctx, incident_id)
    if incident_id in ctx.incident_busy:
        raise HTTPException(409, "analysis already running for this incident")
    await db.execute_rowcount(
        "DELETE FROM incidents WHERE id = ?",
        (incident_id,),
        db_path=ctx.db_path,
    )
    logger.info("incident dismissed id=%d", incident_id)
    return {"ok": True, "deleted": incident_id}


async def perform_clear_incidents(
    ctx: AppContext,
    *,
    severity: str | None = None,
    include_benign: bool = False,
    session: str | None = None,
    expected: int | None = None,
) -> dict:
    clause, params = await _incident_where(
        ctx, severity=severity, include_benign=include_benign, session=session,
    )
    if expected is not None:
        row = await db.fetchone(
            f"SELECT COUNT(*) AS n FROM incidents{clause}",
            tuple(params),
            db_path=ctx.db_path,
        )
        current = int(row["n"]) if row else 0
        if current != expected:
            raise HTTPException(409, "list changed, review again")
    busy_ids = sorted(ctx.incident_busy)
    skipped = 0
    del_clause = clause
    del_params = list(params)
    if busy_ids:
        ph = ",".join("?" for _ in busy_ids)
        busy_clause = (
            f"{clause} AND id IN ({ph})" if clause else f" WHERE id IN ({ph})"
        )
        skip_row = await db.fetchone(
            f"SELECT COUNT(*) AS n FROM incidents{busy_clause}",
            (*params, *busy_ids),
            db_path=ctx.db_path,
        )
        skipped = int(skip_row["n"]) if skip_row else 0
        del_clause = (
            f"{clause} AND id NOT IN ({ph})" if clause else f" WHERE id NOT IN ({ph})"
        )
        del_params.extend(busy_ids)
    deleted = await db.execute_rowcount(
        f"DELETE FROM incidents{del_clause}",
        tuple(del_params),
        db_path=ctx.db_path,
    )
    logger.info("incidents cleared deleted=%d skipped=%d", deleted, skipped)
    return {"deleted": deleted, "skipped": skipped}


def _fw_check_failure_reason(exc: Exception) -> str:
    """Plain-sentence note for the report — never a raw exception text."""
    if isinstance(exc, AuthError):
        return "the firewall refused the update check for this API user"
    if isinstance(exc, FirmwareCheckTimeout):
        return "the firewall did not finish the update check in time"
    return ("the firewall could not complete the update check"
            " (unreachable or no internet access)")


async def _audit_firmware(opn: OpnsenseClient) -> tuple[dict | None, dict | None]:
    """Fresh firmware status via a live update CHECK; any failure falls back
    to the cached status plus a plain note. Never raises: the audit must not
    fail because of the firmware check."""
    try:
        return await opn.firmware_check(), None
    except Exception as exc:
        logger.warning("live firmware check failed (%s); using cached status",
                       type(exc).__name__)
        note = {"checked_now": False, "reason": _fw_check_failure_reason(exc)}
    try:
        return await opn.firmware_status(), note
    except Exception as exc:
        logger.warning("firmware status failed (%s); auditing without it",
                       type(exc).__name__)
        return None, note


async def perform_audit(ctx: AppContext, mode: str = "full") -> int:
    def _progress(stage: str) -> None:
        if ctx.audit_run.get("state") == "running":
            ctx.audit_run["stage"] = stage

    if mode == "change":
        latest = await db.fetchone(
            "SELECT id, flat_json IS NOT NULL AS has_flat FROM audits"
            " ORDER BY created_at DESC, id DESC LIMIT 1",
            db_path=ctx.db_path,
        )
        if latest is None or not latest["has_flat"]:
            raise HTTPException(409, NO_BASELINE_REASON)
    if ctx.opn is None:
        raise HTTPException(400, "OPNsense API key/secret not configured")
    _progress("Downloading configuration…")
    # Live update check runs concurrently with the config download;
    # _audit_firmware never raises (cached-status fallback + note).
    fw_task = asyncio.create_task(_audit_firmware(ctx.opn))
    try:
        xml = await ctx.opn.download_config()
    except OpnsenseError as exc:
        fw_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await fw_task
        logger.warning("config download failed (%s)", type(exc).__name__)
        raise HTTPException(502, type(exc).__name__) from None
    firmware, firmware_note = await fw_task
    if ctx.audit_lock.locked():
        raise HTTPException(409, "an audit is already running")
    async with ctx.audit_lock:
        try:
            kwargs: dict = {
                "label": None,
                "mode": mode,
                "firmware_note": firmware_note,
            }
            if ctx.audit_run.get("state") == "running":
                kwargs["progress"] = _progress
            return await ctx.audit.run_audit(xml, firmware, **kwargs)
        except NoBaselineError:
            raise HTTPException(409, NO_BASELINE_REASON) from None
        except ConfigTooLarge as exc:
            logger.warning("config rejected (ConfigTooLarge)")
            raise HTTPException(413, str(exc)) from None
        except ConfigParseError as exc:
            logger.warning("config rejected (%s)", type(exc).__name__)
            raise HTTPException(422, str(exc)) from None


async def _run_audit_task(ctx: AppContext, mode: str) -> None:
    try:
        audit_id = await perform_audit(ctx, mode)
    except HTTPException as exc:
        message = (
            f"Config download failed ({exc.detail})"
            if exc.status_code == 502 else str(exc.detail)
        )
        ctx.audit_run.update(state="error", audit_id=None, error=message)
    except asyncio.CancelledError:
        ctx.audit_run.update(_idle_audit_run())
        raise
    except Exception as exc:
        err_cls = type(exc).__name__
        logger.error("background audit failed (%s)", err_cls)
        ctx.audit_run.update(state="error", audit_id=None, error=err_cls)
    else:
        ctx.audit_run.update(state="done", audit_id=audit_id, error=None)
    finally:
        if ctx.audit_run.get("state") == "running":
            ctx.audit_run.update(_idle_audit_run())
        if ctx.audit_task is asyncio.current_task():
            ctx.audit_task = None


def start_audit_run(ctx: AppContext, mode: str = "full") -> dict:
    """Start a background UI audit unless one is already running."""
    if ctx.audit_run.get("state") == "running" or (
        ctx.audit_task is not None and not ctx.audit_task.done()
    ):
        return ctx.audit_run
    ctx.audit_run.update(
        state="running",
        mode=mode,
        started_at=time.time(),
        stage="Starting audit…",
        audit_id=None,
        error=None,
    )
    ctx.audit_task = asyncio.create_task(_run_audit_task(ctx, mode))
    return ctx.audit_run


async def budget_snapshot(ctx: AppContext) -> dict:
    """Live-call counters + caps + `exhausted` (§1 banner). DB-only: cheap
    enough for the 3 s status poll, and never raises."""
    now = time.time()
    budget = {
        "calls_last_hour": None,
        "max_calls_per_hour": ctx.settings.llm_max_calls_per_hour,
        "tokens_last_24h": None,
        "daily_token_budget": ctx.settings.llm_daily_token_budget,
        "exhausted": False,
    }
    try:
        row = await db.fetchone(
            "SELECT COUNT(*) AS n FROM llm_usage WHERE ts >= ? AND cached = 0",
            (now - 3600,), db_path=ctx.db_path,
        )
        budget["calls_last_hour"] = row["n"] if row else 0
        row = await db.fetchone(
            "SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS t"
            " FROM llm_usage WHERE ts >= ? AND cached = 0",
            (now - 86400,), db_path=ctx.db_path,
        )
        budget["tokens_last_24h"] = row["t"] if row else 0
    except Exception as exc:
        logger.warning("budget counters unavailable (%s)", type(exc).__name__)
        return budget
    budget["exhausted"] = (
        budget["calls_last_hour"] >= budget["max_calls_per_hour"]
        or budget["tokens_last_24h"] >= budget["daily_token_budget"]
    )
    return budget


async def telemetry_snapshot(ctx: AppContext) -> dict:
    """Never raises; degrades to partial data."""
    now = time.time()
    try:
        lemonade = await ctx.lem.telemetry()
    except Exception as exc:
        logger.warning("telemetry unavailable (%s)", type(exc).__name__)
        lemonade = None
    try:
        measured = await db.llm_usage_rollup(now - 3600, db_path=ctx.db_path)
    except Exception as exc:
        logger.warning("llm usage rollup failed (%s)", type(exc).__name__)
        measured = {}
    budget = await budget_snapshot(ctx)
    flags = {"llm_mode": ctx.settings.llm_mode}
    return {
        "lemonade": lemonade,
        "measured": measured,
        "budget": budget,
        "flags": flags,
    }


async def diagnostics_payload(ctx: AppContext, *, smoke: bool = False) -> dict:
    """Shared by /api/diagnostics[/llm] and the Settings partials. Read-only;
    ``smoke=True`` is the opt-in LLM call (spends tokens)."""
    checks = await (diagnostics.run_llm_smoke(ctx) if smoke
                    else diagnostics.run_diagnostics(ctx))
    summary = diagnostics.summarize(checks)
    if not smoke:
        # Cache the last read-only result so the dashboard's health card can
        # show "n ok / n warn / n fail" WITHOUT triggering OPNsense/Lemonade
        # calls from its 5 s poll.
        try:
            await db.set_setting(
                "diagnostics_summary", {**summary, "ts": time.time()},
                db_path=ctx.db_path,
            )
        except Exception as exc:
            logger.warning("diagnostics summary not cached (%s)", type(exc).__name__)
    return {
        "checks": [check.as_dict() for check in checks],
        "summary": summary,
        "smoke": smoke,
    }


async def apply_runtime_updates(ctx: AppContext, updates: dict) -> dict:
    """Persist validated runtime overrides and restart a running monitor."""
    stored = await db.get_setting("runtime", {}, db_path=ctx.db_path) or {}
    stored.update(updates)
    await db.set_setting("runtime", stored, db_path=ctx.db_path)
    for key, value in updates.items():
        setattr(ctx.settings, key, value)  # shared instance
    # Key names only — values may be Discord/LLM-adjacent configuration.
    logger.info("runtime settings changed keys=%s", ",".join(sorted(updates)))
    was_running = ctx.monitor_task is not None and not ctx.monitor_task.done()
    if was_running:
        await ctx.restart_monitor()
    return _runtime_block(ctx.settings)


async def perform_monitor_start(ctx: AppContext) -> dict:
    """Manual Start. Idempotent while running; 409 + reason when
    it cannot start (e.g. no credentials)."""
    running = ctx.monitor_task is not None and not ctx.monitor_task.done()
    if not running:
        await ctx.start_monitor(manual=True)
    running = ctx.monitor_task is not None and not ctx.monitor_task.done()
    if not running:
        raise HTTPException(409, ctx.disabled_reason or "monitor did not start")
    return ctx.monitor_status()


async def perform_monitor_stop(ctx: AppContext) -> dict:
    """Manual Stop. Idempotent when already stopped; closes the in-flight
    window and the session row."""
    await ctx.stop_monitor()
    return ctx.monitor_status()


async def send_discord_test(ctx: AppContext) -> dict:
    if not ctx.settings.discord_webhook_url.get_secret_value():
        return {"ok": False, "detail": "no webhook configured"}
    ok, detail = await ctx.notifier.send_test()
    return {"ok": ok, "detail": detail}


# ---- app factory ----

def create_app(settings: Settings | None = None, *, start_background: bool = True) -> FastAPI:
    resolved = settings if settings is not None else Settings()
    configure_logging(resolved.log_level)
    ctx = AppContext(settings=resolved, db_path=resolved.db_path,
                     start_background=start_background)

    # Shared AsyncClients (constructed here — no I/O until first request;
    # this also lets tests inject monitor sources before startup).
    ctx.http_llm = httpx.AsyncClient(timeout=30.0)
    ctx.http_notify = httpx.AsyncClient(timeout=30.0)
    if (resolved.opnsense_api_key.get_secret_value()
            and resolved.opnsense_api_secret.get_secret_value()):
        ctx.opn = OpnsenseClient(resolved)
    ctx.lem = LemonadeClient(resolved, ctx.db_path, http=ctx.http_llm)
    ctx.notifier = DiscordNotifier(resolved, ctx.db_path, http=ctx.http_notify)
    ctx.pipeline = Pipeline(resolved, ctx.db_path, ctx.lem, ctx.notifier)
    ctx.audit = AuditService(resolved, ctx.db_path, ctx.lem)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await asyncio.to_thread(db.init_db, ctx.db_path)
        # Persisted runtime overrides onto the SHARED settings instance.
        runtime = await db.get_setting("runtime", {}, db_path=ctx.db_path) or {}
        for key, value in runtime.items():
            if key in RUNTIME_KEYS:
                setattr(ctx.settings, key, value)
        if ctx.start_background:
            # Prunes once immediately, then every 6 h (§14). Never started when
            # background work is disabled (tests / one-shot use).
            ctx.retention_task = asyncio.create_task(ctx.retention_loop())
        # A crash/restart may leave an open session row behind — close it at
        # startup (ended_at = last known activity, falling back to now).
        orphan_now = time.time()
        last_use = await db.fetchone(
            "SELECT MAX(ts) AS t FROM ("
            " SELECT MAX(last_seen) AS ts FROM incidents"
            " UNION ALL SELECT MAX(ts) FROM llm_usage)",
            db_path=ctx.db_path,
        )
        if last_use and last_use["t"] and float(last_use["t"]) > 0:
            orphan_now = min(orphan_now, float(last_use["t"]))
        await db.close_open_sessions(orphan_now, db_path=ctx.db_path)
        # Manual sessions: boot stopped unless AUTOSTART=true.
        # Stopped is normal — disabled_reason is reserved for real blockers.
        if ctx.settings.autostart:
            await ctx.start_monitor()
        else:
            ctx.disabled_reason = ctx._start_blocker(ignore_background=True)
        try:
            yield
        finally:
            await ctx.stop_audit()
            await ctx.stop_incident_tasks()
            await ctx.stop_retention()
            await ctx.stop_monitor()
            if ctx.opn is not None:
                await ctx.opn.aclose()
            await ctx.http_llm.aclose()
            await ctx.http_notify.aclose()

    app = FastAPI(title="SecWatch for OPNsense",
                  version=VERSION, lifespan=lifespan)
    # §14 browser boundary. Added last = outermost, so a rejected host never
    # reaches the body buffer and every response carries the security headers.
    app.add_middleware(BodyLimitMiddleware)
    app.add_middleware(BrowserBoundaryMiddleware, allowed_hosts=resolved.allowed_hosts)
    app.state.ctx = ctx
    _register_routes(app, ctx)

    # Web UI: autoescape ON — DB/LLM/OPNsense text is untrusted, never |safe.
    from jinja2 import Environment, FileSystemLoader

    from app.ui import create_ui_router  # deferred: ui imports helpers from here
    templates = Jinja2Templates(env=Environment(
        loader=FileSystemLoader(str(Path(__file__).resolve().parent / "templates")),
        autoescape=True,
    ))
    app.state.templates = templates
    app.include_router(create_ui_router(templates))
    return app


def _register_routes(app: FastAPI, ctx: AppContext) -> None:

    # ---- health ----

    @app.get("/healthz")
    async def healthz():
        # No network calls here.
        return {
            "status": "ok",
            "version": VERSION,
            "llm_mode": ctx.settings.llm_mode,
            "monitor": ctx.monitor_status(),
        }

    # ---- monitor sessions (manual start/stop) ----

    @app.get("/api/monitor")
    async def monitor_state():
        return ctx.monitor_status()

    # Read-only status alias; same payload as /api/monitor.
    @app.get("/api/status")
    async def status_state():
        return ctx.monitor_status()

    @app.post("/api/monitor/start")
    async def monitor_start():
        return await perform_monitor_start(ctx)

    @app.post("/api/monitor/stop")
    async def monitor_stop():
        return await perform_monitor_stop(ctx)

    # ---- incidents ----

    @app.get("/api/incidents")
    async def list_incidents(
        severity: str | None = None,
        include_benign: bool = False,
        limit: int = Query(50, ge=1, le=500),
        offset: OffsetQuery = 0,
        session: str | None = None,
    ):
        return await query_incidents(
            ctx, severity=severity, include_benign=include_benign,
            limit=limit, offset=offset, session=session,
        )

    # NOTE: registered BEFORE /api/incidents/{incident_id} so "clear" isn't an int.
    @app.post("/api/incidents/clear")
    async def clear_incidents(
        severity: str | None = None,
        include_benign: bool = False,
        session: str | None = None,
        expected: int | None = Query(None, ge=0, le=MAX_SQLITE_INT),
    ):
        return await perform_clear_incidents(
            ctx, severity=severity, include_benign=include_benign,
            session=session, expected=expected,
        )

    @app.get("/api/incidents/{incident_id}")
    async def get_incident(incident_id: IdPath):
        return await _get_incident_or_404(ctx, incident_id)

    @app.delete("/api/incidents/{incident_id}")
    async def delete_incident(incident_id: IdPath):
        return await perform_dismiss_incident(ctx, incident_id)

    @app.post("/api/incidents/{incident_id}/deep")
    async def deep_dive(incident_id: IdPath):
        return await perform_deep_dive(ctx, incident_id)

    @app.post("/api/incidents/{incident_id}/reevaluate")
    async def reevaluate(incident_id: IdPath):
        return await perform_reevaluate(ctx, incident_id)

    # ---- audit ----

    @app.post("/api/audit")
    async def run_audit(body: AuditRequest):
        if ctx.audit_lock.locked() or ctx.audit_run.get("state") == "running":
            raise HTTPException(409, "an audit is already running")
        return {"audit_id": await perform_audit(ctx, body.mode)}

    @app.get("/api/audit")
    async def list_audits(limit: int = Query(20, ge=1, le=200)):
        return await ctx.audit.list_audits(limit=limit)

    # NOTE: registered BEFORE /api/audit/{audit_id} so "diff" isn't an int.
    @app.get("/api/audit/diff")
    async def diff_audits(a: IdQuery, b: IdQuery):
        try:
            return await ctx.audit.diff_audits(a, b)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from None

    @app.get("/api/audit/{audit_id}")
    async def get_audit(audit_id: IdPath):
        try:
            return await ctx.audit.get_audit(audit_id)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from None

    @app.delete("/api/audit/{audit_id}")
    async def delete_audit(audit_id: IdPath):
        try:
            await ctx.audit.delete_audit(audit_id)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from None
        return {"ok": True, "deleted": audit_id}

    @app.get("/api/rules/hits")
    async def api_rules_hits(hours: int = Query(24, ge=1, le=168)):
        payload = await rulehits.rules_hits_payload(ctx.db_path, hours=hours)
        return {
            "coverage": payload["coverage"],
            "rules": payload["rules"],
            "logging_off": payload["logging_off"],
            "no_traffic": payload["no_traffic"],
        }

    @app.get("/api/hosts")
    async def api_hosts(
        zone: str | None = None,
        state: str | None = None,
        q: str | None = Query(None, max_length=200),
        limit: int = Query(50, ge=1, le=500),
        offset: OffsetQuery = 0,
    ):
        if state and state.strip().lower() not in hosts.HOST_STATES:
            raise HTTPException(422, "state must be one of: new, learning, ready, quiet")
        payload = await hosts.query_hosts(
            ctx.db_path, zone=zone, state=state, q=q, limit=limit, offset=offset,
            min_windows=ctx.settings.host_baseline_min_windows,
            learning_hours=ctx.settings.host_learning_hours,
        )
        return {"summary": payload["summary"], "hosts": payload["hosts"]}

    # ---- telemetry (never raises; degrades to partial data) ----

    @app.get("/api/telemetry")
    async def telemetry():
        return await telemetry_snapshot(ctx)

    # ---- diagnostics (read-only connection check; /llm is opt-in) ----

    @app.get("/api/diagnostics")
    async def api_diagnostics():
        return await diagnostics_payload(ctx)

    @app.post("/api/diagnostics/llm")
    async def api_diagnostics_llm():
        return await diagnostics_payload(ctx, smoke=True)

    # ---- settings ----

    @app.get("/api/settings")
    async def get_settings_route():
        public = ctx.settings.public_dict()
        public["runtime"] = _runtime_block(ctx.settings)
        return public

    @app.post("/api/settings")
    async def update_settings(body: RuntimeSettings):
        runtime = await apply_runtime_updates(ctx, body.model_dump(exclude_none=True))
        return {"ok": True, "runtime": runtime}

    # ---- discord ----

    @app.post("/api/discord/test")
    async def discord_test():
        return await send_discord_test(ctx)


try:
    _startup_settings = get_settings()
except ValueError as exc:  # invalid environment: one clear line, no traceback
    raise SystemExit(str(exc)) from None
app = create_app(_startup_settings)