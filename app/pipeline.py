"""Stage 1 → 2A → 2B orchestration, incidents, suppression, Monitor loop.

Failure policy: an alert is NEVER lost to an LLM failure. On any Lemonade
error the incident is stored with severity="unknown" and Stage 1 flags only;
the notifier treats an `unknown` incident with a meaningful Stage 1 flag as
medium for the Discord threshold (see notifier.effective_rank).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import UTC, datetime

from app import db
from app.condenser import (
    Candidate,
    Condenser,
    RollingBaseline,
    WindowDigest,
    build_actor_digest,
    gatekeeper,
)
from app.config import Settings
from app.hosts import HostInventory, HostProfiler
from app.lemonade import (
    LemonadeClient,
    LemonadeError,
    LLMBudgetExceeded,
    LLMMockMiss,
)
from app.notifier import DiscordNotifier
from app.opnsense import FwEvent, ZoneMap
from app.prompts import (
    STAGE2A_SYSTEM,
    STAGE2B_SYSTEM,
    DeepAnalysis,
    FastVerdict,
    build_deep_user,
    build_fast_user,
)
from app.rulehits import RuleHitAggregator, flush_rule_hits

logger = logging.getLogger(__name__)

FAST_RETRY_DELAY_SEC = 2.0


class NotUnknownError(Exception):
    """Re-evaluate was requested for an incident that is not `unknown` (409)."""


class DigestMissingError(Exception):
    """The incident's window digest is gone (retention) — cannot rebuild the
    Stage 2A input (422)."""


class Pipeline:
    def __init__(
        self,
        settings: Settings,
        db_path: str,
        lem: LemonadeClient,
        notifier: DiscordNotifier,
    ):
        self.settings = settings
        self.db_path = db_path
        self.lem = lem
        self.notifier = notifier
        self._context: dict = {}  # last context, reused by manual deep dives
        self.last_window_id: int | None = None

    async def _call_fast(self, candidate: Candidate):
        user = build_fast_user(candidate, self._context)
        kwargs = {
            "max_tokens": self.settings.fast_max_tokens,
            "timeout": 30,
            "reasoning_effort": self.settings.fast_reasoning_effort,
        }
        try:
            return await self.lem.chat_json(
                self.settings.fast_model, STAGE2A_SYSTEM, user, FastVerdict, **kwargs
            )
        except (LLMBudgetExceeded, LLMMockMiss):
            raise
        except LemonadeError as exc:
            logger.warning(
                "fast model call failed (%s); retrying once", type(exc).__name__
            )
            await asyncio.sleep(FAST_RETRY_DELAY_SEC)
            return await self.lem.chat_json(
                self.settings.fast_model, STAGE2A_SYSTEM, user, FastVerdict, **kwargs
            )

    async def process_window(
        self,
        digest: WindowDigest,
        candidates: list[Candidate],
        context: dict | None = None,
        session_id: int | None = None,
    ) -> list[int]:
        started = time.perf_counter()
        self._context = context or {}
        self.last_window_id = None
        status = "evaluated" if candidates else "quiet"
        window_id = await db.execute(
            "INSERT INTO windows (start, end, mode, digest_json, flags_json, status,"
            " session_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                digest.window.start,
                digest.window.end,
                digest.window.mode,
                digest.model_dump_json(by_alias=True),
                json.dumps(digest.flags),
                status,
                session_id,
            ),
            db_path=self.db_path,
        )
        self.last_window_id = window_id
        incident_ids: list[int] = []
        budget_hit = False
        now = time.time()
        for candidate in candidates:
            # Benign re-eval cooldown: skip the LLM entirely unless the count
            # grew ≥3× since classification (§4).
            suppression = await db.fetchone(
                "SELECT last_eval_at, last_count FROM benign_suppression"
                " WHERE signature = ?",
                (candidate.signature,),
                db_path=self.db_path,
            )
            if (
                suppression is not None
                and now - suppression["last_eval_at"] < self.settings.benign_reeval_sec
                and candidate.count < 3 * suppression["last_count"]
            ):
                continue

            # Incident dedup (§7): a repeat of the same non-benign signature
            # within incident_dedup_sec bumps hit_count/last_seen — no LLM
            # call, no new row, no Discord send. `unknown` (LLM-failed)
            # incidents are NOT deduped: they deserve re-evaluation.
            # Dedup is SESSION-scoped: a new session never bumps an older
            # session's row, and legacy NULL-session rows never match.
            dedup_sql = (
                "SELECT id, hit_count FROM incidents WHERE signature = ? AND created_at >= ?"
                " AND fast_json IS NOT NULL AND severity != 'benign'"
            )
            dedup_params: list = [candidate.signature, now - self.settings.incident_dedup_sec]
            if session_id is not None:
                dedup_sql += " AND session_id = ?"
                dedup_params.append(session_id)
            dedup_sql += " ORDER BY created_at DESC LIMIT 1"
            existing = await db.fetchone(
                dedup_sql, tuple(dedup_params), db_path=self.db_path,
            )
            if existing is not None:
                await db.execute(
                    "UPDATE incidents SET hit_count = hit_count + 1, last_seen = ?"
                    " WHERE id = ?",
                    (now, existing["id"]),
                    db_path=self.db_path,
                )
                logger.info(
                    "incident dedup bump id=%d hit_count=%d",
                    existing["id"], existing["hit_count"] + 1,
                )
                continue

            verdict: FastVerdict | None = None
            fast_json = None
            error_class = None
            try:
                result = await self._call_fast(candidate)
                verdict = result.parsed
                fast_json = verdict.model_dump_json()
            except LLMBudgetExceeded as exc:
                budget_hit = True
                error_class = type(exc).__name__
            except LemonadeError as exc:  # LLMInvalidJSON, LLMMockMiss, transport
                error_class = type(exc).__name__

            if verdict is not None:
                severity = verdict.severity
                category = verdict.category
                confidence = verdict.confidence
                title = verdict.title or (
                    f"{verdict.category}: {candidate.src or 'window'}"
                )
                summary = verdict.summary
            else:
                # Never lose an alert: Stage 1 flags only, error CLASS only.
                severity = "unknown"
                category = None
                confidence = None
                title = ", ".join(candidate.flags) or "window evaluation"
                summary = (
                    f"Stage 1 flags: {', '.join(candidate.flags) or 'none'}."
                    f" LLM evaluation failed: {error_class}"
                )

            incident_id = await db.execute(
                "INSERT INTO incidents (window_id, signature, src_ip, severity,"
                " category, confidence, title, summary, fast_json, created_at,"
                " last_seen, session_id)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    window_id, candidate.signature, candidate.src, severity,
                    category, confidence, title, summary, fast_json, now, now,
                    session_id,
                ),
                db_path=self.db_path,
            )
            incident_ids.append(incident_id)
            logger.info(
                "incident created id=%d severity=%s category=%s src_ip=%s signature=%s",
                incident_id, severity, category, candidate.src, candidate.signature[:8],
            )

            if severity == "benign":
                await db.execute(
                    "INSERT INTO benign_suppression (signature, last_eval_at, last_count)"
                    " VALUES (?, ?, ?)"
                    " ON CONFLICT(signature) DO UPDATE SET"
                    " last_eval_at = excluded.last_eval_at, last_count = excluded.last_count",
                    (candidate.signature, now, candidate.count),
                    db_path=self.db_path,
                )
                continue  # stored for the audit trail, no notification

            if severity in ("high", "critical") or (
                verdict is not None and verdict.escalate_to_deep
            ):
                try:
                    await self.deep_dive(incident_id)
                except LemonadeError as exc:
                    # Deep failure must not kill the fast-verdict alert.
                    logger.warning(
                        "deep dive failed for incident %d (%s)",
                        incident_id, type(exc).__name__,
                    )

            incident = await db.fetchone(
                "SELECT * FROM incidents WHERE id = ?",
                (incident_id,),
                db_path=self.db_path,
            )
            if incident is not None:
                incident["flags"] = candidate.flags
                incident["src_zone"] = candidate.zone
                await self.notifier.maybe_send(incident)

        if budget_hit:
            status = "skipped_budget"
            await db.execute(
                "UPDATE windows SET status = 'skipped_budget' WHERE id = ?",
                (window_id,),
                db_path=self.db_path,
            )
        # One line per closed window (§14). Counts and Stage 1 flag NAMES only —
        # never raw log lines, prompts or model text.
        logger.info(
            "window closed id=%d mode=%s events=%d flows=%d candidates=%d flags=%s"
            " status=%s elapsed_ms=%.1f",
            window_id, digest.window.mode,
            digest.totals.pass_count + digest.totals.block_count,
            len(digest.flows), len(candidates), ",".join(digest.flags) or "-",
            status, (time.perf_counter() - started) * 1000,
        )
        return incident_ids

    async def deep_dive(self, incident_id: int) -> DeepAnalysis:
        """Stage 2B. Safe to call manually (UI button): everything is loaded
        from the DB, including ≤10 prior incidents for the same src in 24 h."""
        started = time.perf_counter()
        incident = await db.fetchone(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,), db_path=self.db_path
        )
        if incident is None:
            raise ValueError(f"incident {incident_id} not found")
        digest_full = None
        window = await db.fetchone(
            "SELECT digest_json FROM windows WHERE id = ?",
            (incident["window_id"],),
            db_path=self.db_path,
        )
        if window is not None and window["digest_json"]:
            digest_full = WindowDigest.model_validate_json(window["digest_json"])
        src = incident["src_ip"]
        if digest_full is not None and src is not None:
            candidate_digest = digest_full.model_copy(deep=True)
            candidate_digest.flows = [f for f in candidate_digest.flows if f.src == src]
            candidate_digest.per_src = [p for p in candidate_digest.per_src if p.src == src]
            candidate_digest.auth_bursts = [
                b for b in candidate_digest.auth_bursts if b.src == src
            ]
            samples = [line for line in digest_full.samples if f" {src}:" in line][:5]
        else:
            candidate_digest = digest_full or {}
            samples = (digest_full.samples[:5] if digest_full else [])
        fast = json.loads(incident["fast_json"]) if incident["fast_json"] else None
        # Direct indexed query (src_ip, created_at) — §7.
        history = await db.fetchall(
            "SELECT created_at, severity, category, title, summary, signature"
            " FROM incidents WHERE src_ip = ? AND created_at >= ? AND id != ?"
            " ORDER BY created_at DESC LIMIT 10",
            (src, time.time() - 86400, incident_id),
            db_path=self.db_path,
        ) if src is not None else []
        incident_payload = {
            k: incident[k]
            for k in ("signature", "src_ip", "severity", "category",
                      "confidence", "title", "summary", "created_at")
        }
        user = build_deep_user(
            incident_payload, candidate_digest, fast, samples, history, self._context
        )
        result = await self.lem.chat_json(
            self.settings.deep_model,
            STAGE2B_SYSTEM,
            user,
            DeepAnalysis,
            max_tokens=self.settings.deep_max_tokens,
            timeout=self.settings.deep_timeout_sec,
            reasoning_effort=self.settings.deep_reasoning_effort,
        )
        await db.execute(
            "UPDATE incidents SET deep_json = ?, deep_at = ? WHERE id = ?",
            (result.parsed.model_dump_json(), time.time(), incident_id),
            db_path=self.db_path,
        )
        logger.info(
            "deep dive finished id=%d ms=%.1f",
            incident_id, (time.perf_counter() - started) * 1000,
        )
        return result.parsed

    async def reevaluate(self, incident_id: int) -> FastVerdict:
        """Stage 2A retry for an `unknown` incident (§15: Lemonade was down).
        Rebuilds the input from the STORED window digest with the same builder
        as the live path, then updates the SAME row and applies the normal
        follow-ups. On any LemonadeError the row is left untouched."""
        started = time.perf_counter()
        incident = await db.fetchone(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,), db_path=self.db_path
        )
        if incident is None:
            raise ValueError(f"incident {incident_id} not found")
        if incident["severity"] != "unknown":
            raise NotUnknownError(f"incident {incident_id} is not unknown")
        window = await db.fetchone(
            "SELECT digest_json, flags_json FROM windows WHERE id = ?",
            (incident["window_id"],),
            db_path=self.db_path,
        )
        if window is None or not window["digest_json"]:
            raise DigestMissingError(f"window digest missing for incident {incident_id}")
        digest_full = WindowDigest.model_validate_json(window["digest_json"])
        try:
            flags = json.loads(window["flags_json"] or "[]")
        except ValueError:
            flags = []
        src = incident["src_ip"]
        if src is not None:
            actor_flows = [f for f in digest_full.flows if f.src == src]
            actor_digest = build_actor_digest(
                digest_full, src, actor_flows, flags, self.settings.top_flows
            )
            row = next((p for p in digest_full.per_src if p.src == src), None)
            zone = row.zone if row is not None else "UNKNOWN"
            count = (row.blocks + row.passes) if row is not None else (
                digest_full.totals.block_count + digest_full.totals.pass_count
            )
            samples = [line for line in digest_full.samples if f" {src}:" in line][
                : self.settings.attach_raw_lines
            ]
        else:  # whole-window candidate (§4 ALWAYS_EVALUATE)
            actor_digest = digest_full.model_copy(deep=True)
            actor_digest.flags = sorted(flags)
            zone = "UNKNOWN"
            count = digest_full.totals.block_count + digest_full.totals.pass_count
            samples = digest_full.samples[: self.settings.attach_raw_lines]
        candidate = Candidate(
            src=src, zone=zone, flags=sorted(flags), count=count,
            signature=incident["signature"], digest=actor_digest, samples=samples,
        )
        result = await self._call_fast(candidate)
        verdict = result.parsed
        now = time.time()
        await db.execute(
            "UPDATE incidents SET severity = ?, category = ?, confidence = ?,"
            " title = ?, summary = ?, fast_json = ? WHERE id = ?",
            (
                verdict.severity, verdict.category, verdict.confidence,
                verdict.title or f"{verdict.category}: {src or 'window'}",
                verdict.summary, verdict.model_dump_json(), incident_id,
            ),
            db_path=self.db_path,
        )
        logger.info(
            "incident reevaluated id=%d severity=unknown->%s ms=%.1f",
            incident_id, verdict.severity, (time.perf_counter() - started) * 1000,
        )

        # Normal follow-ups, same as the live path (§4/§7).
        if verdict.severity == "benign":
            await db.execute(
                "INSERT INTO benign_suppression (signature, last_eval_at, last_count)"
                " VALUES (?, ?, ?)"
                " ON CONFLICT(signature) DO UPDATE SET"
                " last_eval_at = excluded.last_eval_at, last_count = excluded.last_count",
                (candidate.signature, now, candidate.count),
                db_path=self.db_path,
            )
            return verdict

        if verdict.severity in ("high", "critical") or verdict.escalate_to_deep:
            try:
                await self.deep_dive(incident_id)
            except LemonadeError as exc:
                logger.warning(
                    "deep dive failed for incident %d (%s)",
                    incident_id, type(exc).__name__,
                )
        updated = await db.fetchone(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,), db_path=self.db_path
        )
        if updated is not None:
            updated["flags"] = candidate.flags
            updated["src_zone"] = candidate.zone
            await self.notifier.maybe_send(updated)
        return verdict


class Monitor:
    """Background poll loop. `source` yields new FwEvents per poll (the real
    implementation wraps opn.firewall_log_since; replay injects its own).
    `context_source` refreshes the ZoneMap every context_refresh_sec. Source
    exceptions are logged and retried with backoff — the loop never dies.

    `prime` (§14, optional) fetches once and DISCARDS the events, advancing only
    the source's cursor/seen-digest set. It runs on monitor start and at every
    sample-window start, so historical backlog is never evaluated. Injected
    sources without a prime callback (replay) are unaffected."""

    def __init__(
        self,
        settings: Settings,
        db_path: str,
        source,
        context_source,
        pipeline: Pipeline,
        *,
        clock=time.monotonic,
        sleep=asyncio.sleep,
        opn=None,
        prime=None,
        session_id: int | None = None,
    ):
        self.settings = settings
        self.db_path = db_path
        self.session_id = session_id
        self.source = source
        self.context_source = context_source
        self.prime_source = prime
        self.pipeline = pipeline
        self.clock = clock
        self.sleep = sleep
        self.opn = opn  # optional real client, only read for last_fetch_gap
        self.baseline = RollingBaseline(
            settings.baseline_windows, settings.baseline_cold_start
        )
        self.zone_map: ZoneMap | None = None
        self.condenser: Condenser | None = None
        self.rule_hits = RuleHitAggregator()
        self.hosts = HostInventory(db_path, settings)
        self.profiler = HostProfiler(db_path, settings)
        self._stop = False
        self._failures = 0
        # §15: any source poll failure during the current window marks it as
        # a poll gap — catch-up counts must not look like anomalies.
        self._poll_gap = False
        self._last_context_refresh: float | None = None
        self._window_start_dt: datetime | None = None

    def stop(self) -> None:
        self._stop = True

    async def prime(self) -> None:
        """Discard the backlog: advance the cursor without ingesting (§14).
        Failures count toward the poll backoff, exactly like a failed tick."""
        if self.prime_source is None:
            return
        try:
            events = await self.prime_source()
        except Exception as exc:
            self._failures += 1
            logger.warning(
                "firewall log prime failed (%s); retrying with backoff",
                type(exc).__name__,
            )
            return
        logger.info("firewall log cursor primed (discarded_events=%d)", len(events or ()))

    async def _ensure_context(self) -> bool:
        """Refresh the ZoneMap when due. On failure keep the previous map
        (exception CLASS only in the log) and count toward the backoff.
        Returns True if a usable zone map/condenser exists."""
        now = self.clock()
        if (
            self.zone_map is None
            or now - self._last_context_refresh >= self.settings.context_refresh_sec
        ):
            try:
                zone_map = await self.context_source()
            except Exception as exc:
                self._failures += 1
                logger.warning(
                    "context refresh failed (%s); %s",
                    type(exc).__name__,
                    "keeping previous zone map" if self.zone_map is not None
                    else "no zone map yet — skipping until OPNsense recovers",
                )
                return self.zone_map is not None
            self.zone_map = zone_map
            self._last_context_refresh = now
            if self.condenser is None:
                self.condenser = Condenser(self.settings, self.zone_map)
                self._window_start_dt = datetime.now(UTC)
            else:
                # Swap zones only — accumulated events must survive refresh.
                self.condenser.zone_map = self.zone_map
        return True

    async def tick(self) -> None:
        """One poll → ingest. Never raises on source or context errors."""
        if not await self._ensure_context():
            return  # no zone map yet: skip gracefully, backoff already counted
        try:
            events: list[FwEvent] = await self.source()
            self.condenser.ingest(events)
            try:
                self.rule_hits.add(events)
            except Exception as exc:
                logger.warning(
                    "rule hit aggregation failed (%s)", type(exc).__name__
                )
            self._failures = 0
        except Exception as exc:
            self._failures += 1
            self._poll_gap = True
            logger.warning(
                "firewall log poll failed (%s); retrying with backoff",
                type(exc).__name__,
            )

    async def close_and_process(self) -> list[int]:
        if not await self._ensure_context() or self.condenser is None:
            return []  # no context yet: no window closed, no crash
        start_dt = self._window_start_dt
        end_dt = datetime.now(UTC)
        self._window_start_dt = end_dt
        poll_gap = self._poll_gap
        self._poll_gap = False
        digest = self.condenser.close_window(
            start_dt, end_dt, self.baseline, self.settings.condense_mode
        )
        if poll_gap:
            # §15: suppress block_count_anomaly in the gatekeeper and skip the
            # baseline update below — the catch-up count is not comparable.
            digest.notes.append("poll_gap")
        if getattr(self.opn, "last_fetch_gap", False):
            digest.notes.append("event_gap")
            self.opn.last_fetch_gap = False
        # Host behaviour flags are evaluated BEFORE the gatekeeper, from
        # the profile as of the previous windows (learned in the finally below).
        # Any profiler failure → no extra flags, window proceeds unchanged.
        extra_flags: dict[str, list[str]] | None = None
        if self.settings.host_tracking:
            try:
                extra_flags = await self.profiler.evaluate(
                    digest, self.zone_map, end_dt.timestamp()
                ) or None
            except Exception as exc:
                extra_flags = None
                logger.warning(
                    "host profile evaluation failed (%s)", type(exc).__name__
                )
        candidates = gatekeeper(
            digest, self.settings, self.zone_map, self.baseline,
            extra_flags=extra_flags,
        )
        context = {
            "topology": self.zone_map.topology,
            "known_hosts": self.zone_map.hosts,
        }
        try:
            incident_ids = await self.pipeline.process_window(
                digest, candidates, context, session_id=self.session_id
            )
        except Exception as exc:
            logger.error("window processing failed (%s)", type(exc).__name__)
            incident_ids = []
        finally:
            # Baseline updated only AFTER evaluation, or a spike hides itself.
            # Poll-gap windows are skipped entirely (§15).
            if not poll_gap:
                self.baseline.update(digest.totals.block_count)
            try:
                await flush_rule_hits(
                    self.db_path,
                    self.rule_hits.drain(),
                    session_id=self.session_id,
                    window_id=getattr(self.pipeline, "last_window_id", None),
                    ts=end_dt.timestamp(),
                )
            except Exception as exc:
                logger.warning("rule hits flush failed (%s)", type(exc).__name__)
            if self.settings.host_tracking:
                try:
                    await self.hosts.record_window(
                        self.zone_map,
                        digest,
                        notifier=getattr(self.pipeline, "notifier", None),
                        now=end_dt.timestamp(),
                    )
                except Exception as exc:
                    logger.warning("host inventory update failed (%s)", type(exc).__name__)
                # Learned AFTER evaluation (never for poll-gap windows,
                # like the baseline), so a new behaviour is flagged in its
                # first window instead of hiding inside its own profile.
                if not poll_gap:
                    try:
                        await self.profiler.learn(
                            digest, self.zone_map, now=end_dt.timestamp()
                        )
                    except Exception as exc:
                        logger.warning(
                            "host profile learning failed (%s)", type(exc).__name__
                        )
        return incident_ids

    async def _poll_sleep(self) -> None:
        # Exponential backoff on consecutive source failures, capped at 8×.
        delay = self.settings.poll_sec * min(2 ** self._failures, 8)
        await self.sleep(delay)

    async def run(self) -> None:
        self._stop = False
        await self._ensure_context()
        await self.prime()
        if self.settings.condense_mode == "window":
            window_started = self.clock()
            while not self._stop:
                await self.tick()
                if self._stop:
                    break
                if self.clock() - window_started >= self.settings.window_sec:
                    await self.close_and_process()
                    window_started = self.clock()
                await self._poll_sleep()
        else:  # sample: sleep interval → poll for duration → close
            while not self._stop:
                await self.sleep(self.settings.sample_interval_sec)
                if self._stop:
                    break
                # Every sample starts from "now" (§14): drop what accumulated
                # since the previous sample before the sample clock starts.
                await self.prime()
                self._window_start_dt = datetime.now(UTC)
                sample_end = self.clock() + self.settings.sample_duration_sec
                while not self._stop:
                    await self.tick()
                    remaining = sample_end - self.clock()
                    if remaining <= 0 or self._stop:
                        break
                    await self.sleep(min(self.settings.poll_sec, remaining))
                if self._stop:
                    break
                await self.close_and_process()