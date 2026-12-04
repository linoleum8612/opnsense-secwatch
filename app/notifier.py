"""Discord webhook notifications with per-signature cooldown (§7).

Never raises into the pipeline. The webhook URL is a secret: it must never
appear in logs or exception text (httpx exception strings include the URL,
so only exception TYPE names are ever logged).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time

import httpx

from app import db
from app.config import Settings

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"benign": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

EMBED_COLORS = {
    "low": 0x3498DB,
    "medium": 0xF1C40F,
    "high": 0xE67E22,
    "critical": 0xE74C3C,
    "unknown": 0x95A5A6,
}

# Host behaviour flags: incidents carrying one of these always notify
# Discord (bypass DISCORD_MIN_SEVERITY when HOST_ALERTS_DISCORD is on; the
# per-signature cooldown still applies).
HOST_ALERT_FLAGS = frozenset({"new_dest_port", "host_fanout"})

# Stage 1 flags that justify treating an unclassified ("unknown") incident as
# medium for the Discord threshold — an LLM failure must never silently drop a
# real detection (failure policy, pipeline).
UNKNOWN_MEDIUM_FLAGS = frozenset(
    {
        "port_scan",
        "host_sweep",
        "auth_burst",
        "outbound_lan_block_spike",
        "risky_egress",
        "new_dest_port",
        "host_fanout",
    }
)


def effective_rank(severity: str, flags: list[str] | None) -> int:
    """Rank for threshold/cooldown decisions. `unknown` (LLM failed) with a
    meaningful Stage 1 flag is treated as medium so alerts are not lost."""
    if severity == "unknown":
        if any(f in UNKNOWN_MEDIUM_FLAGS for f in flags or []):
            return SEVERITY_RANK["medium"]
        return -1
    return SEVERITY_RANK.get(severity, -1)


def _clip(text: str, limit: int) -> str:
    text = text or ""
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_embed(incident: dict) -> dict:
    severity = incident.get("severity") or "unknown"
    title = _clip(f"[{severity.upper()}] {incident.get('title') or ''}", 256)
    source = incident.get("src_ip") or "window"
    extras = [x for x in (incident.get("src_zone"), incident.get("src_host")) if x]
    if extras:
        source = f"{source} ({', '.join(extras)})"
    fields = [
        {"name": "Severity", "value": severity, "inline": True},
        {"name": "Category", "value": incident.get("category") or "n/a", "inline": True},
        {
            "name": "Confidence",
            "value": (
                f"{incident['confidence']:.2f}"
                if incident.get("confidence") is not None else "n/a"
            ),
            "inline": True,
        },
        {"name": "Source", "value": _clip(source, 1024), "inline": True},
        {"name": "Flags", "value": _clip(", ".join(incident.get("flags") or []) or "none", 1024)},
    ]
    deep = incident.get("deep_json")
    if isinstance(deep, str) and deep:
        try:
            deep = json.loads(deep)
        except ValueError:
            deep = None
    if isinstance(deep, dict):
        if deep.get("root_cause"):
            fields.append({"name": "Root cause", "value": _clip(str(deep["root_cause"]), 1024)})
        steps = deep.get("manual_remediation") or []
        if steps and isinstance(steps[0], dict):
            first = steps[0]
            fields.append({
                "name": "First remediation step",
                "value": _clip(f"{first.get('where', '')}: {first.get('action', '')}", 1024),
            })
    return {
        "title": title,
        "description": _clip(incident.get("summary") or "", 4096),
        "color": EMBED_COLORS.get(severity, EMBED_COLORS["unknown"]),
        "fields": [{**f, "value": _clip(str(f["value"]), 1024)} for f in fields],
    }


MAX_NEW_DEVICE_EMBED_ITEMS = 10


def _format_new_device_line(host: dict) -> str:
    ip = host.get("ip") or "unknown"
    hostname = (host.get("hostname") or "").strip()
    mac = (host.get("mac") or "").strip() or "unknown MAC"
    vendor = (host.get("vendor") or "").strip()
    zone = (host.get("zone") or "").strip() or "unknown zone"
    source = (host.get("first_source") or "").strip() or "unknown"
    name_part = f" ({hostname})" if hostname else ""
    vendor_part = f" · {vendor}" if vendor else ""
    return f"• **{ip}**{name_part} — `{mac}`{vendor_part} · {zone} · via {source}"


def build_new_devices_embed(hosts: list[dict]) -> dict:
    total = len(hosts)
    title = (
        "New device detected on network"
        if total == 1
        else f"{total} new devices detected on network"
    )
    lines = [_format_new_device_line(h) for h in hosts[:MAX_NEW_DEVICE_EMBED_ITEMS]]
    if total > MAX_NEW_DEVICE_EMBED_ITEMS:
        lines.append(f"and {total - MAX_NEW_DEVICE_EMBED_ITEMS} more")
    return {
        "title": _clip(title, 256),
        "description": _clip("\n".join(lines), 4096),
        "color": EMBED_COLORS["low"],
    }


class DiscordNotifier:
    def __init__(
        self,
        settings: Settings,
        db_path: str,
        http: httpx.AsyncClient | None = None,
    ):
        self.settings = settings
        self.db_path = db_path
        self._owns_http = http is None
        self._http = http or httpx.AsyncClient(timeout=30.0)

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()

    def _webhook(self) -> str:
        return self.settings.discord_webhook_url.get_secret_value()

    async def _post(self, payload: dict) -> tuple[bool, str]:
        """POST once; on HTTP 429 honor retry_after and retry exactly once.
        Returns (ok, status-message) — message never contains the URL."""
        url = self._webhook()
        for attempt in (1, 2):
            try:
                response = await self._http.post(url, json=payload)
            except httpx.HTTPError as exc:
                # str(exc) would contain the webhook URL — type name only.
                logger.warning("Discord send failed (%s)", type(exc).__name__)
                return False, f"send failed ({type(exc).__name__})"
            if response.status_code == 429 and attempt == 1:
                try:
                    retry_after = float(response.json().get("retry_after", 1))
                except (ValueError, TypeError, AttributeError):
                    retry_after = 1.0
                logger.info("Discord rate limited; retrying after %.2fs", retry_after)
                await asyncio.sleep(max(retry_after, 0.0))
                continue
            if 200 <= response.status_code < 300:
                return True, "sent"
            logger.warning("Discord webhook returned HTTP %d", response.status_code)
            return False, f"HTTP {response.status_code}"
        return False, "rate limited"

    async def maybe_send(self, incident: dict) -> bool:
        if not self._webhook():
            return False
        severity = incident.get("severity") or "unknown"
        flags = incident.get("flags") or []
        rank = effective_rank(severity, flags)
        min_rank = SEVERITY_RANK.get(self.settings.discord_min_severity, SEVERITY_RANK["high"])
        # Only host behaviour flags bypass the severity threshold; the
        # cooldown below is unchanged and every other incident still respects it.
        host_alert = self.settings.host_alerts_discord and any(
            f in HOST_ALERT_FLAGS for f in flags
        )
        if rank < min_rank and not host_alert:
            return False
        signature = incident.get("signature") or ""
        now = time.time()
        row = await db.fetchone(
            "SELECT last_sent_at, last_severity FROM notif_cooldown WHERE signature = ?",
            (signature,),
            db_path=self.db_path,
        )
        if row is not None:
            in_cooldown = now - row["last_sent_at"] < self.settings.discord_cooldown_sec
            # A severity INCREASE (e.g. high→critical) bypasses the cooldown.
            escalated = rank > SEVERITY_RANK.get(row["last_severity"], -1)
            if in_cooldown and not escalated:
                return False
        ok, _ = await self._post({"embeds": [build_embed(incident)]})
        if not ok:
            return False
        await db.execute(
            "INSERT INTO notif_cooldown (signature, last_sent_at, last_severity)"
            " VALUES (?, ?, ?)"
            " ON CONFLICT(signature) DO UPDATE SET"
            " last_sent_at = excluded.last_sent_at, last_severity = excluded.last_severity",
            (signature, now, severity),
            db_path=self.db_path,
        )
        if incident.get("id") is not None:
            await db.execute(
                "UPDATE incidents SET discord_sent_at = ? WHERE id = ?",
                (now, incident["id"]),
                db_path=self.db_path,
            )
        return True

    async def send_new_devices(self, hosts: list[dict]) -> bool:
        """Send one batched embed for newly discovered internal devices.
        Bypasses discord_min_severity and incident cooldown; never raises."""
        if not self._webhook() or not hosts:
            return False
        ok, _ = await self._post({"embeds": [build_new_devices_embed(hosts)]})
        return ok

    async def send_test(self) -> tuple[bool, str]:
        if not self._webhook():
            return False, "webhook not configured"
        payload = {
            "embeds": [{
                "title": "SecWatch for OPNsense — test notification",
                "description": "If you can read this, the Discord webhook works.",
                "color": EMBED_COLORS["low"],
            }]
        }
        ok, message = await self._post(payload)
        return ok, message