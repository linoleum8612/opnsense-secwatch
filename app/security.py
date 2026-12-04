"""Browser-boundary defences (ARCHITECTURE §14) — pure ASGI, no dependencies.

v1 has no authentication, so the UI/API is protected at the browser boundary:

* **Host allowlist** — IP literals, ``localhost``, ``host.docker.internal`` and
  ``ALLOWED_HOSTS`` entries only. Any other hostname gets 400, which defeats DNS
  rebinding (an attacker needs a hostname to point at the victim's loopback).
  ``/healthz`` is exempt so the Docker healthcheck always works.
* **Same-origin check** on POST/PUT/PATCH/DELETE — ``Origin``/``Referer`` must
  match ``Host`` and ``Sec-Fetch-Site: cross-site`` is rejected (CSRF). Requests
  with none of those headers (curl, server-to-server, tests) are allowed.
* **Response headers** — nosniff / DENY / no-referrer / COOP on every response,
  ``Cache-Control: no-store`` on API + partials, and a CSP on HTML pages that
  allows exactly the two CDN scripts the UI loads and its one inline script.

Also home to the request-body cap (:class:`BodyLimitMiddleware`), which keeps a
malicious or buggy client from streaming an unbounded body into memory.
"""

from __future__ import annotations

import ipaddress
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Path as PathParam
from fastapi import Query

_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_ALWAYS_ALLOWED_HOSTS = frozenset({"localhost", "host.docker.internal"})
_HEALTH_PATH = "/healthz"

HOST_REJECTED = "Host not allowed — set ALLOWED_HOSTS"
ORIGIN_REJECTED = "Cross-origin request blocked"
BODY_TOO_LARGE = "Request body too large"

MAX_BODY_BYTES = 1024 * 1024  # 1 MB: JSON settings/audit requests are tiny

# API input bounds. SQLite integers are signed 64-bit: a wider value raises
# OverflowError inside the driver and would surface as a 500, so it is rejected
# as 422 by validation first. Defined here (not in main) so both the JSON routes
# and the UI partials can annotate with the SAME module-level types — FastAPI
# resolves `from __future__ import annotations` strings against module globals.
MAX_SQLITE_INT = 2**63 - 1
MAX_OFFSET = 1_000_000
IdPath = Annotated[int, PathParam(ge=1, le=MAX_SQLITE_INT)]
IdQuery = Annotated[int, Query(ge=1, le=MAX_SQLITE_INT)]
OffsetQuery = Annotated[int, Query(ge=0, le=MAX_OFFSET)]

CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://unpkg.com; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


def host_name(host: str) -> str:
    """``Host``/netloc → bare hostname or IP literal (port stripped).

    Handles ``1.2.3.4:8080``, ``[::1]:8080``, bare ``::1`` and ``name:port``.
    """
    host = (host or "").strip().lower()
    if host.startswith("["):
        end = host.find("]")
        return host[1:end] if end != -1 else ""
    if host.count(":") == 1:
        return host.split(":", 1)[0]
    return host  # hostname, IPv4, or a bare IPv6 literal


def host_allowed(host: str, allowed: frozenset[str]) -> bool:
    name = host_name(host)
    if not name:
        return False
    if name in _ALWAYS_ALLOWED_HOSTS or name in allowed:
        return True
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def same_origin(headers: dict[str, str], host: str) -> bool:
    """True when a state-changing request is not cross-origin.

    Header-less clients are allowed by design (no auth in v1; the Host
    allowlist is what stops a rebound browser).
    """
    if headers.get("sec-fetch-site", "").strip().lower() == "cross-site":
        return False
    expected = (host or "").strip().lower()
    origin = headers.get("origin")
    if origin is not None:
        return urlsplit(origin).netloc.lower() == expected and bool(expected)
    referer = headers.get("referer")
    if referer is not None:
        return urlsplit(referer).netloc.lower() == expected and bool(expected)
    return True


def _headers_dict(scope) -> dict[str, str]:
    return {
        key.decode("latin-1").lower(): value.decode("latin-1")
        for key, value in scope.get("headers") or ()
    }


def _response_headers(path: str, content_type: str) -> list[tuple[bytes, bytes]]:
    extra = [
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"no-referrer"),
        (b"cross-origin-opener-policy", b"same-origin"),
    ]
    if path.startswith("/api/") or path.startswith("/partials/"):
        extra.append((b"cache-control", b"no-store"))
    if content_type.lower().startswith("text/html"):
        extra.append((b"content-security-policy", CSP.encode("latin-1")))
    return extra


async def _plain_text(send, status: int, message: str, path: str) -> None:
    body = message.encode("utf-8")
    headers = [(b"content-type", b"text/plain; charset=utf-8"),
               (b"content-length", str(len(body)).encode("ascii"))]
    headers += _response_headers(path, "text/plain")
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class BrowserBoundaryMiddleware:
    """Host allowlist + same-origin check + security response headers."""

    def __init__(self, app, allowed_hosts: str = ""):
        self.app = app
        self.allowed_hosts = frozenset(
            host_name(entry) for entry in (allowed_hosts or "").split(",") if entry.strip()
        )

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        headers = _headers_dict(scope)
        host = headers.get("host", "")
        if path != _HEALTH_PATH and not host_allowed(host, self.allowed_hosts):
            await _plain_text(send, 400, HOST_REJECTED, path)
            return
        if scope["method"] in _STATE_CHANGING and not same_origin(headers, host):
            await _plain_text(send, 403, ORIGIN_REJECTED, path)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                raw = list(message.get("headers") or ())
                content_type = next(
                    (value.decode("latin-1") for key, value in raw
                     if key.lower() == b"content-type"),
                    "",
                )
                extra = _response_headers(path, content_type)
                present = {key.lower() for key, _ in extra}
                raw = [(key, value) for key, value in raw if key.lower() not in present]
                message = {**message, "headers": raw + extra}
            await send(message)

        await self.app(scope, receive, send_with_headers)


class BodyLimitMiddleware:
    """Reject request bodies over ``max_bytes`` with 413 (never a 500).

    Content-Length is checked up front; a chunked body is buffered up to the
    cap and rejected as soon as it is exceeded, then replayed to the app.
    """

    def __init__(self, app, max_bytes: int = MAX_BODY_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in _STATE_CHANGING:
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        headers = _headers_dict(scope)
        length = headers.get("content-length")
        if length is not None:
            try:
                if int(length) > self.max_bytes:
                    await _plain_text(send, 413, BODY_TOO_LARGE, path)
                    return
            except ValueError:
                await _plain_text(send, 400, "Invalid Content-Length", path)
                return
        elif "transfer-encoding" not in headers:
            await self.app(scope, receive, send)
            return

        body = b""
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            if len(body) > self.max_bytes:
                await _plain_text(send, 413, BODY_TOO_LARGE, path)
                return
            if not message.get("more_body", False):
                break

        delivered = False

        async def replay():
            nonlocal delivered
            if delivered:
                return {"type": "http.disconnect"}
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)