"""A2 (§14): Host allowlist, same-origin CSRF check, security response headers.

Fully offline: TestClient against a real create_app (temp DB, mock LLM).
"""

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.security import (
    CSP,
    HOST_REJECTED,
    ORIGIN_REJECTED,
    host_allowed,
    host_name,
    same_origin,
)


@pytest.fixture
def make_app(make_settings, db_path):
    def _make(**settings_kw):
        return create_app(
            make_settings(db_path=db_path, **settings_kw), start_background=False
        )

    return _make


# ---- pure helpers ----

@pytest.mark.parametrize(
    "host,expected",
    [
        ("127.0.0.1", True),
        ("127.0.0.1:8080", True),
        ("192.168.1.50:8080", True),
        ("[::1]:8080", True),
        ("::1", True),
        ("[2001:db8::1]:8080", True),
        ("localhost", True),
        ("LOCALHOST:8080", True),
        ("host.docker.internal", True),
        ("host.docker.internal:8080", True),
        ("evil.example", False),
        ("evil.example:8080", False),
        ("", False),
        ("10.0.0.1.evil.example", False),
    ],
)
def test_host_allowed_matrix(host, expected):
    assert host_allowed(host, frozenset()) is expected


def test_host_name_strips_ports_and_brackets():
    assert host_name("[::1]:8080") == "::1"
    assert host_name("example.lan:8080") == "example.lan"
    assert host_name("  LocalHost  ") == "localhost"
    assert host_name("[broken") == ""


def test_allowlist_entries_only_add_named_hosts(make_app):
    app = make_app(allowed_hosts="secwatch.lan, other.lan")
    with TestClient(app) as client:
        assert client.get("/", headers={"host": "secwatch.lan"}).status_code == 200
        assert client.get("/", headers={"host": "other.lan:8080"}).status_code == 200
        assert client.get("/", headers={"host": "secwatch.lan.evil"}).status_code == 400


@pytest.mark.parametrize(
    "headers,expected",
    [
        ({}, True),                                     # curl / server-to-server
        ({"origin": "http://fw.lan:8080"}, True),
        ({"origin": "http://evil.example"}, False),
        ({"origin": "null"}, False),
        ({"referer": "http://fw.lan:8080/settings"}, True),
        ({"referer": "http://evil.example/x"}, False),
        ({"origin": "http://fw.lan:8080", "sec-fetch-site": "cross-site"}, False),
        ({"sec-fetch-site": "cross-site"}, False),
        ({"sec-fetch-site": "same-origin"}, True),
        # Origin wins over a same-origin Referer.
        ({"origin": "http://evil.example", "referer": "http://fw.lan:8080/"}, False),
    ],
)
def test_same_origin_matrix(headers, expected):
    assert same_origin(headers, "fw.lan:8080") is expected


# ---- Host allowlist over HTTP ----

@pytest.mark.parametrize("host", ["127.0.0.1:8080", "[::1]:8080", "localhost:8080",
                                  "host.docker.internal", "192.168.1.50"])
def test_allowed_hosts_over_http(make_app, host):
    app = make_app()
    with TestClient(app) as client:
        response = client.get("/", headers={"host": host})
        assert response.status_code == 200


def test_rebound_hostname_rejected_but_healthz_exempt(make_app):
    app = make_app()
    with TestClient(app) as client:
        response = client.get("/", headers={"host": "evil.example"})
        assert response.status_code == 400
        assert response.text == HOST_REJECTED
        assert response.headers["content-type"].startswith("text/plain")
        # the Docker healthcheck probes 127.0.0.1 and must never be locked out
        health = client.get("/healthz", headers={"host": "evil.example"})
        assert health.status_code == 200
        assert health.json()["status"] == "ok"


def test_rejected_host_post_is_also_blocked(make_app):
    app = make_app()
    with TestClient(app) as client:
        response = client.post("/api/settings", json={"window_sec": 120},
                               headers={"host": "evil.example"})
        assert response.status_code == 400
        assert response.text == HOST_REJECTED


# ---- same-origin over HTTP (JSON route AND form partial) ----

JSON_ROUTE = "/api/settings"
FORM_ROUTE = "/partials/settings"
BAD_HEADERS = [
    {"origin": "http://evil.example"},
    {"referer": "http://evil.example/page"},
    {"sec-fetch-site": "cross-site"},
    {"origin": "http://testserver:9999"},   # same host, different port
]


@pytest.mark.parametrize("route", [JSON_ROUTE, FORM_ROUTE])
@pytest.mark.parametrize("headers", BAD_HEADERS)
def test_cross_origin_post_blocked(make_app, route, headers):
    app = make_app()
    with TestClient(app) as client:
        if route == JSON_ROUTE:
            response = client.post(route, json={"window_sec": 120}, headers=headers)
        else:
            response = client.post(route, data={"window_sec": "120"}, headers=headers)
        assert response.status_code == 403
        assert response.text == ORIGIN_REJECTED
        assert app.state.ctx.settings.window_sec == 60  # nothing was applied


@pytest.mark.parametrize("route", [JSON_ROUTE, FORM_ROUTE])
@pytest.mark.parametrize("headers", [{}, {"origin": "http://testserver"},
                                     {"referer": "http://testserver/settings"}])
def test_same_origin_and_headerless_post_allowed(make_app, route, headers):
    app = make_app()
    with TestClient(app) as client:
        if route == JSON_ROUTE:
            response = client.post(route, json={"window_sec": 120}, headers=headers)
        else:
            response = client.post(route, data={"window_sec": "120"}, headers=headers)
        assert response.status_code == 200
        assert app.state.ctx.settings.window_sec == 120


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_other_state_changing_methods_checked(make_app, method):
    app = make_app()
    with TestClient(app) as client:
        response = client.request(method, "/api/settings",
                                  headers={"origin": "http://evil.example"})
        assert response.status_code == 403
        assert response.text == ORIGIN_REJECTED


def test_gets_never_blocked_by_origin_rule(make_app):
    app = make_app()
    with TestClient(app) as client:
        for path in ("/", "/audit", "/settings", "/api/incidents", "/partials/status"):
            response = client.get(path, headers={
                "origin": "http://evil.example",
                "referer": "http://evil.example/x",
                "sec-fetch-site": "cross-site",
            })
            assert response.status_code == 200, path


# ---- response headers ----

SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
}


@pytest.mark.parametrize("path", ["/", "/audit", "/settings", "/healthz",
                                  "/api/incidents", "/api/telemetry",
                                  "/partials/status", "/partials/incidents"])
def test_security_headers_on_every_response(make_app, path):
    app = make_app()
    with TestClient(app) as client:
        response = client.get(path)
        assert response.status_code == 200
        for key, value in SECURITY_HEADERS.items():
            assert response.headers[key] == value, (path, key)


def test_cache_control_only_on_api_and_partials(make_app):
    app = make_app()
    with TestClient(app) as client:
        for path in ("/api/incidents", "/api/settings", "/partials/status"):
            assert client.get(path).headers["cache-control"] == "no-store"
        for path in ("/", "/audit", "/settings", "/healthz"):
            assert "cache-control" not in client.get(path).headers


def test_csp_on_html_pages_only(make_app):
    app = make_app()
    with TestClient(app) as client:
        for path in ("/", "/audit", "/settings", "/partials/status",
                     "/partials/incidents", "/partials/telemetry"):
            response = client.get(path)
            assert response.headers["content-type"].startswith("text/html")
            assert response.headers["content-security-policy"] == CSP, path
        for path in ("/api/incidents", "/healthz"):
            assert "content-security-policy" not in client.get(path).headers


def test_csp_allows_exactly_the_ui_cdns(make_app):
    assert "https://cdn.tailwindcss.com" in CSP
    assert "https://unpkg.com" in CSP
    assert "frame-ancestors 'none'" in CSP
    assert "default-src 'self'" in CSP
    assert "*" not in CSP


def test_error_responses_carry_headers_too(make_app):
    app = make_app()
    with TestClient(app) as client:
        blocked = client.get("/", headers={"host": "evil.example"})
        assert blocked.status_code == 400
        for key, value in SECURITY_HEADERS.items():
            assert blocked.headers[key] == value
        missing = client.get("/api/incidents/99999")
        assert missing.status_code == 404
        assert missing.headers["cache-control"] == "no-store"
        assert missing.headers["x-frame-options"] == "DENY"


def test_testserver_is_not_a_production_default(make_settings):
    from app.config import Settings

    assert Settings.model_fields["allowed_hosts"].default == ""
    app = create_app(make_settings(allowed_hosts=""), start_background=False)
    with TestClient(app) as client:
        assert client.get("/").status_code == 400


@pytest.mark.parametrize("method,path", [
    ("DELETE", "/api/incidents/1"),
    ("POST", "/api/incidents/clear"),
    ("POST", "/partials/incidents/clear"),
    ("POST", "/partials/incidents/1/dismiss"),
])
@pytest.mark.parametrize("headers", BAD_HEADERS)
def test_incident_mutating_routes_enforce_same_origin(make_app, method, path, headers):
    app = make_app()
    with TestClient(app) as client:
        response = client.request(method, path, headers=headers)
        assert response.status_code == 403
        assert response.text == ORIGIN_REJECTED