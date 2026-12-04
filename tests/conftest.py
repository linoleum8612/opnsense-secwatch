"""Offline test setup: LLM_MODE=mock, temp DB, fixture loader. No network."""

import itertools
import json
import os
import tempfile
from pathlib import Path

# Must be set before any app.config import / first get_settings() call.
os.environ["LLM_MODE"] = "mock"
os.environ["OPNSENSE_BASE_URL"] = "https://opnsense.test"
os.environ["OPNSENSE_API_KEY"] = "test-key-not-a-secret"
os.environ["OPNSENSE_API_SECRET"] = "test-secret-not-a-secret"
os.environ["DB_PATH"] = str(Path(tempfile.mkdtemp(prefix="secwatch-test-")) / "app.db")
# TestClient sends Host: testserver — allowed for TESTS ONLY via the §14
# allowlist setting (never a production default).
os.environ["ALLOWED_HOSTS"] = "testserver"

import pytest

from app.config import Settings, get_settings
from app.db import init_db
from app.lemonade import MockRegistry
from app.opnsense import ArpEntry, FwEvent, InterfaceInfo, build_zone_map

# Hermetic settings: a contributor's local `.env` (README says `cp .env.example
# .env`) or stray shell variables must never change test outcomes. Ignore the
# .env file and drop every Settings env var that this file did not set above.
Settings.model_config["env_file"] = None
_TEST_ENV = {
    "LLM_MODE", "OPNSENSE_BASE_URL", "OPNSENSE_API_KEY", "OPNSENSE_API_SECRET",
    "DB_PATH", "ALLOWED_HOSTS",
}
for _field in Settings.model_fields:
    if _field.upper() not in _TEST_ENV:
        os.environ.pop(_field.upper(), None)

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "docs" / "api-samples"


@pytest.fixture(autouse=True)
def _isolate():
    """Fresh mock registry and settings cache for every test."""
    MockRegistry.clear()
    get_settings.cache_clear()
    yield
    MockRegistry.clear()
    get_settings.cache_clear()


@pytest.fixture
def load_fixture():
    def _load(name: str):
        return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))

    return _load


@pytest.fixture
def fixture_text():
    def _load(name: str) -> str:
        return (FIXTURES_DIR / name).read_text(encoding="utf-8")

    return _load


@pytest.fixture
def make_settings():
    def _make(**overrides) -> Settings:
        base = dict(
            llm_mode="mock",
            opnsense_base_url="https://opnsense.test",
            opnsense_api_key="test-key-not-a-secret",
            opnsense_api_secret="test-secret-not-a-secret",
            opnsense_verify_ssl=False,
        )
        base.update(overrides)
        return Settings(**base)

    return _make


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "test.db")
    init_db(path)
    return path


@pytest.fixture
def make_event():
    """FwEvent factory with realistic defaults from firewall_log.json.

    Accepts both API field names (interface=, dstport=, __digest__=) and short
    aliases (iface=, dport=, sport=, proto=, digest=, timestamp=)."""
    counter = itertools.count(1)
    aliases = {
        "digest": "__digest__",
        "timestamp": "__timestamp__",
        "iface": "interface",
        "proto": "protoname",
        "sport": "srcport",
        "dport": "dstport",
    }

    def _make(**kw) -> FwEvent:
        row = {
            "__digest__": f"evt-{next(counter):06d}",
            "__timestamp__": "2026-12-01T09:05:38",
            "interface": "em0",
            "action": "block",
            "dir": "in",
            "protoname": "udp",
            "src": "10.10.100.87",
            "dst": "10.10.50.10",
            "srcport": 47697,
            "dstport": 13305,
            "label": "Default deny / state violation rule",
            "rulenr": "5",
        }
        for key, value in kw.items():
            row[aliases.get(key, key)] = value
        return FwEvent.model_validate(row)

    return _make


@pytest.fixture
def zone_map(load_fixture):
    """Real topology: em0=WAN 10.10.100.67/16, em1=LAN 192.168.1.0/24."""
    interfaces = [
        InterfaceInfo.model_validate(row)
        for row in load_fixture("interfaces_info.json")["rows"]
    ]
    arp = [
        ArpEntry.model_validate(row)
        for row in load_fixture("search_arp.json")["rows"]
    ]
    return build_zone_map(interfaces, arp)