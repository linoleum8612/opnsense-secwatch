"""Packaging: static checks of Dockerfile/compose/.env.example/scripts/docs.
Fully offline."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app.config import SECRET_FIELDS, Settings

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = sorted((ROOT / "scripts").glob("*.sh"))
SECRET_ENV = {name.upper() for name in SECRET_FIELDS}
MANDATORY_ENV = {
    "OPNSENSE_BASE_URL",
    "OPNSENSE_API_KEY",
    "OPNSENSE_API_SECRET",
    "LEMONADE_BASE_URL",
    "LEMONADE_API_KEY",
    "DISCORD_WEBHOOK_URL",
}
REQUIRED_ENV = {
    "OPNSENSE_BASE_URL",
    "OPNSENSE_API_KEY",
    "OPNSENSE_API_SECRET",
}
CONTAINER_LEMONADE_URL = "http://host.docker.internal:13305/api/v1"


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def compose_base():
    return yaml.safe_load(read("docker-compose.yml"))


# ---- docker-compose.yml ----

def test_compose_hardening(compose_base):
    svc = compose_base["services"]["secwatch"]
    assert svc["build"] == "."
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in svc["security_opt"]
    assert "host.docker.internal:host-gateway" in svc["extra_hosts"]
    assert "/tmp" in svc["tmpfs"]
    assert "secwatch-data:/data" in svc["volumes"]
    assert "secwatch-data" in compose_base["volumes"]
    assert svc["restart"] == "unless-stopped"
    assert svc["healthcheck"]["test"][0] == "CMD"


def test_compose_loopback_default_bind(compose_base):
    ports = compose_base["services"]["secwatch"]["ports"]
    assert ports == ["${BIND_ADDR:-127.0.0.1}:${PORT:-8080}:8080"]


def test_compose_env_defaults_and_no_secrets(compose_base):
    svc = compose_base["services"]["secwatch"]
    assert {"path": ".env", "required": False} in svc.get("env_file", [])
    env = svc["environment"]
    assert set(env) == MANDATORY_ENV
    assert "DB_PATH" not in env
    for name in REQUIRED_ENV:
        assert re.fullmatch(r"\$\{" + name + r":\?[^}]+\}", env[name]), name
    assert env["LEMONADE_BASE_URL"] == f"${{LEMONADE_BASE_URL:-{CONTAINER_LEMONADE_URL}}}"
    for name in MANDATORY_ENV - REQUIRED_ENV - {"LEMONADE_BASE_URL"}:
        assert env[name] == f"${{{name}:-}}", name
    # Every secret is interpolated from the environment — never a literal.
    for name in SECRET_ENV:
        assert re.fullmatch(r"\$\{" + name + r"(:-[^}]*|:\?[^}]+)\}", env[name]), name
    blob = yaml.safe_dump(compose_base)
    for marker in ("sk-", "changeme", "Bearer ", "discord.com/api/webhooks/"):
        assert marker not in blob


def test_compose_defaults_match_settings_except_lemonade_url(compose_base):
    env = compose_base["services"]["secwatch"]["environment"]
    exceptions: set[str] = set()
    for name, expr in env.items():
        text = str(expr)
        if re.fullmatch(r"\$\{" + re.escape(name) + r":\?[^}]+\}", text):
            continue
        match = re.fullmatch(r"\$\{" + re.escape(name) + r":-(.*)\}", text)
        compose_default = match.group(1) if match else text
        field = Settings.model_fields[name.lower()]
        raw = field.default
        if name.lower() in SECRET_FIELDS:
            code_default = raw.get_secret_value()
        elif isinstance(raw, bool):
            code_default = str(raw).lower()
        else:
            code_default = str(raw)
        if compose_default != code_default:
            exceptions.add(name)
    assert exceptions == {"LEMONADE_BASE_URL"}


# ---- Dockerfile ----

def test_dockerfile_nonroot_healthcheck_and_copies():
    text = read("Dockerfile")
    assert "FROM python:3.12-slim" in text
    user = re.search(r"^USER\s+(\S+)", text, re.M)
    assert user and user.group(1) != "root" and "10001" in user.group(1)
    assert re.search(r"^HEALTHCHECK\b", text, re.M)
    assert "urllib" in text and "healthz" in text and "curl" not in text.split("HEALTHCHECK")[1]
    assert re.search(r"^EXPOSE 8080$", text, re.M)
    assert 'CMD ["uvicorn", "app.main:app"' in text or 'CMD ["uvicorn","app.main:app"' in text
    assert "DB_PATH=/data/app.db" in text
    assert "--no-cache-dir" in text
    allowed = {"requirements.txt", "pyproject.toml", "app/"}
    copies = re.findall(r"^COPY\s+(\S+)\s+\S+", text, re.M)
    assert copies and set(copies) <= allowed, copies


def test_dockerfile_no_secrets():
    text = read("Dockerfile")
    assert not re.search(r"^\s*(ENV|ARG)\s+.*(API_KEY|SECRET|WEBHOOK)", text, re.M)
    assert ".env" not in text
    for marker in ("sk-", "changeme"):
        assert marker not in text


# ---- .env.example ----

def parse_env_example():
    values = {}
    for line in read(".env.example").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


def test_env_example_has_mandatory_fields():
    values = parse_env_example()
    assert set(values) == MANDATORY_ENV
    assert values["OPNSENSE_BASE_URL"] == ""
    assert values["LEMONADE_BASE_URL"] == CONTAINER_LEMONADE_URL


def test_env_example_secrets_empty():
    values = parse_env_example()
    for name in SECRET_ENV:
        assert values[name] == "", f"{name} must be empty in .env.example"


# ---- scripts ----

@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_script_conventions(script):
    text = script.read_text(encoding="utf-8")
    assert text.startswith("#!/usr/bin/env bash\n")
    assert "set -euo pipefail" in text
    assert "--help" in text


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_script_bash_syntax(script):
    result = subprocess.run(
        ["bash", "-n", str(script)], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr


# ---- docs / license / CI ----

def test_readme_required_sections_and_screenshots():
    text = read("README.md")
    lowered = text.lower()
    assert "quick start" in lowered
    assert "requirements" in lowered
    assert "configuration" in lowered
    assert "limitations" in lowered
    for name in ("dashboard", "incidents", "auditor", "exposure", "hosts", "settings"):
        rel = f"docs/screenshots/{name}.png"
        assert rel in text
        assert (ROOT / rel).is_file(), f"missing screenshot {rel}"


def test_license_is_mit():
    text = read("LICENSE")
    assert "MIT License" in text
    assert "Copyright (c) 2026 linoleum8612" in text
    assert "WITHOUT WARRANTY OF ANY KIND" in text


def test_ci_offline_pytest_python312():
    ci = yaml.safe_load(read(".github/workflows/ci.yml"))
    steps = ci["jobs"]["test"]["steps"]
    setup = next(s for s in steps if "setup-python" in str(s.get("uses", "")))
    assert str(setup["with"]["python-version"]) == "3.12"
    assert any("requirements.txt" in s.get("run", "")
               and "requirements-dev.txt" in s.get("run", "") for s in steps)
    test_step = next(s for s in steps if "pytest" in s.get("run", ""))
    assert test_step["env"]["LLM_MODE"] == "mock"

