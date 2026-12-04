"""Docs integrity (offline, static).

Guards the things a new operator trips over: dead links/anchors, settings that
exist in code but not in the docs (or vice versa), a privilege list that has
drifted from what the Connection check prints, task-number leftovers, bash
blocks that cannot run, and referenced scripts that do not exist.
"""

import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from app.config import INTERNAL_SETTINGS, SECRET_FIELDS, Settings
from app.diagnostics import (
    ENDPOINT_PRIVILEGES,
    OPNSENSE_PRIVILEGES,
    SETUP_REF,
    privilege_hint,
)

ROOT = Path(__file__).resolve().parent.parent
DOCS = sorted((ROOT / "docs").glob("*.md"))
ALL_MD = [ROOT / "README.md", *DOCS]
OPERATOR_DOCS = [ROOT / "README.md", ROOT / "docs" / "SETUP.md",
                 ROOT / "docs" / "CONFIGURATION.md",
                 ROOT / "docs" / "LOCAL_MODELS.md"]

# Env vars that belong to Docker Compose or to lemond itself, NOT to Settings.
# Anything else that looks like a setting must be a real Settings field.
EXTERNAL_ENV = {
    "BIND_ADDR": "docker-compose.yml published-port bind address",
    "PORT": "docker-compose.yml published port",
}

LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
# A fence may be indented inside a list item, or follow its number ("2. ```bash").
FENCE_RE = re.compile(r"^\s*(?:\d+\.\s+)?```([A-Za-z0-9_-]*)\s*$")
ENV_VAR_RE = re.compile(r"\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b")
SETTINGS_FIELDS = {name.upper() for name in Settings.model_fields}
INTERNAL_ENV = {name.upper() for name in INTERNAL_SETTINGS}
DOCUMENTED_FIELDS = SETTINGS_FIELDS - INTERNAL_ENV


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def fenced_blocks(text: str):
    """(language, body, first_line_number) for every fenced block."""
    blocks = []
    language, body, start = None, [], 0
    for number, line in enumerate(text.splitlines(), start=1):
        match = FENCE_RE.match(line.strip())
        if match and language is None:
            language, body, start = match.group(1).lower(), [], number
        elif line.strip() == "```" and language is not None:
            blocks.append((language, "\n".join(body), start))
            language = None
        elif language is not None:
            body.append(line)
    return blocks


def outline(text: str) -> set[str]:
    """GitHub heading slugs (lowercase, punctuation dropped, spaces → '-')."""
    slugs = set()
    in_fence = False
    seen: dict[str, int] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence or not stripped.startswith("#"):
            continue
        title = stripped.lstrip("#").strip()
        slug = title.lower()
        slug = re.sub(r"[^\w\s-]", "", slug, flags=re.UNICODE)
        slug = re.sub(r"\s", "-", slug)
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        slugs.add(slug if count == 0 else f"{slug}-{count}")
    return slugs


# ---- links & anchors ----

@pytest.mark.parametrize("doc", ALL_MD, ids=lambda p: p.name)
def test_relative_links_and_images_resolve(doc):
    for target in LINK_RE.findall(read(doc)):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        path_part = target.split("#", 1)[0]
        if not path_part:
            continue
        resolved = (doc.parent / path_part).resolve()
        assert resolved.exists(), f"{doc.name}: broken link {target}"


@pytest.mark.parametrize("doc", ALL_MD, ids=lambda p: p.name)
def test_markdown_anchors_match_real_headings(doc):
    for target in LINK_RE.findall(read(doc)):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        if "#" not in target:
            continue
        path_part, anchor = target.split("#", 1)
        target_doc = doc if not path_part else (doc.parent / path_part)
        if target_doc.suffix.lower() != ".md" or not target_doc.exists():
            continue
        assert anchor in outline(read(target_doc)), (
            f"{doc.name}: anchor #{anchor} not a heading in {target_doc.name}"
        )


def test_docs_reference_each_other():
    """The three operator docs must be reachable from the README."""
    readme = read(ROOT / "README.md")
    for name in ("docs/SETUP.md", "docs/CONFIGURATION.md", "docs/LOCAL_MODELS.md",
                 "docs/ARCHITECTURE.md", "LICENSE"):
        assert name in readme, name


# ---- settings coverage ----

def settings_table_rows(text: str) -> list[tuple[str, str]]:
    """(NAME, default_cell) rows from Markdown settings tables."""
    rows = []
    for line in text.splitlines():
        match = re.match(r"\|\s*`([A-Z][A-Z0-9_]*)`\s*\|\s*([^|]+?)\s*\|", line.strip())
        if match:
            rows.append((match.group(1), match.group(2).strip()))
    return rows


def settings_table_names(text: str) -> set[str]:
    """First-column `NAME` cells of Markdown tables — the settings tables."""
    return {name for name, _ in settings_table_rows(text)}


def test_every_settings_field_is_documented_in_configuration():
    rows = settings_table_rows(read(ROOT / "docs" / "CONFIGURATION.md"))
    counts = Counter(name for name, _ in rows)
    duplicates = sorted(name for name, count in counts.items() if count > 1)
    assert not duplicates, f"docs/CONFIGURATION.md duplicates settings: {duplicates}"
    missing = DOCUMENTED_FIELDS - set(counts)
    assert not missing, f"docs/CONFIGURATION.md settings table is missing: {sorted(missing)}"


def test_configuration_settings_table_has_no_phantom_settings():
    documented = settings_table_names(read(ROOT / "docs" / "CONFIGURATION.md"))
    extra = documented - SETTINGS_FIELDS - set(EXTERNAL_ENV)
    assert not extra, f"docs/CONFIGURATION.md documents unknown settings: {sorted(extra)}"


def test_internal_settings_are_not_documented():
    documented = settings_table_names(read(ROOT / "docs" / "CONFIGURATION.md"))
    leaked_docs = documented & INTERNAL_ENV
    assert not leaked_docs, (
        f"docs/CONFIGURATION.md documents internal settings: {sorted(leaked_docs)}"
    )
    example = set()
    for line in read(ROOT / ".env.example").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            example.add(line.split("=", 1)[0].strip())
    leaked_example = example & INTERNAL_ENV
    assert not leaked_example, (
        f".env.example includes internal settings: {sorted(leaked_example)}"
    )


def test_internal_set_names_real_fields():
    unknown = INTERNAL_SETTINGS - set(Settings.model_fields)
    assert not unknown, f"INTERNAL_SETTINGS names non-existent fields: {sorted(unknown)}"


def test_configuration_defaults_match_code():
    rows = dict(settings_table_rows(read(ROOT / "docs" / "CONFIGURATION.md")))
    mismatches = []
    for field_name, field_info in Settings.model_fields.items():
        if (
            field_name in INTERNAL_SETTINGS
            or field_name in SECRET_FIELDS
            or field_info.default == ""
        ):
            continue
        env_name = field_name.upper()
        doc_default = rows[env_name].strip("`").lower()
        if doc_default == "see below":  # long default, listed under the table
            assert str(field_info.default) in read(ROOT / "docs" / "CONFIGURATION.md")
            continue
        code_default = str(field_info.default).lower()
        if doc_default != code_default:
            mismatches.append((env_name, code_default, doc_default))
    assert not mismatches, f"docs/CONFIGURATION.md default mismatches: {mismatches}"


def mentioned_env_names(text: str) -> set[str]:
    """UPPER_SNAKE names in a settings-style context: `.env`/ini/bash
    assignments (fenced or inline) and settings-table rows."""
    names = set(settings_table_names(text))
    for _language, body, _line in fenced_blocks(text):
        for line in body.splitlines():
            match = re.match(r"\s*#?\s*([A-Z][A-Z0-9_]*)=", line)
            if match:
                names.add(match.group(1))
    for inline in re.findall(r"`([^`]+)`", text):
        match = re.match(r"\s*([A-Z][A-Z0-9_]*)=", inline)
        if match:
            names.add(match.group(1))
    return names


@pytest.mark.parametrize("doc", OPERATOR_DOCS, ids=lambda p: p.name)
def test_documented_env_vars_are_real_settings(doc):
    unknown = mentioned_env_names(read(doc)) - SETTINGS_FIELDS - set(EXTERNAL_ENV)
    assert not unknown, f"{doc.name} mentions non-existent settings: {sorted(unknown)}"


def test_env_example_and_docs_agree():
    example = set()
    for line in read(ROOT / ".env.example").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            example.add(line.split("=", 1)[0].strip())
    documented = settings_table_names(read(ROOT / "docs" / "CONFIGURATION.md"))
    assert example <= documented | {"BIND_ADDR", "PORT"}


# ---- privilege list: single source of truth ----

def setup_privilege_bullets() -> list[str]:
    text = read(ROOT / "docs" / "SETUP.md")
    section = text.split("## 1. OPNsense read-only API user", 1)[1].split("## 2.", 1)[0]
    return re.findall(r"^\s*-\s+(.*\(`page-[a-z0-9-]+`\))\s*$", section, re.M)


def test_setup_privilege_list_equals_the_diagnostics_constant():
    expected = [f"{label} (`{pid}`)" for pid, label in OPNSENSE_PRIVILEGES.items()]
    assert setup_privilege_bullets() == expected, (
        "docs/SETUP.md §1 and app.diagnostics.OPNSENSE_PRIVILEGES have drifted"
    )


def test_every_endpoint_hint_points_at_a_listed_privilege():
    bullets = "\n".join(setup_privilege_bullets())
    for endpoint, spec in ENDPOINT_PRIVILEGES.items():
        hint = privilege_hint(endpoint)
        assert hint.endswith(SETUP_REF)
        assert f"({spec})" in hint
        if spec.endswith("*"):
            prefix = spec[:-1]
            assert any(pid.startswith(prefix) for pid in OPNSENSE_PRIVILEGES), endpoint
            assert prefix in bullets
        else:
            assert spec in OPNSENSE_PRIVILEGES, endpoint
            assert f"`{spec}`" in bullets
            assert hint.startswith(OPNSENSE_PRIVILEGES[spec])


def test_connection_check_is_documented():
    setup = read(ROOT / "docs" / "SETUP.md")
    readme = read(ROOT / "README.md")
    for text in (setup, readme):
        assert "Connection check" in text
        assert "/api/diagnostics" in text
    assert "403" in setup


def test_pass_traffic_focus_and_limitations_documented():
    readme = read(ROOT / "README.md")
    setup = read(ROOT / "docs" / "SETUP.md")
    assert "allows" in readme and "blocked internet noise is counted, not alerted" in readme
    assert "requires** logging on the pass rules involved" in readme
    assert "payload" in readme.lower()
    assert "same subnet" in readme.lower()
    assert "connection counts" in readme.lower()
    assert "#5-enable-logging-on-pass-rules-required" in readme
    assert "## 5. Enable logging on pass rules (required)" in setup
    assert "act on first" in setup
    assert "Default allow LAN to any" in setup
    assert "Port-forward rules" in setup


# ---- leftovers ----

@pytest.mark.parametrize("doc", OPERATOR_DOCS, ids=lambda p: p.name)
def test_no_task_or_todo_leftovers(doc):
    text = read(doc)
    for marker in ("TODO", "FIXME", "XXX"):
        assert marker not in text, f"{doc.name}: leftover {marker}"
    leftovers = re.findall(r"\bT[1-9]\b", text)
    assert not leftovers, f"{doc.name}: task-number leftovers {leftovers}"


# ---- bash blocks & referenced scripts ----

def _standalone(body: str) -> bool:
    """Skip blocks that are fragments rather than runnable commands."""
    if "..." in body or "…" in body:
        return False
    if re.search(r"<[^>\n]+>", body):  # <placeholders>
        return False
    if re.search(r"\\\s*\n", body):    # line continuations
        return False
    return bool(body.strip())


BASH_BLOCKS = [
    (doc, start, body)
    for doc in ALL_MD
    for language, body, start in fenced_blocks(read(doc))
    if language == "bash" and _standalone(body)
]


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
@pytest.mark.parametrize("doc,start,body", BASH_BLOCKS,
                         ids=[f"{d.name}:{s}" for d, s, _ in BASH_BLOCKS])
def test_bash_blocks_parse(doc, start, body, tmp_path):
    script = tmp_path / "block.sh"
    script.write_text(body + "\n", encoding="utf-8")
    result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    assert result.returncode == 0, f"{doc.name}:{start}\n{result.stderr}"


def test_there_are_bash_blocks_to_check():
    assert BASH_BLOCKS, "no standalone bash blocks found — the skip rule is too broad"


@pytest.mark.parametrize("doc", ALL_MD, ids=lambda p: p.name)
def test_referenced_scripts_exist(doc):
    for name in set(re.findall(r"scripts/[A-Za-z0-9._-]+\.sh", read(doc))):
        assert (ROOT / name).is_file(), f"{doc.name} references missing {name}"


def test_referenced_repo_paths_exist():
    """Backticked app/… and tests/… paths must point at real files."""
    for doc in OPERATOR_DOCS:
        for name in set(re.findall(r"`((?:app|tests)/[A-Za-z0-9_./-]+)`", read(doc))):
            assert (ROOT / name).exists(), f"{doc.name} references missing {name}"


def test_pip_audit_is_a_dev_dependency_and_non_blocking_in_ci():
    yaml = pytest.importorskip("yaml")
    dev = read(ROOT / "requirements-dev.txt")
    assert "pip-audit" in dev
    assert "pip-audit" not in read(ROOT / "requirements.txt")
    ci = yaml.safe_load(read(ROOT / ".github" / "workflows" / "ci.yml"))
    job = ci["jobs"]["dependency-audit"]
    assert job["continue-on-error"] is True
    step = next(s for s in job["steps"] if "pip-audit -r" in s.get("run", ""))
    assert step["continue-on-error"] is True
    assert "requirements.txt" in step["run"]
