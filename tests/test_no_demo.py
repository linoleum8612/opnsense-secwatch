"""Guard against re-introducing demo mode, scenarios/, or llm_cache."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATTERN = re.compile(r"demo|scenarios/|llm_cache", re.IGNORECASE)


def _target_files() -> list[Path]:
    self_path = Path(__file__).resolve()
    files: list[Path] = []
    app_dir = ROOT / "app"
    for suffix in ("*.py", "*.html"):
        for path in sorted(app_dir.rglob(suffix)):
            if "__pycache__" not in path.parts:
                files.append(path)
    for rel in ("Dockerfile", ".env.example", "README.md"):
        candidate = ROOT / rel
        if candidate.is_file():
            files.append(candidate)
    files.extend(sorted(p for p in ROOT.glob("docker-compose*.yml") if p.is_file()))
    files.extend(sorted(p for p in (ROOT / "docs").glob("*.md") if p.is_file()))
    return [p for p in files if p.resolve() != self_path]


def test_no_demo_references_in_repo():
    offenders: list[str] = []
    for path in _target_files():
        rel = path.relative_to(ROOT).as_posix()
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if PATTERN.search(line):
                offenders.append(f"{rel}:{lineno}: {line.strip()}")
    assert not offenders, "Forbidden demo/cache references found:\n" + "\n".join(offenders)
