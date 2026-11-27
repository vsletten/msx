"""msx ships no tenant data of its own: every subject comes from the connected tenant.

A passing suite once proved nothing, because the code was checked against the
same packaged data it served. These checks fail on the thing itself: any
packaged tenant data, any demo identity, any demo/mock mode in what ships.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Named subjects that could only come from packaged data, never from a tenant.
DEMO_SUBJECTS = re.compile(
    r"fixturecorp|\bbob|\balice|jamie\.wong|riley\.morgan"
    r"|CVE-2026-99901|CVE-2019-0608|2026-07B|BOB-LAPTOP|fixture-win32|fixture-required"
    r"|golden packet",
    re.IGNORECASE,
)
# What ships may not describe a fixture, demo, mock or simulated tenant at all.
DEMO_MODES = re.compile(r"fixture|\bdemo|\bmock|simulat|canned", re.IGNORECASE)

# The product: the package (including the built portal), its screens, its docs
# and agent skills, and the release checks.
SHIPPED = [
    "src",
    "frontend/src",
    "docs",
    "skills",
    "plugin",
    "README.md",
    "CHANGELOG.md",
    "release-checks.toml",
    "plugin.json",
    "mcp.json",
    "pyproject.toml",
]
# Test files may use test-runner vocabulary (pytest fixtures, vi mocks), never demo subjects.
TEST_FILE = re.compile(r"(\.test\.tsx?|\.testdata\.ts)$")
TEXT = {".py", ".ts", ".tsx", ".js", ".css", ".html", ".md", ".json", ".toml", ".sql", ".txt"}


def _files(*roots: str) -> list[Path]:
    found: list[Path] = []
    for name in roots:
        path = ROOT / name
        if path.is_file():
            found.append(path)
        elif path.is_dir():
            found += [p for p in path.rglob("*") if p.is_file() and p.suffix in TEXT]
    return [p for p in found if "node_modules" not in p.parts and "__pycache__" not in p.parts]


def _hits(files: list[Path], pattern: re.Pattern[str]) -> list[str]:
    hits = []
    for path in files:
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            if match := pattern.search(line):
                hits.append(f"{path.relative_to(ROOT)}:{number}: {match.group(0)}")
    return hits


def test_nothing_in_the_repository_names_a_demo_subject() -> None:
    everything = _files(*SHIPPED, "tests", "scripts", "migrations")
    hits = _hits([p for p in everything if p != Path(__file__).resolve()], DEMO_SUBJECTS)
    assert hits == [], "\n".join(hits)


def test_what_ships_has_no_demo_mock_or_fixture_mode() -> None:
    shipped = [p for p in _files(*SHIPPED) if not TEST_FILE.search(p.name)]
    hits = _hits(shipped, DEMO_MODES)
    assert hits == [], "\n".join(hits)


def test_the_package_carries_no_tenant_data() -> None:
    package = ROOT / "src" / "msx_agent"
    data = [
        p.relative_to(ROOT)
        for p in package.rglob("*.json")
        # Product configuration, not tenant data: default gate policies and the built portal.
        if "gates/defaults" not in p.as_posix() and "web_dist" not in p.parts
    ]
    assert data == [], data
    build = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert "fixtures" not in str(build.get("tool", {})), "the wheel must not package tenant data"
