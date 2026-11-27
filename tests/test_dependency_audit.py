from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts" / "check_dependency_audit.py"


def _run_checker(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECKER), "--root", str(root)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )


def test_committed_dependency_audit_matches_lockfiles() -> None:
    result = _run_checker(ROOT)
    assert result.returncode == 0, result.stderr
    assert "matches committed manifests and lockfiles" in result.stdout


def test_dependency_audit_fails_closed_on_manifest_drift(tmp_path: Path) -> None:
    for relative in (
        "pyproject.toml",
        "uv.lock",
        "frontend/package.json",
        "frontend/package-lock.json",
        "docs/dependency-license-audit.md",
    ):
        source = ROOT / relative
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    package_json = tmp_path / "frontend" / "package.json"
    manifest = json.loads(package_json.read_text(encoding="utf-8"))
    manifest["dependencies"]["react"] = "99.0.0-test-drift"
    package_json.write_text(json.dumps(manifest), encoding="utf-8")

    result = _run_checker(tmp_path)
    assert result.returncode == 2
    assert "package.json dependencies does not match package-lock.json root" in result.stderr


def test_check_target_includes_audit_and_installed_wheel_smoke() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert "check: dependency-audit frontend-check python-check" in makefile
    assert "scripts/check_dependency_audit.py" in makefile
    assert "scripts/installed_wheel_portal_smoke.py" in makefile

    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "make dependency-audit" in workflow
    assert "make installed-wheel-smoke" in workflow
