import json
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts" / "validate_agent_plugin.py"
SCHEMAS = ROOT / "schemas" / "agent-plugins" / "1.0.0"


def run_validator(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VALIDATOR), *args],
        cwd=ROOT,
        capture_output=True,
        check=False,
        text=True,
    )


def test_repository_manifests_match_vendored_agent_plugins_schemas() -> None:
    result = run_validator()

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "plugin.json: valid",
        "mcp.json: valid",
    ]


def test_ci_runs_the_offline_manifest_validator() -> None:
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())

    steps = workflow["jobs"]["plugin-manifests"]["steps"]
    assert any(
        step.get("run") == "uv run python scripts/validate_agent_plugin.py" for step in steps
    )


def test_validator_rejects_manifest_fields_outside_the_standard(tmp_path: Path) -> None:
    plugin = json.loads((ROOT / "plugin.json").read_text())
    plugin["unexpected"] = True
    (tmp_path / "plugin.json").write_text(json.dumps(plugin))
    (tmp_path / "mcp.json").write_text((ROOT / "mcp.json").read_text())

    result = run_validator("--root", str(tmp_path), "--schema-dir", str(SCHEMAS))

    assert result.returncode == 1
    assert result.stdout == ""
    assert "plugin.json:" in result.stderr
    assert "Additional properties are not allowed ('unexpected' was unexpected)" in result.stderr


def test_validator_rejects_mcp_server_fields_outside_the_standard(tmp_path: Path) -> None:
    (tmp_path / "plugin.json").write_text((ROOT / "plugin.json").read_text())
    mcp = json.loads((ROOT / "mcp.json").read_text())
    mcp["mcpServers"]["msx"]["unexpected"] = True
    (tmp_path / "mcp.json").write_text(json.dumps(mcp))

    result = run_validator("--root", str(tmp_path), "--schema-dir", str(SCHEMAS))

    assert result.returncode == 1
    assert result.stdout == ""
    assert "mcp.json:" in result.stderr
    assert "not valid under any of the given schemas" in result.stderr
