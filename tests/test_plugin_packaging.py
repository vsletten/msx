import json
import stat
import subprocess
import tomllib
import zipfile
from pathlib import Path

from msx_agent import __version__

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DOCS = ROOT / "plugin"
SKILLS_ROOT = ROOT / "skills"
SKILLS = {
    "m365-diagnose": {"msx_diagnose_access", "msx_get_context"},
    "m365-vuln-remediation": {
        "msx_assess_exposure",
        "msx_plan",
        "msx_execute_plan",
        "msx_request_approval",
        "msx_get_plan",
        "msx_get_run_status",
        "msx_verify_plan",
    },
    "m365-patch-intelligence": {"msx_assess_exposure"},
    "m365-fleet-brief": {"msx_assess_exposure", "msx_get_context"},
}


def test_release_versions_are_identical() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    versions = {
        pyproject["project"]["version"],
        json.loads((ROOT / "plugin.json").read_text())["version"],
        json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())["version"],
        json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())["plugins"][0][
            "version"
        ],
        __version__,
    }
    assert versions == {"0.2.0"}


def test_wheel_contains_the_complete_fixture_library(tmp_path: Path) -> None:
    result = subprocess.run(
        ["uv", "build", "--wheel", "--out-dir", str(tmp_path)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    wheel = next(tmp_path.glob("msx_agent-0.2.0-*.whl"))
    fixture_root = ROOT / "src" / "msx_agent" / "fixtures"
    expected = {
        f"msx_agent/fixtures/{path.relative_to(fixture_root)}"
        for path in fixture_root.rglob("*")
        if path.is_file()
    }
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        metadata = archive.read("msx_agent-0.2.0.dist-info/METADATA").decode()
    assert expected <= names
    assert "Version: 0.2.0" in metadata


def test_agent_plugins_v1_root_manifests() -> None:
    manifest = json.loads((ROOT / "plugin.json").read_text())
    assert manifest == {
        "$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
        "name": "msx-operator",
        "version": "0.2.0",
        "description": (
            "Guarded Microsoft 365 operations workflows on your connected tenant, "
            "with evidence receipts."
        ),
        "author": {"name": "Victor Sletten"},
        "repository": "https://github.com/vsletten/msx",
        "homepage": "https://github.com/vsletten/msx#readme",
        "license": "Apache-2.0",
        "keywords": ["microsoft-365", "operations", "mcp", "guarded-automation"],
    }

    mcp = json.loads((ROOT / "mcp.json").read_text())
    assert mcp["$schema"] == "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json"
    server = mcp["mcpServers"]["msx"]
    assert server["type"] == "stdio"
    assert server["command"] == "uv"
    assert server["args"] == ["run", "--project", "${PLUGIN_ROOT}", "msx", "mcp"]
    assert server["env"] == {
        "MSX_STATE": "${PLUGIN_DATA}/tenant_state.json",
        "MSX_PORTAL_DATA": "${PLUGIN_DATA}/portal",
    }


def test_claude_plugin_manifest_and_marketplace() -> None:
    manifest = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    assert manifest["name"] == "msx-operator"
    assert manifest["displayName"] == "M365 Operations Agent"
    assert manifest["version"] == "0.2.0"
    assert manifest["license"] == "Apache-2.0"
    assert manifest["homepage"] == "https://github.com/vsletten/msx#readme"
    assert manifest["keywords"] == [
        "microsoft-365",
        "operations",
        "mcp",
        "guarded-automation",
    ]
    assert manifest["mcpServers"] == "./.mcp.json"
    assert manifest["skills"] == "./skills/"

    mcp = json.loads((ROOT / ".mcp.json").read_text())
    server = mcp["mcpServers"]["msx"]
    assert server["type"] == "stdio"
    assert server["command"] == "uv"
    assert server["args"][:4] == ["run", "--no-project", "python", "-c"]
    assert len(server["args"]) == 5
    launcher = server["args"][4]
    for required in (
        "CLAUDE_PLUGIN_ROOT",
        "PLUGIN_ROOT",
        "CLAUDE_PLUGIN_DATA",
        "PLUGIN_DATA",
        "XDG_STATE_HOME",
        "os.getcwd()",
        "os.path.isabs",
        "os.execvpe",
        '"--project"',
    ):
        assert required in launcher
    assert "env" not in server

    marketplace = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    assert marketplace["plugins"] == [
        {
            "name": "msx-operator",
            "description": (
                "M365 Operations Agent — guarded operational workflows on your connected tenant"
            ),
            "source": "./",
            "version": "0.2.0",
            "category": "productivity",
            "tags": ["microsoft-365", "operations", "mcp"],
        }
    ]


def test_legacy_nested_host_manifests_are_retired() -> None:
    for path in (
        ROOT / "plugin" / ".claude-plugin",
        ROOT / "plugin" / ".codex-plugin",
        ROOT / "plugin" / "mcp.claude.json",
        ROOT / "plugin" / "mcp.codex.json",
        ROOT / "plugin" / "skills",
    ):
        assert not path.exists()


def test_hermes_installer_is_executable_and_uses_external_skills() -> None:
    installer = PLUGIN_DOCS / "hermes" / "install.sh"
    text = installer.read_text()
    assert installer.stat().st_mode & stat.S_IXUSR
    for required in (
        "set -euo pipefail",
        'repo_root=$(cd -- "$script_dir/../.."',
        '"$repo_root/skills"',
        "skills.external_dirs",
        "config get",
        "config set",
        "import mcp",
        "HERMES_PYTHON",
        "mcp add msx",
        "mcp test msx",
        "COLUMNS=240",
        "msx_get_context",
        "msx_diagnose_access",
    ):
        assert required in text
    for retired_copy_marker in (
        "staging=$(mktemp",
        "adapt skill frontmatter",
        "replacement.rename(target)",
        "|| printf '[]'",
    ):
        assert retired_copy_marker not in text
    assert "allowed-tools" not in text
    assert "bearer" not in text.lower()
    assert "api_key" not in text.lower()


def test_skills_name_exact_tools_and_keep_approval_outside_chat() -> None:
    for name, tools in SKILLS.items():
        text = (SKILLS_ROOT / name / "SKILL.md").read_text()
        assert f"name: {name}" in text
        assert "every operational claim" in text.lower()
        for tool in tools:
            assert f"`{tool}`" in text
        assert "security copilot" not in text.lower()

    remediation = (SKILLS_ROOT / "m365-vuln-remediation" / "SKILL.md").read_text()
    remediation_lower = remediation.lower()
    assert "surface the approval url" in remediation_lower
    assert "STOP" in remediation
    assert "never call `msx_approve_plan`" in remediation_lower
    assert "never paste an approval token" in remediation_lower


def test_readme_documents_install_matrix_state_and_trust_boundary() -> None:
    readme = (PLUGIN_DOCS / "README.md").read_text()
    for required in (
        "claude plugin marketplace add",
        "claude plugin install msx-operator@msx-agent",
        "codex plugin marketplace upgrade",
        "hermes mcp test msx",
        "skills.external_dirs",
        "hermes plugins install",
        "mcp__agent_plugin_",
        "agent-plugin-msx-operator-992ec88e:m365-diagnose",
        "git@github.com:vsletten/msx.git",
        "### OpenClaw",
        "openclaw plugins install --link",
        'plugins.allow: ["msx-operator"]',
        'tools.allow: ["msx__*"]',
        "tools.profile: coding",
        "openclaw mcp list --json",
        "openclaw skills list --json",
        "Claude `hooks.json` is detected but not executed",
        "uv run msx paths",
        "MSX_STATE",
        "MSX_PORTAL_DATA",
        "XDG_STATE_HOME",
        "MSX_MCP_MODE=read",
        "guarded",
        "portal",
        "uv tool install",
        '{"command": "msx", "args": ["mcp"]}',
        "Claude-compatible manifests",
        "Codex, Hermes Agent, and OpenClaw",
        "Hosts only discover package updates",
        "string changes",
    ):
        assert required.lower() in readme.lower()
    assert "security copilot" not in readme.lower()
    assert "mock-first" not in readme.lower()
    assert "MSX_FIXTURES" not in readme


def test_legacy_checkout_root_variable_is_absent_from_source_tree() -> None:
    text_suffixes = {".json", ".md", ".py", ".sh", ".toml", ".yaml", ".yml"}
    offenders = [
        path.relative_to(ROOT)
        for path in ROOT.rglob("*")
        if path.is_file()
        and path.suffix in text_suffixes
        and ".git" not in path.parts
        and ".venv" not in path.parts
        and ("MSX_" + "AGENT_HOME") in path.read_text(errors="ignore")
    ]
    assert offenders == []


def test_readme_requires_msx_portal_url_when_serve_bind_is_non_default() -> None:
    readme = (PLUGIN_DOCS / "README.md").read_text()
    assert "MSX_PORTAL_URL" in readme
    assert "--host" in readme
    assert "--port" in readme
    assert "http://127.0.0.1:8700" in readme
