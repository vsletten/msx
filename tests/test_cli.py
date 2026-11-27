"""CLI contract: msx has no tenant connection, so it offers no tenant commands."""

from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from msx_agent.cli import app
from msx_agent.gates import ScenarioPolicy, load_effective_policy

runner = CliRunner()

TENANT_COMMANDS = [
    ["patch-exposure", "CVE-2026-0001"],
    ["why-blocked", "user1@contoso.example"],
    ["expiry-brief"],
    ["why-failed", "device-1"],
    ["leaver-check", "user1@contoso.example"],
    ["fleet-brief"],
    ["vra", "plan", "CVE-2026-0001"],
    ["vra", "approve", "plan.json", "--by", "someone"],
    ["vra", "execute", "plan.json"],
    ["vra", "verify", "plan.json"],
    ["vra", "show", "plan.json"],
    ["vra", "grant-class", "plan.json", "--by", "someone"],
    ["schedule", "list"],
    ["schedule", "add"],
    ["schedule", "pause", "schedule-1"],
    ["schedule", "rm", "schedule-1"],
    ["gates", "replay", "vuln-remediation"],
    ["gates", "compile", "vuln-remediation", "--from", "policy.md"],
    ["gates", "sign", "draft.json", "--by", "someone"],
]


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("MSX_STATE", str(tmp_path / "tenant_state.json"))
    monkeypatch.setenv("MSX_ARTIFACTS", str(tmp_path / "artifacts"))
    monkeypatch.setenv("MSX_PORTAL_DATA", str(tmp_path / "artifacts" / "portal"))


def test_paths_reports_shared_mutable_locations_and_no_tenant_data(tmp_path) -> None:
    result = runner.invoke(app, ["paths"])
    assert result.exit_code == 0, result.output
    assert f"state: {tmp_path / 'tenant_state.json'}" in result.output
    assert f"portal_data: {tmp_path / 'artifacts' / 'portal'}" in result.output
    assert f"artifacts: {tmp_path / 'artifacts'}" in result.output
    assert f"gates: {tmp_path / 'gates'}" in result.output
    names = [line.split(":", 1)[0] for line in result.output.splitlines()]
    assert names == ["state", "portal_data", "artifacts", "gates"]

    shell = runner.invoke(app, ["paths", "--shell"])
    assert shell.exit_code == 0, shell.output
    assert f"export MSX_STATE={tmp_path / 'tenant_state.json'}" in shell.output
    assert f"export MSX_PORTAL_DATA={tmp_path / 'artifacts' / 'portal'}" in shell.output


@pytest.mark.parametrize("argv", TENANT_COMMANDS, ids=lambda argv: " ".join(argv[:2]))
def test_tenant_commands_do_not_exist(argv) -> None:
    result = runner.invoke(app, argv)
    assert result.exit_code == 2, result.output
    assert "No such command" in result.output


def test_no_message_sends_anyone_to_a_command_that_does_not_exist() -> None:
    # A refusal that names a removed command sends a person or agent nowhere.
    source = Path(__file__).parents[1] / "src" / "msx_agent"
    removed = {f"msx {' '.join(argv[:2])}" for argv in TENANT_COMMANDS}
    removed |= {f"msx {argv[0]} " for argv in TENANT_COMMANDS if argv[0] not in {"gates"}}
    cited = [
        (str(path.relative_to(source)), command)
        for path in source.rglob("*.py")
        for command in removed
        if command in path.read_text(encoding="utf-8")
    ]
    assert not cited
    portal_or_cli = [
        str(path.relative_to(source))
        for path in source.rglob("*.py")
        if "through the portal or CLI" in path.read_text(encoding="utf-8")
    ]
    assert not portal_or_cli


def test_top_level_help_lists_only_local_commands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0, result.output
    help_text = " ".join(result.output.split())
    for command in ("serve", "worker", "mcp", "paths", "gates"):
        assert command in help_text
    for command in ("why-blocked", "patch-exposure", "fleet-brief", "leaver-check", "vra "):
        assert command not in help_text
    assert "This deployment isn't connected to a Microsoft tenant." in help_text


def test_gates_offers_only_show_and_validate() -> None:
    result = runner.invoke(app, ["gates", "--help"])
    assert result.exit_code == 0, result.output
    assert "show" in result.output
    assert "validate" in result.output
    for command in ("replay", "compile", "sign"):
        assert command not in result.output


def test_gates_show_prints_effective_policy_and_every_gate() -> None:
    result = runner.invoke(app, ["gates", "show", "vuln-remediation"])
    policy = load_effective_policy("vuln-remediation").policy

    assert result.exit_code == 0, result.output
    assert "origin: package default" in result.output
    assert f"policy hash: {policy.policy_hash}" in result.output
    assert "status: active" in result.output
    for gate in policy.judgments:
        assert gate.id in result.output


def test_gates_validate_prints_hash_and_exact_validation_error(tmp_path) -> None:
    valid_path = (
        Path(__file__).parents[1] / "docs" / "examples" / "gates" / "vuln-remediation-strict.json"
    )
    valid = runner.invoke(app, ["gates", "validate", str(valid_path)])
    policy = ScenarioPolicy.model_validate_json(valid_path.read_text())
    assert valid.exit_code == 0, valid.output
    assert policy.policy_hash in valid.output
    assert policy.status == "active"
    assert policy.hard_gates[0].field == "devices.count"
    assert policy.hard_gates[0].op == "gt"
    assert policy.hard_gates[0].value == 2
    assert policy.hard_gates[0].effect == "force_wait"
    assert {gate.id for gate in policy.judgments} >= {
        "action",
        "exploit_active",
        "severity_warrants_expedite",
        "exposure_broad",
        "customer_facing_systems",
    }
    assert next(g for g in policy.judgments if g.id == "customer_facing_systems").weight == 2
    assert policy.thresholds.act == 0.9
    assert policy.thresholds.confirm == 0.8

    invalid_path = tmp_path / "invalid-policy.json"
    invalid_path.write_text(
        '{"scenario_id":"vuln-remediation","hard_gates":[{"id":"bad","field":"missing.path","op":"eq","value":true,"effect":"block","message":"bad"}]}'
    )
    with pytest.raises(ValidationError) as caught:
        ScenarioPolicy.model_validate_json(invalid_path.read_text())

    invalid = runner.invoke(app, ["gates", "validate", str(invalid_path)])
    assert invalid.exit_code != 0
    assert invalid.output.strip() == str(caught.value)
