"""Local stdio MCP transport and operator-authentication contracts."""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient
from mcp.server.fastmcp.exceptions import ToolError
from typer.testing import CliRunner

from msx_agent import cli
from msx_agent.cli import app as cli_app
from msx_agent.mcp.server import LocalOperatorVerifier, create_mcp_server
from msx_agent.portal.store import PortalStore

NOT_CONNECTED = "This deployment isn't connected to a Microsoft tenant."


def test_local_operator_verifier_accepts_only_absent_bearer() -> None:
    verifier = LocalOperatorVerifier(tenant_id="contoso", operator="local-test")

    accepted = asyncio.run(verifier.verify_token(""))
    refused = asyncio.run(verifier.verify_token("unexpected-bearer"))

    assert accepted is not None
    assert accepted.scopes == ["msx.read", "msx.write"]
    assert accepted.claims == {
        "tenant_id": "contoso",
        "auth_mode": "local-operator",
        "operator": "local-test",
    }
    assert refused is None


@pytest.mark.no_tenant
def test_stdio_server_refuses_tenant_tools_without_a_tenant(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    server = create_mcp_server(
        store,
        token_verifier=LocalOperatorVerifier(tenant_id="contoso", operator="local-test"),
        mode="read_only",
        transport="stdio",
    )

    for name, arguments in {
        "msx_diagnose_access": {"upn": "someone@example.com"},
        "msx_get_context": {"upn": "someone@example.com"},
        "msx_assess_exposure": {"target": "CVE-2026-0001"},
    }.items():
        with pytest.raises(ToolError, match=re.escape(NOT_CONNECTED)):
            asyncio.run(server.call_tool(name, arguments))


def test_local_operator_verifier_cannot_weaken_http_auth(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")

    with pytest.raises(ValueError, match="only with stdio"):
        create_mcp_server(
            store,
            token_verifier=LocalOperatorVerifier(),
            transport="streamable-http",
        )


def test_stdio_server_stays_fail_closed_if_accidentally_mounted_over_http(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    server = create_mcp_server(
        store,
        token_verifier=LocalOperatorVerifier(),
        transport="stdio",
    )
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1"},
        },
    }

    with TestClient(server.streamable_http_app()) as client:
        accept = {"Accept": "application/json, text/event-stream"}
        assert client.post("/mcp", json=body, headers=accept).status_code == 401
        assert (
            client.post(
                "/mcp",
                json=body,
                headers={
                    **accept,
                    "Authorization": "Bearer unexpected",
                },
            ).status_code
            == 401
        )


def test_mcp_cli_builds_shared_store_and_runs_stdio(tmp_path, monkeypatch) -> None:
    state = tmp_path / "tenant-state.json"
    portal_data = tmp_path / "portal"
    monkeypatch.setenv("MSX_STATE", str(state))
    monkeypatch.setenv("MSX_PORTAL_DATA", str(portal_data))
    captured = {}

    class FakeServer:
        def run(self, *, transport: str) -> None:
            captured["run_transport"] = transport

    def fake_create(store, *, token_verifier, mode, transport):
        captured.update(
            store=store,
            token_verifier=token_verifier,
            mode=mode,
            factory_transport=transport,
        )
        return FakeServer()

    monkeypatch.setattr(cli, "create_mcp_server", fake_create, raising=False)

    result = CliRunner().invoke(
        cli_app,
        ["mcp", "--mode", "read", "--transport", "stdio"],
    )

    assert result.exit_code == 0, result.output
    assert captured["mode"] == "read"  # the server maps it to read_only
    assert captured["factory_transport"] == "stdio"
    assert captured["run_transport"] == "stdio"
    assert isinstance(captured["token_verifier"], LocalOperatorVerifier)
    assert captured["store"].m365 is None
    assert captured["store"].state_path == state
    assert captured["store"].data_dir == portal_data


def test_stdio_smoke_starts_lists_tools_and_refuses_tenant_work() -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = os.environ.copy()
    result = subprocess.run(
        [sys.executable, os.path.join(repo_root, "scripts", "mcp_stdio_smoke.py")],
        cwd=repo_root,
        env=env,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    receipt = json.loads(result.stdout)
    assert receipt["command"]
    assert receipt["tools"] >= 6
    assert receipt["tenant_tool_refused"] == NOT_CONNECTED
