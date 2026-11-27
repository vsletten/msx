from __future__ import annotations

import asyncio

import pytest

from msx_agent import cli
from msx_agent.mcp import server as mcp_server
from msx_agent.portal.store import PortalStore

READ_TOOLS = {
    "msx_diagnose_access",
    "msx_diagnose_device",
    "msx_assess_exposure",
    "msx_get_context",
    "msx_get_plan",
    # INV-17: read only msx's kept inventory, for an Operator.
    "msx_inventory",
    "msx_inventory_changes",
}


def _served_tools(monkeypatch, tmp_path, mode: str | None) -> set[str]:
    """Run `msx mcp` up to its stdio loop, and list the tools it would serve."""
    built = []

    def create(*args, **kwargs):
        server = mcp_server.create_mcp_server(*args, **kwargs)
        monkeypatch.setattr(server, "run", lambda *, transport: None)
        built.append(server)
        return server

    monkeypatch.setattr(cli, "create_mcp_server", create)
    monkeypatch.setattr(cli, "_store", lambda: PortalStore(data_dir=tmp_path / "portal"))
    cli.mcp(mode=mode, transport="stdio")
    return {tool.name for tool in asyncio.run(built[0].list_tools())}


def test_msx_mcp_serves_only_read_tools_without_a_mode_or_environment(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.delenv("MSX_MCP_MODE", raising=False)
    assert _served_tools(monkeypatch, tmp_path, None) == READ_TOOLS


@pytest.mark.parametrize("environment", ["read", "read_only"])
def test_msx_mcp_takes_read_mode_from_the_environment(monkeypatch, tmp_path, environment) -> None:
    monkeypatch.setenv("MSX_MCP_MODE", environment)
    assert _served_tools(monkeypatch, tmp_path, None) == READ_TOOLS


def test_msx_mcp_takes_guarded_mode_from_the_environment_or_the_option(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.setenv("MSX_MCP_MODE", "guarded")
    from_environment = _served_tools(monkeypatch, tmp_path, None)
    assert from_environment > READ_TOOLS and "msx_execute_plan" in from_environment
    monkeypatch.setenv("MSX_MCP_MODE", "read")
    assert _served_tools(monkeypatch, tmp_path, "guarded") == from_environment
