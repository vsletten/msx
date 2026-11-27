"""MCP task-library transport, auth, schema, and thin-adapter contracts."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import jsonschema
import pytest
from fastapi.testclient import TestClient
from mcp_bearer import StaticBearerVerifier

from msx_agent.mcp.server import (
    LocalOperatorVerifier,
    create_mcp_server,
)
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore

# A laptop's MCP answers only loopback Host names (DNS-rebinding protection).
LAPTOP = "http://127.0.0.1:8700"

TEST_BEARER = "not-a-secret-test-bearer"
TENANT = "contoso"
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Authorization": f"Bearer {TEST_BEARER}",
}
NOT_CONNECTED = "This deployment isn't connected to a Microsoft tenant."
EXPECTED_TOOLS = {
    "msx_diagnose_access",
    "msx_diagnose_device",
    "msx_assess_exposure",
    "msx_get_context",
    "msx_get_plan",
    # INV-17: read only msx's kept inventory, for an Operator.
    "msx_inventory",
    "msx_inventory_changes",
}


def _rpc(client: TestClient, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    response = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert "error" not in payload, payload
    return payload["result"]


def _app(store: PortalStore):
    verifier = StaticBearerVerifier({TENANT: TEST_BEARER})
    return create_app(store, mcp_token_verifier=verifier)


def test_mcp_requires_a_known_tenant_bearer(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    with TestClient(_app(store), base_url=LAPTOP) as client:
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
        assert client.post("/mcp", json=body).status_code == 401
        assert (
            client.post(
                "/mcp",
                json=body,
                headers={"Authorization": "Bearer wrong", "Accept": MCP_HEADERS["Accept"]},
            ).status_code
            == 401
        )
        assert client.post("/mcp", json=body, headers=MCP_HEADERS).status_code == 200


def test_tools_list_is_exactly_read_only_and_schema_backed(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    with TestClient(_app(store), base_url=LAPTOP) as client:
        tools = _rpc(client, "tools/list")["tools"]

    assert {tool["name"] for tool in tools} == EXPECTED_TOOLS
    for tool in tools:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False
        assert tool["outputSchema"]["type"] == "object"


@pytest.mark.no_tenant
def test_tenant_tools_refuse_without_a_tenant_connection(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    calls = {
        "msx_diagnose_access": {"upn": "someone@example.com"},
        "msx_diagnose_device": {
            "row": {
                "device_name": "DEVICE-1",
                "aad_device_id": "00000000-0000-0000-0000-000000000001",
                "client_state": "failed",
                "client_substate": "DownloadFailed",
                "hex_error_code": "0x80072EE2",
                "last_check_in": datetime.now(UTC).isoformat(),
            }
        },
        "msx_assess_exposure": {"target": "CVE-2026-0001", "kind": "cve"},
        "msx_get_context": {"upn": "someone@example.com"},
    }
    with TestClient(_app(store), base_url=LAPTOP) as client:
        for name, arguments in calls.items():
            result = _rpc(client, "tools/call", {"name": name, "arguments": arguments})
            assert result["isError"] is True, (name, result)
            assert NOT_CONNECTED in result["content"][0]["text"], (name, result)


def test_tools_answer_from_the_connected_tenant_with_schema_valid_output(live) -> None:
    server = create_mcp_server(
        live.store,
        token_verifier=LocalOperatorVerifier(tenant_id=TENANT, operator="mcp-test"),
        mode="read_only",
        transport="stdio",
    )
    schemas = {tool.name: tool.outputSchema for tool in asyncio.run(server.list_tools())}
    with live.acting():
        for name, arguments in {
            "msx_diagnose_access": {"upn": "user1@contoso.example"},
            "msx_assess_exposure": {"target": "CVE-2026-0001", "kind": "cve"},
            "msx_get_context": {"upn": "user1@contoso.example"},
        }.items():
            _, structured = asyncio.run(server.call_tool(name, arguments))
            jsonschema.validate(structured, schemas[name])
            assert structured, name
    assert structured["tenant_id"] == TENANT
    assert structured["upn"] == "user1@contoso.example"


def test_tool_error_names_the_legal_next_step(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    with TestClient(_app(store), base_url=LAPTOP) as client:
        result = _rpc(
            client,
            "tools/call",
            {"name": "msx_get_plan", "arguments": {"plan_id": "missing-plan"}},
        )

    assert result["isError"] is True
    message = result["content"][0]["text"]
    assert "create a plan in the app, signed in to Microsoft" in message
    assert "then call msx_get_plan" in message


INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "pytest", "version": "1"},
    },
}


def test_mcp_publishes_no_resource_metadata_while_no_issuer_signs_its_bearers(tmp_path) -> None:
    # The static bearer seam has no authorization server: metadata naming one (or
    # a loopback resource URL on a hosted app) would send clients somewhere false.
    store = PortalStore(data_dir=tmp_path / "portal")
    with TestClient(_app(store), base_url=LAPTOP) as client:
        assert client.get("/.well-known/oauth-protected-resource/mcp").status_code == 404
        refused = client.post("/mcp", json=INITIALIZE)
    assert refused.status_code == 401
    assert "resource_metadata" not in refused.headers.get("www-authenticate", "")


def test_a_laptop_mcp_refuses_a_host_name_that_isnt_loopback(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    with TestClient(_app(store), base_url="http://testserver") as client:
        assert client.post("/mcp", json=INITIALIZE, headers=MCP_HEADERS).status_code == 421


def test_a_hosted_mcp_answers_on_the_name_the_edge_routes_to_it(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("MSX_AUTH_PROVIDER", "proxy")
    server = create_mcp_server(
        PortalStore(data_dir=tmp_path / "portal"),
        token_verifier=StaticBearerVerifier({TENANT: TEST_BEARER}),
    )
    with TestClient(server.streamable_http_app(), base_url="https://msx.contoso.example") as client:
        assert client.post("/mcp", json=INITIALIZE, headers=MCP_HEADERS).status_code == 200
