"""Guarded MCP lifecycle tools over the shared plan/policy/schedule domain."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import jsonschema
import pytest
from fastapi.testclient import TestClient
from mcp.server.auth.provider import AccessToken
from mcp_bearer import StaticBearerVerifier

from msx_agent.gates import GateDecision, HardGate, load_default_policy, save_customer_policy
from msx_agent.plan.policy import AutonomyLevel, GrantScope, class_key
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore

# A laptop's MCP answers only loopback Host names (DNS-rebinding protection).
LAPTOP = "http://127.0.0.1:8700"

TEST_BEARER = "guarded-test-bearer"
TENANT = "contoso"
DEVICE_ID = "705c034c-034c-705c-4c03-5c704c035c70"
SYMPTOM = "Win32 app install is stuck in Company Portal"
PRECONDITIONS = {
    "windows_enterprise_or_education_e3": True,
    "intune_management_extension": True,
    "device_online": True,
}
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
GUARDED_TOOLS = {
    "msx_plan",
    "msx_request_approval",
    "msx_approve_plan",
    "msx_execute_plan",
    "msx_get_run_status",
    "msx_verify_plan",
    "msx_standing_approvals",
    "msx_schedules",
}
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Authorization": f"Bearer {TEST_BEARER}",
}


class OBOVerifier:
    async def verify_token(self, token: str) -> AccessToken | None:
        if token != TEST_BEARER:
            return None
        return AccessToken(
            token=token,
            client_id="fixture-client",
            scopes=["msx.read", "msx.write"],
            subject="fixture-operator",
            claims={
                "tenant_id": TENANT,
                "auth_mode": "obo",
                "preferred_username": "alex@contoso.example",
            },
        )


def _rpc(
    client: TestClient,
    method: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    response = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert "error" not in payload, payload
    return payload["result"]


def _call(client: TestClient, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return _rpc(client, "tools/call", {"name": name, "arguments": arguments})


def _structured(result: dict[str, Any]) -> dict[str, Any]:
    assert result["isError"] is False, result
    return result["structuredContent"]


def _plan_arguments() -> dict[str, Any]:
    return {
        "scenario": "remediation-dispatch",
        "params": {
            "symptom": SYMPTOM,
            "pack_id": "win32-grs-reset",
            "device_id": DEVICE_ID,
            "app_id": "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f",
            "preconditions": PRECONDITIONS,
        },
    }


def test_guarded_mode_lists_eight_extra_schema_backed_tools_with_honest_annotations(
    tmp_path,
) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    app = create_app(store, mcp_token_verifier=OBOVerifier(), mcp_mode="guarded")
    with TestClient(app, base_url=LAPTOP) as client:
        tools = _rpc(client, "tools/list")["tools"]

    by_name = {tool["name"]: tool for tool in tools}
    assert set(by_name) == READ_TOOLS | GUARDED_TOOLS
    expected_annotations = {
        "msx_plan": (False, False, False),
        "msx_request_approval": (True, False, True),
        "msx_approve_plan": (True, False, True),
        "msx_execute_plan": (False, True, True),
        "msx_get_run_status": (True, False, True),
        "msx_verify_plan": (False, False, True),
        "msx_standing_approvals": (True, False, True),
        "msx_schedules": (False, False, False),
    }
    for name, (read_only, destructive, idempotent) in expected_annotations.items():
        assert by_name[name]["annotations"] == {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": idempotent,
            "openWorldHint": False,
        }
        assert by_name[name]["outputSchema"]["type"] == "object"


def test_tools_that_need_a_microsoft_sign_in_say_so(tmp_path) -> None:
    # The MCP has no Microsoft sign-in yet, so these never approve, run or build tenant
    # work; an agent reads that in the description before it calls them.
    store = PortalStore(data_dir=tmp_path / "portal")
    app = create_app(store, mcp_token_verifier=OBOVerifier(), mcp_mode="guarded")
    with TestClient(app, base_url=LAPTOP) as client:
        tools = {tool["name"]: tool for tool in _rpc(client, "tools/list")["tools"]}

    for name in ("msx_plan", "msx_approve_plan", "msx_execute_plan", "msx_verify_plan"):
        assert "signed in to Microsoft" in tools[name]["description"], name
    assert tools["msx_approve_plan"]["annotations"]["readOnlyHint"] is True


def test_guarded_tools_run_plain_tool_lifecycle_and_match_portal_artifact(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    app = create_app(store, mcp_token_verifier=OBOVerifier(), mcp_mode="guarded")
    with TestClient(app, base_url=LAPTOP) as client:
        portal_plan = client.post(
            "/api/remediation-dispatch/plans",
            json=_plan_arguments()["params"],
        ).json()
        tools = {tool["name"]: tool for tool in _rpc(client, "tools/list")["tools"]}

        created = _structured(_call(client, "msx_plan", _plan_arguments()))
        jsonschema.validate(created, tools["msx_plan"]["outputSchema"])
        plan_id = created["plan_id"]
        assert created["status"] == "dry_run"
        assert created["trust_requirement"] == "approve_each"
        assert created["verb_trust_requirements"] == {
            "publish_fix_pack": "approve_each",
            "run_fix_pack": "approve_each",
        }
        assert created["blast_radius_targets"] == 1
        assert created["payload_preview"]

        mcp_plan = _structured(_call(client, "msx_get_plan", {"plan_id": plan_id}))
        assert [step["verb"] for step in mcp_plan["steps"]] == [
            step["verb"] for step in portal_plan["steps"]
        ]
        assert [step["dry_run"]["planned_writes"] for step in mcp_plan["steps"]] == [
            step["dry_run"]["planned_writes"] for step in portal_plan["steps"]
        ]
        assert mcp_plan["receipts"] == portal_plan["receipts"]

        refused = _call(client, "msx_execute_plan", {"plan_id": plan_id})
        assert refused["isError"] is True
        assert "call msx_request_approval" in refused["content"][0]["text"]

        requested = _structured(_call(client, "msx_request_approval", {"plan_id": plan_id}))
        expires = datetime.fromisoformat(requested["expires_at"]).strftime("%Y-%m-%dT%H:%M:%SZ")
        # The link names the moment it lapses; the portal refuses approvals through it after.
        assert requested["approval_url"] == (f"{LAPTOP}/#/plans/{plan_id}/approval/{expires}")
        assert (
            _structured(_call(client, "msx_get_plan", {"plan_id": plan_id}))["status"] == "dry_run"
        )

        # The MCP has no Microsoft sign-in: an OBO identity never approves a tenant plan.
        refused_approval = _call(client, "msx_approve_plan", {"plan_id": plan_id})
        assert refused_approval["isError"] is True
        assert "signed in to Microsoft" in refused_approval["content"][0]["text"]
        assert (
            _structured(_call(client, "msx_get_plan", {"plan_id": plan_id}))["status"] == "dry_run"
        )


def test_static_bearer_needs_standing_grant_and_schedule_create_requires_binding(
    tmp_path,
) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    verifier = StaticBearerVerifier({TENANT: TEST_BEARER})
    app = create_app(store, mcp_token_verifier=verifier, mcp_mode="guarded")
    with TestClient(app, base_url=LAPTOP) as client:
        created = _structured(_call(client, "msx_plan", _plan_arguments()))
        plan_id = created["plan_id"]
        denied = _call(client, "msx_approve_plan", {"plan_id": plan_id})
        assert denied["isError"] is True
        assert "call msx_request_approval" in denied["content"][0]["text"]

        plan = store.load(plan_id)
        key = class_key(plan)
        store.approvals().grant(
            key,
            by="alex",
            now=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=30),
            autonomy=AutonomyLevel.APPROVE_CLASS,
            granted_scope=GrantScope(max_targets_per_run=1, max_targets_per_day=5),
        )
        # A standing grant never stands in for a Microsoft sign-in.
        still_denied = _call(client, "msx_approve_plan", {"plan_id": plan_id})
        assert still_denied["isError"] is True
        assert "signed in to Microsoft" in still_denied["content"][0]["text"]
        assert store.load(plan_id).status.value == "dry_run"

        grants = _structured(_call(client, "msx_standing_approvals", {}))["approvals"]
        assert [grant["class_key"] for grant in grants] == [key]
        assert "msx_grant" not in {tool["name"] for tool in _rpc(client, "tools/list")["tools"]}

        missing_binding = _call(
            client,
            "msx_schedules",
            {
                "operation": "create",
                "request": {
                    "scenario_id": "remediation-dispatch",
                    "params": _plan_arguments()["params"],
                    "cadence": "0 2 * * *",
                    "timezone": "UTC",
                    "created_by": "fixture-workflow",
                },
            },
        )
        assert missing_binding["isError"] is True
        assert "existing standing grant binding" in missing_binding["content"][0]["text"]

        created_schedule = _structured(
            _call(
                client,
                "msx_schedules",
                {
                    "operation": "create",
                    "request": {
                        "scenario_id": "remediation-dispatch",
                        "params": _plan_arguments()["params"],
                        "cadence": "0 2 * * *",
                        "timezone": "UTC",
                        "binding": key,
                        "created_by": "fixture-workflow",
                    },
                },
            )
        )["schedules"][0]
        schedule_id = created_schedule["id"]
        assert created_schedule["binding"] == key

        paused = _structured(
            _call(
                client,
                "msx_schedules",
                {"operation": "pause", "schedule_id": schedule_id, "enabled": False},
            )
        )["schedules"][0]
        assert paused["enabled"] is False
        listed = _structured(_call(client, "msx_schedules", {"operation": "list"}))
        assert [schedule["id"] for schedule in listed["schedules"]] == [schedule_id]


def test_mcp_never_approves_a_tenant_plan_by_grant_or_obo(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    static_app = create_app(
        store,
        mcp_token_verifier=StaticBearerVerifier({TENANT: TEST_BEARER}),
        mcp_mode="guarded",
    )
    with TestClient(static_app, base_url=LAPTOP) as client:
        created = _structured(_call(client, "msx_plan", _plan_arguments()))
        plan = store.load(created["plan_id"])
        plan.confidence = 0.60
        store.save(plan)
        store.approvals().grant(
            class_key(plan),
            by="alex",
            now=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=30),
            autonomy=AutonomyLevel.APPROVE_CLASS,
        )

        refused = _call(client, "msx_approve_plan", {"plan_id": plan.plan_id})
        assert refused["isError"] is True
        assert "signed in to Microsoft" in refused["content"][0]["text"]

    obo_app = create_app(store, mcp_token_verifier=OBOVerifier(), mcp_mode="guarded")
    with TestClient(obo_app, base_url=LAPTOP) as client:
        refused = _call(client, "msx_approve_plan", {"plan_id": plan.plan_id})
        assert refused["isError"] is True
        assert "signed in to Microsoft" in refused["content"][0]["text"]

    unapproved = store.load(plan.plan_id)
    assert unapproved.status.value == "dry_run" and unapproved.approval_basis is None


def test_mcp_plan_executes_policy_from_same_explicit_state_path_as_gates(tmp_path) -> None:
    store = PortalStore(
        data_dir=tmp_path / "portal",
        state_path=tmp_path / "tenant" / "tenant_state.json",
    )
    customer = load_default_policy("vuln-remediation").model_copy(deep=True)
    customer.version = 2
    customer.hard_gates = [
        HardGate(
            id="mcp-critical-wait",
            field="vulnerability.severity",
            op="eq",
            value="Critical",
            effect="force_wait",
            message="MCP tenant policy requires wait",
        )
    ]
    save_customer_policy(customer, store.state_path, backend=store.backend)
    app = create_app(store, mcp_token_verifier=OBOVerifier(), mcp_mode="guarded")

    with TestClient(app, base_url=LAPTOP) as client:
        shown = client.get("/api/gates/vuln-remediation").json()
        created = _structured(
            _call(
                client,
                "msx_plan",
                {"scenario": "vuln-remediation", "params": {"cve_id": "CVE-2026-0001"}},
            )
        )

    plan = store.load(created["plan_id"])
    assert shown["policy_hash"] == customer.policy_hash
    assert plan.policy_hash == shown["policy_hash"]
    assert plan.decision == "wait"
    assert plan.gate_results is not None
    assert GateDecision.model_validate(plan.gate_results).fired_gate_ids == ["mcp-critical-wait"]


def test_mcp_refuses_an_expedite_no_quality_update_fixes_and_names_the_software(
    tmp_path,
) -> None:
    # The fake tenant's Defender names no fixing KB for CVE-2026-0002 (Internet Explorer):
    # a policy that expedites it still gets no plan, and the next step is the software.
    store = PortalStore(
        data_dir=tmp_path / "portal",
        state_path=tmp_path / "tenant" / "tenant_state.json",
    )
    customer = load_default_policy("vuln-remediation").model_copy(deep=True)
    customer.version = 2
    customer.hard_gates = [
        HardGate(
            id="medium-expedites",
            field="vulnerability.severity",
            op="eq",
            value="Medium",
            effect="force_expedite",
            message="this tenant expedites Medium too",
        )
    ]
    save_customer_policy(customer, store.state_path, backend=store.backend)
    app = create_app(store, mcp_token_verifier=OBOVerifier(), mcp_mode="guarded")

    with TestClient(app, base_url=LAPTOP) as client:
        refused = _call(
            client,
            "msx_plan",
            {
                "scenario": "vuln-remediation",
                "params": {"cve_id": "CVE-2026-0002", "days_until_forced_reboot": 1},
            },
        )

    assert refused["isError"] is True
    text = refused["content"][0]["text"]
    assert (
        "Defender names no fixing KB for CVE-2026-0002: it reports the CVE in microsoft "
        "internet_explorer 11.0.26100.1 on 2 devices" in text
    )
    assert "Legal next step: update microsoft internet_explorer 11.0.26100.1" in text
    assert store.list_plans() == []


def test_plan_states_the_grant_that_covers_it_not_a_fixed_approve_each(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    app = create_app(store, mcp_token_verifier=OBOVerifier(), mcp_mode="guarded")
    with TestClient(app, base_url=LAPTOP) as client:
        uncovered = _structured(_call(client, "msx_plan", _plan_arguments()))
        assert uncovered["trust_requirement"] == "approve_each"

        def grant(scope_tag: str) -> None:
            store.approvals().grant(
                uncovered["class_key"],
                by="alex",
                now=datetime.now(UTC),
                expires_at=datetime.now(UTC) + timedelta(days=30),
                autonomy=AutonomyLevel.APPROVE_CLASS,
                granted_scope=GrantScope(
                    scope_tag=scope_tag, max_targets_per_run=1, max_targets_per_day=5
                ),
            )

        # The device carries scope tag "0" (read from the beta device), not "4".
        grant("4")
        assert _structured(_call(client, "msx_plan", _plan_arguments()))["trust_requirement"] == (
            "approve_each"
        )
        grant("0")
        covered = _structured(_call(client, "msx_plan", _plan_arguments()))
    assert covered["trust_requirement"] == "approve_class"
    assert covered["verb_trust_requirements"] == {
        "publish_fix_pack": "approve_class",
        "run_fix_pack": "approve_class",
    }


def test_approval_link_comes_from_the_portal_and_never_from_a_guessed_localhost(
    tmp_path, monkeypatch
) -> None:
    from msx_agent.plan.lifecycle import PlanLifecycleService

    store = PortalStore(data_dir=tmp_path / "portal")
    service = PlanLifecycleService(store)
    plan_id = service.create_plan(
        "remediation-dispatch", _plan_arguments()["params"], provenance="interactive"
    ).plan_id
    monkeypatch.delenv("MSX_PORTAL_URL", raising=False)
    monkeypatch.setenv("MSX_AUTH_PROVIDER", "proxy")
    with pytest.raises(ValueError, match="MSX_PORTAL_URL"):
        service.request_approval(plan_id)  # hosted, and no request says where it is
    monkeypatch.setenv("MSX_PORTAL_URL", "https://msx.contoso.example/")
    link = service.request_approval(plan_id).approval_url
    assert link.startswith(f"https://msx.contoso.example/#/plans/{plan_id}/approval/")
