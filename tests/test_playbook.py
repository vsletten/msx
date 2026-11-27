"""The flagship end-to-end: CVE → typed plan → dry-run → approve → execute →
verify, plus the wait branch and the idempotency probe."""

import pytest

from msx_agent.chassis.subjects import CATALOG_URL
from msx_agent.plan.artifact import PlanStatus
from msx_agent.playbooks import vra_expedite


@pytest.fixture
def client(graph_client):
    """Run every test here on the fixture client and on LiveGraphClient over fake Graph."""
    return graph_client


def test_documented_medium_cve_decides_wait(client) -> None:
    plan = vra_expedite.build_plan(client, "CVE-2026-0002")
    assert plan.decision == "wait"
    assert plan.steps == []
    assert plan.receipts  # the wait decision carries evidence too
    assert client.write_calls == []


def test_urgent_cve_full_lifecycle(client) -> None:
    plan = vra_expedite.build_plan(client, "CVE-2026-0001", days_until_forced_reboot=1)
    assert plan.decision == "expedite"
    assert [s.verb for s in plan.steps] == [
        "create_entra_group",
        "create_expedited_deployment",
        "set_deployment_audience",
    ]

    vra_expedite.run_dry_run(client, plan)
    assert plan.status == PlanStatus.DRY_RUN
    assert client.write_calls == [], "dry-run must not write"
    assert all(step.dry_run is not None for step in plan.steps)

    plan.approve("alex")
    results = vra_expedite.execute(client, plan)
    assert plan.status == PlanStatus.EXECUTED
    assert all(r.changed for r in results)
    # Symbolic $ref params were resolved and recorded as audit truth.
    audience_step = plan.steps[2]
    assert audience_step.params["profile_id"] not in ("$ref:profile_id", None)

    checks = vra_expedite.verify(client, plan)
    assert plan.status == PlanStatus.VERIFIED
    assert len(checks) == 3
    assert all(c.passed for c in checks)
    assert all(c.receipts for c in checks)

    assert len(plan.undo_plan) == 3  # every executed step is reversible

    probes = vra_expedite.probe_idempotency(client, plan)
    assert all(p.changed is False for p in probes), "re-running verbs must be a no-op"


def test_execute_refuses_unapproved_plan(client) -> None:
    plan = vra_expedite.build_plan(client, "CVE-2026-0001", days_until_forced_reboot=1)
    vra_expedite.run_dry_run(client, plan)
    try:
        vra_expedite.execute(client, plan)
        raise AssertionError("execute must refuse an unapproved plan")
    except RuntimeError as exc:
        assert "not approved" in str(exc)
    assert client.write_calls == []


def test_artifact_is_a_complete_audit_record(client, tmp_path) -> None:
    plan = vra_expedite.build_plan(client, "CVE-2026-0001", days_until_forced_reboot=1)
    vra_expedite.run_dry_run(client, plan)
    plan.approve("alex")
    vra_expedite.execute(client, plan)
    vra_expedite.verify(client, plan)
    path = plan.save(tmp_path)

    raw = path.read_text()
    for marker in (
        "proposed",
        "dry_run",
        "approved",
        "executed",
        "verified",
        "alex",
        "learn.microsoft.com",
        "compensating_action",
    ):
        assert marker in raw, f"audit record missing {marker}"


def test_an_expedite_names_the_release_as_the_catalog_does(client) -> None:
    plan = vra_expedite.build_plan(client, "CVE-2026-0001", days_until_forced_reboot=1)
    items = client.get(CATALOG_URL, purpose="the newest expeditable quality update")["value"]
    newest = max(
        (
            item
            for item in items
            if item.get("@odata.type") == "#microsoft.graph.windowsQualityUpdateCatalogItem"
            and item.get("isExpeditable") is True
        ),
        key=lambda item: item["releaseDateTime"],
    )
    step = plan.steps[1]
    assert step.params["quality_update_release"] == newest["releaseDateTime"]
    assert step.params["release_name"] == newest["displayName"]
    assert newest["displayName"] in step.expected_effect
    assert "hard gate 'severity-critical-or-high' matched" in plan.rationale
