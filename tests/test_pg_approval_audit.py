"""Promoted approval columns distinguish people from policy/service actors."""

import psycopg
import pytest
from test_policy import NOW, _plan

from msx_agent.plan.artifact import ApprovalBasis
from msx_agent.plan.policy import AutonomyLevel, TrustPolicy, approve_via_policy
from msx_agent.store import TenantStore


def _approval_row(pg, plan_id):
    with psycopg.connect(pg.url) as conn:
        return conn.execute(
            "SELECT approval_kind, approved_by, approved_at FROM plans WHERE plan_id=%s",
            (plan_id,),
        ).fetchone()


def test_autonomous_policy_approval_is_not_a_person_approval(pg_backend_factory, tmp_path):
    pg = pg_backend_factory("autonomous-approval")
    store = TenantStore(data_dir=tmp_path, backend=pg)
    plan = _plan()
    store.save(plan)
    assert _approval_row(pg, plan.plan_id) == (None, None, None)

    approve_via_policy(
        plan,
        TrustPolicy(default_level=AutonomyLevel.AUTONOMOUS),
        store.approvals(),
        now=NOW,
    )
    assert plan.approved_by.startswith("policy:autonomous")
    assert plan.approval_basis.kind == "human"
    assert plan.approved_by_id is None
    store.save(plan)
    kind, actor, approved_at = _approval_row(pg, plan.plan_id)
    assert kind is None and actor is None
    assert approved_at == plan.transitions[-1].at

    # Later lifecycle writes retain the timestamp without inventing a person.
    plan.reject("person@example.test", "test cancellation")
    store.save(plan)
    assert _approval_row(pg, plan.plan_id) == (None, None, approved_at)


@pytest.mark.parametrize(
    ("actor", "basis", "expected_kind"),
    [
        ("person@example.test", "human", "person"),
        ("OBO:person@example.test", "human", "person"),
        ("agent", "human", None),
        ("policy:autonomous", "human", None),
        ("policy:approve-class", "grant", "grant"),
        ("person@example.test", "grant", "grant"),
    ],
)
def test_approval_kind_uses_person_identity_or_explicit_grant(
    pg_backend_factory, tmp_path, actor, basis, expected_kind
):
    pg = pg_backend_factory("approval-provenance")
    store = TenantStore(data_dir=tmp_path, backend=pg)
    plan = _plan()
    plan.approve(actor, basis=ApprovalBasis(kind=basis))
    store.save(plan)
    kind, approved_by, approved_at = _approval_row(pg, plan.plan_id)
    assert kind == expected_kind
    assert (str(approved_by) if approved_by is not None else None) == plan.approved_by_id
    assert approved_at == plan.transitions[-1].at
