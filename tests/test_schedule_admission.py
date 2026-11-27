"""Immediate capacity admission remains separate from durable execution authorization."""

from datetime import timedelta

import pytest
from test_plan_execution import NOW, PARAMS

from msx_agent.plan.execution import PlanExecutionCoordinator
from msx_agent.plan.policy import AutonomyLevel, GrantScope, NotifyWindow, class_key
from msx_agent.playbooks.remediation_dispatch import build_plan
from msx_agent.portal.store import PortalStore
from msx_agent.schedule import ScheduleCreate


def _legacy_capacity(portal, key, targets):
    schedules = portal.schedules()
    schedules.add(
        ScheduleCreate(
            timezone="UTC",
            params=PARAMS,
            binding=key,
            run_now=True,
            cadence="0 0 1 1 *",
            created_by="fixture",
        ),
        now=NOW,
    )
    [run] = schedules.claim_due(now=NOW)
    assert schedules.reserve_grant_capacity(
        run.id, class_key=key, targets=targets, local_date="2026-08-05", max_targets_per_day=targets
    )


@pytest.mark.parametrize("autonomy", list(AutonomyLevel))
def test_capacity_admission_applies_only_to_immediate_grant_execution(tmp_path, autonomy):
    portal = PortalStore(data_dir=tmp_path)
    candidate = build_plan(**PARAMS, now=NOW)
    key = class_key(candidate)
    portal.approvals().grant(
        key,
        "fixture",
        now=NOW,
        expires_at=NOW + timedelta(days=30),
        autonomy=autonomy,
        granted_scope=GrantScope(max_targets_per_day=1),
        notify_window=NotifyWindow(minutes=15) if autonomy is AutonomyLevel.NOTIFY_WINDOW else None,
    )
    _legacy_capacity(portal, key, 1)
    execution = PlanExecutionCoordinator(portal, now=lambda: NOW).store
    assert execution.daily_capacity_exhausted(candidate, key, tenant_timezone="UTC") is (
        autonomy in {AutonomyLevel.APPROVE_CLASS, AutonomyLevel.AUTONOMOUS}
    )
    assert execution.list() == []
    assert portal.list_plans() == []


def test_capacity_admission_includes_legacy_reservations_on_the_tenant_date(tmp_path):
    portal = PortalStore(data_dir=tmp_path)
    candidate = build_plan(**PARAMS, now=NOW)
    key = class_key(candidate)
    portal.approvals().grant(
        key,
        "fixture",
        now=NOW,
        expires_at=NOW + timedelta(days=30),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        granted_scope=GrantScope(max_targets_per_day=5),
    )
    _legacy_capacity(portal, key, 5)
    execution = PlanExecutionCoordinator(portal, now=lambda: NOW).store
    before = portal.backend.executions.read()
    assert execution.daily_capacity_exhausted(candidate, key, tenant_timezone="UTC")
    assert execution.daily_capacity_exhausted(candidate, key, tenant_timezone="UTC")
    assert not execution.daily_capacity_exhausted(
        candidate, key, tenant_timezone="America/Los_Angeles"
    )
    assert portal.backend.executions.read() == before  # admission neither reserves nor migrates


def test_missing_expired_and_different_grants_keep_the_existing_park_or_refusal_path(tmp_path):
    portal = PortalStore(data_dir=tmp_path)
    candidate = build_plan(**PARAMS, now=NOW)
    key = class_key(candidate)
    execution = PlanExecutionCoordinator(portal, now=lambda: NOW).store
    assert not execution.daily_capacity_exhausted(candidate, key, tenant_timezone="UTC")
    portal.approvals().grant(
        key,
        "fixture",
        now=NOW - timedelta(days=2),
        expires_at=NOW - timedelta(days=1),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        granted_scope=GrantScope(max_targets_per_day=1),
    )
    assert not execution.daily_capacity_exhausted(candidate, key, tenant_timezone="UTC")
    portal.approvals().grant(
        "another-class",
        "fixture",
        now=NOW,
        expires_at=NOW + timedelta(days=30),
        autonomy=AutonomyLevel.APPROVE_CLASS,
        granted_scope=GrantScope(max_targets_per_day=1),
    )
    assert not execution.daily_capacity_exhausted(candidate, "another-class", tenant_timezone="UTC")
