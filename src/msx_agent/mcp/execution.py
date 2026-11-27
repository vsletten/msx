"""Thin MCP-side adapter to the shared domain execution coordinator.

TASK-154 exposes this through guarded tools. Keeping this seam in the domain
foundation prevents a second MCP-only run ledger from ever becoming authority.
"""

from __future__ import annotations

from msx_agent.plan.execution import ExecutionRun
from msx_agent.store import TenantStore


def execute_plan(
    store: TenantStore,
    plan_id: str,
    *,
    grant_class_key: str | None = None,
) -> ExecutionRun:
    return store.execution().execute(
        plan_id,
        source="mcp",
        grant_class_key=grant_class_key,
    )


def verify_plan(store: TenantStore, plan_id: str) -> ExecutionRun:
    return store.execution().verify(plan_id, source="mcp")


__all__ = ["execute_plan", "verify_plan"]
