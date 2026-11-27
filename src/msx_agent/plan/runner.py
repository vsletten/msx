"""Scenario-neutral plan lifecycle runner over the deterministic verb registry."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from msx_agent.graph.port import GraphPort
from msx_agent.plan.artifact import PlanArtifact, PlanStatus
from msx_agent.verbs import VERBS
from msx_agent.verbs.base import StepIncomplete, Verb, VerbResult, planned_placeholder


class ExecutionPaused(Exception):
    """A worker stopped at a durable step boundary."""


class VerificationPending(RuntimeError):
    """The tenant hasn't reported the outcome yet: the executed plan stays verifiable."""


class ResultNotReported(VerificationPending):
    """No outcome reported within the tenant's own bound: neither verified nor failed.

    The plan stays executed and verifiable; whatever waits for it stops waiting."""


def _verb(name: str) -> Verb:
    try:
        return VERBS[name]
    except KeyError as exc:
        raise RuntimeError(f"unknown verb '{name}'") from exc


def _preflight(plan: PlanArtifact) -> None:
    for step in plan.steps:
        _verb(step.verb)


def _resolve(value: Any, context: dict[str, Any], *, allow_placeholders: bool) -> Any:
    if isinstance(value, str) and value.startswith("$ref:"):
        key = value.removeprefix("$ref:")
        if key in context and context[key] is not None:
            return context[key]
        if allow_placeholders:
            return planned_placeholder(key)
        raise RuntimeError(f"missing output reference '{key}' from an earlier plan step")
    if isinstance(value, list):
        return [_resolve(item, context, allow_placeholders=allow_placeholders) for item in value]
    if isinstance(value, dict):
        return {
            key: _resolve(item, context, allow_placeholders=allow_placeholders)
            for key, item in value.items()
        }
    return value


def resolve_params(
    params: dict[str, Any],
    context: dict[str, Any],
    *,
    allow_placeholders: bool = True,
) -> dict[str, Any]:
    """Resolve ``$ref:key`` values from outputs of earlier steps.

    Dry-run may render explicit placeholders for values produced by a future write.
    Execution and idempotency probes must pass ``allow_placeholders=False`` so a
    missing earlier output fails closed instead of reaching a deterministic verb.
    """
    return _resolve(params, context, allow_placeholders=allow_placeholders)


def _update_context(context: dict[str, Any], result: VerbResult) -> None:
    context.update({key: value for key, value in result.output.items() if value is not None})


def run_dry_run(client: GraphPort, plan: PlanArtifact) -> list[VerbResult]:
    """Render every planned request without issuing a write."""
    _preflight(plan)
    before = len(client.write_calls)
    context: dict[str, Any] = {}
    results: list[VerbResult] = []
    for step in plan.steps:
        result = _verb(step.verb).run(
            client,
            mode="dry_run",
            **resolve_params(step.params, context, allow_placeholders=True),
        )
        expected = result.output.get("_expected_ring_state")
        if expected is not None:
            # Persist the exact pre-write state in the plan artifact. Execute
            # refuses stale approval if the ring changed after this dry-run.
            step.params["_expected_ring_state"] = expected
        results.append(result)
        _update_context(context, result)
    if len(client.write_calls) != before:
        raise AssertionError("dry-run invariant violated: a write reached the client")
    plan.record_dry_run(results)
    return results


def _merged(earlier: VerbResult | None, attempt: VerbResult) -> VerbResult:
    """A step's record after another attempt at it: both attempts' writes and receipts."""
    if earlier is None:
        return attempt
    return attempt.model_copy(
        update={
            "changed": earlier.changed or attempt.changed,
            "planned_writes": earlier.planned_writes + attempt.planned_writes,
            "executed_writes": earlier.executed_writes + attempt.executed_writes,
            "receipts": earlier.receipts + attempt.receipts,
        }
    )


def execute(
    client: GraphPort,
    plan: PlanArtifact,
    *,
    checkpoint: Callable[[PlanArtifact, int], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> list[VerbResult]:
    """Execute an approved plan and retain durable recovery checkpoints."""
    if plan.status != PlanStatus.APPROVED:
        raise RuntimeError(f"plan is '{plan.status.value}', not approved — refusing to execute")
    _preflight(plan)
    unapproved = [
        index
        for index, step in enumerate(plan.steps)
        if step.approval_required and not step.approved_by
    ]
    if unapproved:
        raise RuntimeError(
            "disruptive step requires separate approval; independent approval required for "
            + ("plan step " if len(unapproved) == 1 else "plan steps ")
            + ", ".join(str(index) for index in unapproved)
        )

    context: dict[str, Any] = {}
    results: list[VerbResult] = []
    for index, step in enumerate(plan.steps):
        if should_stop is not None and should_stop():
            raise ExecutionPaused
        resolved = resolve_params(step.params, context, allow_placeholders=False)
        step.params = resolved
        result = step.execution
        pending = result.output.get("pending_device_ids", []) if result is not None else []
        if result is None or pending:
            try:
                attempt = _verb(step.verb).run(client, mode="execute", **resolved)
            except StepIncomplete as incomplete:
                # It changed the tenant before stopping: keep what it did on the plan.
                step.execution = _merged(result, incomplete.result)
                if checkpoint is not None:
                    checkpoint(plan, index)
                raise incomplete.cause from incomplete
            result = _merged(result, attempt)
            step.execution = result
            activated = result.output.get("synced_device_ids")
            if activated is not None:
                step.params["_activated_device_ids"] = activated
            pending = result.output.get("pending_device_ids", [])
            if checkpoint is not None:
                checkpoint(plan, index)
            if pending:
                raise RuntimeError(
                    "activation incomplete for "
                    + ("managed device: " if len(pending) == 1 else "managed devices: ")
                    + ", ".join(pending)
                )

        results.append(result)
        for write in result.executed_writes:
            if write.method != "PATCH" or not isinstance(write.payload, dict):
                continue
            for future in plan.steps[index + 1 :]:
                expected = future.params.get("_expected_ring_state")
                if expected is None:
                    continue
                for field, value in write.payload.items():
                    if field in expected:
                        expected[field] = value
        _update_context(context, result)

    plan.record_execution(results)
    return results


def probe_idempotency(client: GraphPort, plan: PlanArtifact) -> bool:
    """Re-run deterministic verbs and report whether every step is a no-op."""
    if plan.status not in {PlanStatus.EXECUTED, PlanStatus.VERIFIED}:
        raise RuntimeError("idempotency probe requires an executed plan")
    _preflight(plan)
    context: dict[str, Any] = {}
    changed = False
    for step in plan.steps:
        result = _verb(step.verb).run(
            client,
            mode="execute",
            **resolve_params(step.params, context, allow_placeholders=False),
        )
        changed = changed or result.changed
        _update_context(context, result)
    return not changed


__all__ = [
    "ResultNotReported",
    "VerificationPending",
    "execute",
    "probe_idempotency",
    "resolve_params",
    "run_dry_run",
]
