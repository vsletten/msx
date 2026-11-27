"""Fail-closed customer policy storage with packaged-default fallback."""

from __future__ import annotations

import json
import os
from importlib import resources
from pathlib import Path
from typing import Literal, NamedTuple

from pydantic import ValidationError

from msx_agent.gates.models import ScenarioPolicy
from msx_agent.persistence import Backend
from msx_agent.persistence.file import backend_for_state
from msx_agent.state_paths import default_state_path


class PolicyLoadError(RuntimeError):
    """A present policy cannot safely be used at runtime."""


class EffectivePolicy(NamedTuple):
    policy: ScenarioPolicy
    origin: Literal["default", "customer"]


def gates_root(state_path: Path | None = None) -> Path:
    if state_path is not None:
        tenant_state = Path(state_path).expanduser()
    elif configured := os.environ.get("MSX_STATE"):
        configured_path = Path(configured).expanduser()
        tenant_state = configured_path if configured_path.is_absolute() else default_state_path()
    else:
        tenant_state = default_state_path()
    return tenant_state.parent / "gates"


def customer_policy_path(scenario_id: str, state_path: Path | None = None) -> Path:
    return gates_root(state_path) / f"{scenario_id}.json"


def load_default_policy(scenario_id: str) -> ScenarioPolicy:
    resource = resources.files("msx_agent.gates.defaults").joinpath(f"{scenario_id}.json")
    try:
        payload = json.loads(resource.read_text(encoding="utf-8"))
        policy = ScenarioPolicy.model_validate(payload)
    except FileNotFoundError as exc:
        raise PolicyLoadError(f"no packaged default policy for '{scenario_id}'") from exc
    except (json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise PolicyLoadError(f"packaged policy '{scenario_id}' is invalid: {exc}") from exc
    if policy.status != "active":
        raise PolicyLoadError(f"packaged policy '{scenario_id}' is not active")
    return policy


def load_effective_policy(
    scenario_id: str, state_path: Path | None = None, *, backend: Backend | None = None
) -> EffectivePolicy:
    """Load a customer policy or the wheel-packaged default.

    A present customer document is authoritative: draft, malformed, or mismatched
    documents fail closed instead of silently changing behavior to the default.
    """

    backend = backend or backend_for_state(state_path)
    path = f"gate_policies:{scenario_id}"
    try:
        payload = backend.docs.get("gate_policies", scenario_id)
        if payload is None:
            return EffectivePolicy(load_default_policy(scenario_id), "default")
        path = backend.docs.reference("gate_policies", scenario_id)
        policy = ScenarioPolicy.model_validate(payload)
    except (OSError, json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise PolicyLoadError(f"customer policy '{path}' is invalid: {exc}") from exc
    if policy.scenario_id != scenario_id:
        raise PolicyLoadError(
            f"customer policy scenario '{policy.scenario_id}' does not match '{scenario_id}'"
        )
    if policy.status != "active":
        raise PolicyLoadError(
            f"customer policy '{path}' is {policy.status}; only active policies may run"
        )
    return EffectivePolicy(policy, "customer")


def policy_scenarios(
    state_path: Path | None = None, *, backend: Backend | None = None
) -> list[str]:
    """Scenarios with a policy to show: a packaged default, a customer policy, or both."""

    backend = backend or backend_for_state(state_path)
    packaged = {
        resource.name.removesuffix(".json")
        for resource in resources.files("msx_agent.gates.defaults").iterdir()
        if resource.name.endswith(".json")
    }
    customer = {
        doc["scenario_id"]
        for doc in backend.docs.list("gate_policies")
        if isinstance(doc.get("scenario_id"), str)
    }
    return sorted(packaged | customer)


def save_customer_policy(
    policy: ScenarioPolicy, state_path: Path | None = None, *, backend: Backend | None = None
) -> Path:
    backend = backend or backend_for_state(state_path)
    backend.docs.put(
        "gate_policies",
        policy.scenario_id,
        policy.model_dump(mode="json", exclude={"policy_hash"}, round_trip=True),
    )
    return Path(backend.docs.reference("gate_policies", policy.scenario_id))


write_policy = save_customer_policy
save_policy = save_customer_policy
load_policy = load_effective_policy


__all__ = [
    "EffectivePolicy",
    "PolicyLoadError",
    "customer_policy_path",
    "gates_root",
    "load_default_policy",
    "load_effective_policy",
    "load_policy",
    "policy_scenarios",
    "save_customer_policy",
    "save_policy",
    "write_policy",
]
