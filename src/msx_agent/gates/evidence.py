"""Canonical evidence registries for scenario-policy gates."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from msx_agent.verbs.base import VerbResult

_VULN_REMEDIATION_EXAMPLE: dict[str, Any] = {
    "cve": {"id": "CVE-0000-0000"},
    "vulnerability": {
        "severity": "Medium",
        "cvss_v3": 0.0,
        "public_exploit": False,
        "exploit_verified": False,
        "exploit_in_kit": False,
        "exposed_machines_global": 0,
    },
    "devices": {"count": 0, "names": ["device.example"]},
}

_EXAMPLES = {"vuln-remediation": _VULN_REMEDIATION_EXAMPLE}


def vulnerability_evidence(cve_id: str, impact: VerbResult | dict[str, Any]) -> dict[str, Any]:
    """Build the canonical nested evidence from the VRA impact output."""

    output = impact.output if isinstance(impact, VerbResult) else impact
    vuln = output["vulnerability"]
    devices = output["devices"]
    return {
        "cve": {"id": cve_id},
        "vulnerability": {
            "severity": vuln["severity"],
            "cvss_v3": vuln["cvssV3"],
            "public_exploit": vuln["publicExploit"],
            "exploit_verified": vuln["exploitVerified"],
            "exploit_in_kit": vuln["exploitInKit"],
            "exposed_machines_global": vuln["exposedMachines"],
        },
        "devices": {
            "count": len(devices),
            "names": [device["computer_dns_name"] for device in devices],
        },
    }


build_evidence = vulnerability_evidence


def _json_type(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        if not value:
            return "array"
        return f"array[{_json_type(value[0])}]"
    if value is None:
        return "null"
    return "object"


def _leaves(value: dict[str, Any], prefix: str = "") -> dict[str, str]:
    result: dict[str, str] = {}
    for key, item in value.items():
        path = f"{prefix}.{key}" if prefix else key
        if isinstance(item, dict):
            result.update(_leaves(item, path))
        else:
            result[path] = _json_type(item)
    return result


def evidence_schema(scenario_id: str) -> dict[str, str]:
    """Publish the scenario's allowed dotted evidence leaves and JSON types."""

    try:
        example = _EXAMPLES[scenario_id]
    except KeyError as exc:
        raise ValueError(f"unknown scenario evidence schema '{scenario_id}'") from exc
    return _leaves(example)


def evidence_example(scenario_id: str) -> dict[str, Any]:
    try:
        return deepcopy(_EXAMPLES[scenario_id])
    except KeyError as exc:
        raise ValueError(f"unknown scenario evidence schema '{scenario_id}'") from exc


def value_at_path(evidence: dict[str, Any], path: str) -> Any:
    current: Any = evidence
    traversed: list[str] = []
    for part in path.split("."):
        traversed.append(part)
        if not isinstance(current, dict) or part not in current:
            raise ValueError(f"unknown evidence path '{path}' (missing {'.'.join(traversed)})")
        current = current[part]
    return current


def project_evidence(evidence: dict[str, Any], paths: list[str]) -> dict[str, Any]:
    """Project dotted leaves into their original nested shape."""

    projected: dict[str, Any] = {}
    for path in paths:
        value = value_at_path(evidence, path)
        parts = path.split(".")
        cursor = projected
        for part in parts[:-1]:
            existing = cursor.setdefault(part, {})
            if not isinstance(existing, dict):  # pragma: no cover - schema prevents collisions
                raise ValueError(f"evidence path collision at '{path}'")
            cursor = existing
        cursor[parts[-1]] = deepcopy(value)
    return projected


__all__ = [
    "build_evidence",
    "evidence_example",
    "evidence_schema",
    "project_evidence",
    "value_at_path",
    "vulnerability_evidence",
]
