"""Scenario catalog stays honest, typed, rendered, and served without drift."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from msx_agent.catalog import CATALOG, Scenario, render_scenarios_md, scenario_requires_approve_each
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore


def test_catalog_has_unique_honest_entries() -> None:
    assert len(CATALOG) >= 8
    assert len({scenario.id for scenario in CATALOG}) == len(CATALOG)

    live = [scenario for scenario in CATALOG if scenario.status == "live"]
    assert {scenario.id for scenario in live} == {
        "access-diagnosis",
        "compliance-rescue",
        "vuln-remediation",
        "provisioning-diagnosis",
        "expiry-watchdog",
        "fleet-posture-brief",
        "patch-intelligence",
        "leaver-assurance",
        "remediation-dispatch",
    }
    assert all(scenario.surfaces for scenario in live)
    assert all(scenario.grounding for scenario in live)

    planned = {scenario.id for scenario in CATALOG if scenario.status == "planned"}
    assert planned == {"deployment-tracking", "patch-rollback"}


def test_every_grounding_cites_microsoft_learn() -> None:
    for scenario in CATALOG:
        citations = scenario.grounding.split("; ")
        assert all(c.startswith("https://learn.microsoft.com/") for c in citations), scenario.id


def test_fixed_approve_each_policy_lives_in_catalog_metadata() -> None:
    assert scenario_requires_approve_each("compliance-rescue") is True
    assert scenario_requires_approve_each("patch-rollback") is False
    # An expedite forces a restart and no scoped grant can cover it: approve-each.
    assert scenario_requires_approve_each("vuln-remediation") is True


def test_scenario_is_frozen_and_requires_kebab_id() -> None:
    with pytest.raises(ValidationError):
        CATALOG[0].name = "Renamed"
    assert isinstance(CATALOG[0].surfaces, tuple)

    with pytest.raises(ValidationError):
        Scenario(
            id="Not Kebab",
            name="Invalid",
            kind="read",
            status="planned",
            summary="Rejected before it reaches the catalog.",
            surfaces=(),
            grounding="docs/design-language.md",
            trust="read-only",
        )


def test_committed_scenarios_doc_matches_renderer() -> None:
    scenarios_doc = Path(__file__).parents[1] / "docs" / "SCENARIOS.md"
    assert scenarios_doc.read_text() == render_scenarios_md()


def test_catalog_endpoint_returns_typed_registry(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    client = TestClient(create_app(store))

    response = client.get("/api/catalog")

    assert response.status_code == 200
    payload = response.json()
    assert payload == [scenario.model_dump(mode="json") for scenario in CATALOG]

    view_fields = {"id", "name", "kind", "status", "summary", "surfaces", "grounding", "trust"}
    assert all(view_fields <= entry.keys() for entry in payload)
    assert all(isinstance(entry["surfaces"], list) and entry["surfaces"] for entry in payload)
