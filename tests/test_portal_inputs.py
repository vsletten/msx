"""Request shapes the portal accepts come from what produces them, not from guesses."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore


@pytest.mark.parametrize("route", ["/api/gates/sign", "/api/gates/discard"])
@pytest.mark.parametrize("draft_id", ["not-a-draft", "../active", "VRA-EXPEDITE-" + "0" * 64])
def test_a_draft_id_must_have_the_shape_the_compiler_gives_it(tmp_path, route, draft_id) -> None:
    # The compiler names a draft "<scenario id>-<sha256 policy hash>".
    portal = TestClient(create_app(PortalStore(data_dir=tmp_path / "portal")))
    assert portal.post(route, json={"draft_id": draft_id}).status_code == 422


def test_a_compiler_shaped_draft_id_reaches_the_draft_store(tmp_path) -> None:
    portal = TestClient(create_app(PortalStore(data_dir=tmp_path / "portal")))
    missing = portal.post("/api/gates/discard", json={"draft_id": "vra-expedite-" + "0" * 64})
    assert missing.status_code == 409  # well formed, and simply not there


def test_the_portal_starts_every_notify_choice_at_the_servers_default() -> None:
    import re
    from pathlib import Path

    from msx_agent.portal import app

    types = (Path(__file__).parents[1] / "frontend" / "src" / "types.ts").read_text()
    ui_default = re.search(r'DEFAULT_NOTIFY_MODE: NotifyMode = "(\w+)"', types)
    assert ui_default is not None
    requests = (
        app.PatchExposureRunRequest,
        app.LeaverRunRequest,
        app.FleetRunRequest,
        app.WatchdogRunRequest,
        app.ScheduleCreateRequest,
    )
    assert {str(model.model_fields["notify"].default) for model in requests} == {
        ui_default.group(1)
    }
