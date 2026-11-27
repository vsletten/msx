"""Portal monitoring endpoints: notification config and RCA over HTTP."""

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from msx_agent.monitor import rca
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore


@pytest.fixture
def client(tmp_path):
    store = PortalStore(data_dir=tmp_path / "portal")
    return TestClient(create_app(store))


def test_react_unified_plan_route_creates_a_plan(client) -> None:
    created = client.post(
        "/api/plans",
        json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1, "judgment": "rules"},
    )
    assert created.status_code == 200
    assert created.json()["plan_id"]

    schema = client.get("/openapi.json").json()["paths"]
    assert "/api/plans" in schema


def test_notification_config_round_trip(client) -> None:
    cfg = client.get("/api/notifications/config").json()
    cfg["channels"] = ["teams", "webhook"]
    updated = client.put("/api/notifications/config", json=cfg).json()
    assert updated["channels"] == ["teams", "webhook"]
    assert client.get("/api/notifications/config").json()["channels"] == ["teams", "webhook"]


def test_rca_over_http(client, monkeypatch) -> None:
    # The fake tenant's device last checked in on 2026-07-10; judge it from then.
    class _Then(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 7, 10, 12, 0, tzinfo=UTC)

    monkeypatch.setattr(rca, "datetime", _Then)
    failed_row = {
        "device_name": "DEVICE-03",
        "aad_device_id": "9c3f1064-99e3-4c77-b080-2f6053e52d03",
        "client_state": "failed",
        "client_substate": "downloadFailed",
        "hex_error_code": "0x80072EE2",
        "last_check_in": "2026-07-10T12:00:00Z",
    }

    diagnosis = client.post("/api/rca/update-failure", json=failed_row).json()
    assert "selective proxy/firewall filtering" in diagnosis["verdict"]
    assert any(f["kind"] == "exonerated" for f in diagnosis["findings"])
    assert diagnosis["remediation"]
