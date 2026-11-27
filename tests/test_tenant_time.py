"""The tenant's clock: one zone, set by an operator, never assumed to be UTC."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from msx_agent.plan.policy import GrantScope
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore
from msx_agent.store import GRANT_NEEDS_TENANT_TIME

CLASS_KEY = "remediation-dispatch:fixture-class"


def _portal(tmp_path) -> tuple[TestClient, PortalStore]:
    store = PortalStore(data_dir=tmp_path / "portal")
    return TestClient(create_app(store)), store


@pytest.mark.parametrize(
    "scope",
    [GrantScope(max_targets_per_day=5), GrantScope(change_window="20:00-06:00")],
    ids=["daily-cap", "change-window"],
)
def test_a_grant_read_on_the_tenant_clock_is_refused_until_its_zone_is_set(
    tmp_path, monkeypatch, scope
) -> None:
    monkeypatch.delenv("MSX_TENANT_TIMEZONE")
    store = PortalStore(data_dir=tmp_path / "portal")
    now = datetime.now(UTC)
    with pytest.raises(ValueError, match="MSX_TENANT_TIMEZONE"):
        store.approvals().grant(
            CLASS_KEY,
            "approver@contoso.example",
            now=now,
            expires_at=now + timedelta(days=1),
            granted_scope=scope,
        )
    assert store.approvals().list() == []
    # A grant with neither reads no local time, so it doesn't wait for the zone.
    plain = GrantScope(max_targets_per_run=1)
    assert store.approvals().grant(
        CLASS_KEY,
        "approver@contoso.example",
        now=now,
        expires_at=now + timedelta(days=1),
        granted_scope=plain,
    )

    monkeypatch.setenv("MSX_TENANT_TIMEZONE", "Europe/London")
    assert (
        PortalStore(data_dir=tmp_path / "portal")
        .approvals()
        .grant(
            CLASS_KEY,
            "approver@contoso.example",
            now=now,
            expires_at=now + timedelta(days=1),
            granted_scope=scope,
        )
    )


def test_the_refusal_says_why_and_how_to_set_the_zone() -> None:
    assert "MSX_TENANT_TIMEZONE" in GRANT_NEEDS_TENANT_TIME
    assert "daily cap" in GRANT_NEEDS_TENANT_TIME and "change window" in GRANT_NEEDS_TENANT_TIME


@pytest.mark.parametrize("configured", ["", "Not/AZone"])
def test_status_says_when_the_tenant_zone_is_unset(tmp_path, monkeypatch, configured) -> None:
    monkeypatch.setenv("MSX_TENANT_TIMEZONE", configured)
    portal, _ = _portal(tmp_path)
    status = portal.get("/api/status").json()
    assert status["tenant_timezone"] is None and status["tenant_timezone_set"] is False
    assert status["tenant_timezone_note"] == GRANT_NEEDS_TENANT_TIME


def test_status_reports_the_tenant_zone(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("MSX_TENANT_TIMEZONE", "Pacific/Auckland")
    portal, _ = _portal(tmp_path)
    status = portal.get("/api/status").json()
    assert status["tenant_timezone"] == "Pacific/Auckland" and status["tenant_timezone_set"] is True
    assert status["tenant_timezone_note"] is None


def test_the_watchdog_runs_on_the_tenant_date(tmp_path, monkeypatch) -> None:
    # Kiritimati is UTC+14: for ten hours of every day its date is not UTC's.
    monkeypatch.setenv("MSX_TENANT_TIMEZONE", "Pacific/Kiritimati")
    portal, _ = _portal(tmp_path)
    run = portal.post("/api/watchdog/runs", json={}).json()
    assert run["as_of"] == datetime.now(ZoneInfo("Pacific/Kiritimati")).date().isoformat()


def test_the_watchdog_asks_for_a_date_until_the_tenant_zone_is_set(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("MSX_TENANT_TIMEZONE")
    portal, _ = _portal(tmp_path)
    refused = portal.post("/api/watchdog/runs", json={})
    assert refused.status_code == 409
    assert "MSX_TENANT_TIMEZONE" in refused.json()["detail"]
    named = portal.post("/api/watchdog/runs", json={"as_of": "2026-07-01"})
    assert named.status_code == 200 and named.json()["as_of"] == "2026-07-01"


def test_a_schedule_names_the_zone_its_cadence_is_read_in(tmp_path) -> None:
    portal, _ = _portal(tmp_path)
    body = {"params": {}, "cadence": "0 2 * * *"}
    assert portal.post("/api/schedules", json=body).status_code == 422
