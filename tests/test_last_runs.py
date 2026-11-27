"""Each scenario page's last run comes back when the page opens again (msx_agent.last_runs).

Reported 2026-10-23: the Fleet brief page said "No fleet brief has been run" after one
had, because a run's result lived only in the page that started it. Every page that
runs something reads its last run back from the server, whoever ran it.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from fastapi.testclient import TestClient
from portal_jobs import finished_job, fleet_result

from msx_agent import last_runs
from msx_agent.monitor.notify import NotificationConfig
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore

LEAVER = "user3@contoso.example"


def _portal(tmp_path) -> tuple[TestClient, PortalStore]:
    store = PortalStore(
        data_dir=tmp_path / "portal",
        state_path=tmp_path / "portal" / "tenant_state.json",
    )
    store.notifier().save_config(
        NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/msx")
    )
    return TestClient(create_app(store)), store


def test_nothing_run_yet_reads_back_as_null(tmp_path) -> None:
    portal, _ = _portal(tmp_path)
    for path in (
        "/api/fleet/latest",
        "/api/scenarios/cves/latest",
        "/api/leaver-assurance/runs/latest",
        "/api/watchdog/runs/latest",
        "/api/provisioning/diagnose/latest",
    ):
        answer = portal.get(path)
        assert answer.status_code == 200, (path, answer.text)
        assert answer.json() is None, path


def test_a_fleet_brief_is_still_there_when_the_page_opens_again(tmp_path) -> None:
    portal, _ = _portal(tmp_path)
    started = portal.post("/api/fleet/runs", params={"mode": "posture"}, json={"notify": "digest"})
    brief = fleet_result(portal, started)

    # A new page load: nothing but the server's record.
    last = portal.get("/api/fleet/latest").json()
    assert last["job_id"] == started.json()["job_id"]
    assert last["kind"] == "fleet-posture"
    assert last["status"] == "done"
    assert last["result"] == brief
    assert last["started_by_name"]
    assert "started_by" not in last  # the person's id stays on the server

    # A change brief is the page's last run once it starts.
    fleet_result(portal, portal.post("/api/fleet/snapshot", json={}))
    changes = portal.post("/api/fleet/runs", params={"mode": "changes"}, json={})
    assert portal.get("/api/fleet/latest").json()["job_id"] == changes.json()["job_id"]
    fleet_result(portal, changes)
    assert portal.get("/api/fleet/latest").json()["kind"] == "fleet-changes"


def test_a_running_brief_someone_else_started_is_followed_not_lost(tmp_path) -> None:
    """The team's last run, whoever started it; a running job stays followable, and one
    whose process died reads back as failed rather than running forever."""
    portal, store = _portal(tmp_path)
    now = datetime.now(UTC)
    job = {
        "job_id": "job-other",
        "kind": "fleet-posture",
        "scenario_id": "fleet-posture-brief",
        "status": "running",
        "started_by": "someone-else",
        "started_by_name": "Rae Approver",
        "started_at": now.isoformat(),
        "heartbeat_at": now.isoformat(),
    }
    store.backend.docs.put("gate_jobs", "job-other", job)
    # Another tenant's last run is never this one's.
    last_runs.point_at_job(store.backend, "fleet-brief", "another-tenant", "job-other")
    assert portal.get("/api/fleet/latest").json() is None
    last_runs.point_at_job(store.backend, "fleet-brief", store.acting_tenant(), "job-other")

    last = portal.get("/api/fleet/latest").json()
    assert last["status"] == "running"
    assert last["started_by_name"] == "Rae Approver"
    # Polling by id stays the starter's own; the page follows the last run instead.
    assert portal.get("/api/fleet/jobs/job-other").status_code == 404

    silent = (now - timedelta(minutes=10)).isoformat()
    store.backend.docs.put("gate_jobs", "job-other", job | {"heartbeat_at": silent})
    stale = portal.get("/api/fleet/latest").json()
    assert stale["status"] == "failed"
    assert "no heartbeat" in stale["error"]


def test_the_cve_list_is_the_tenants_not_one_browser_tabs(tmp_path) -> None:
    portal, _ = _portal(tmp_path)
    started = portal.post("/api/scenarios/cves/jobs", json={})
    listed = finished_job(portal, started, "/api/scenarios/cves/jobs")
    last = portal.get("/api/scenarios/cves/latest").json()
    assert last["job_id"] == listed["job_id"]
    assert last["result"] == listed["result"]


def test_runs_inside_a_request_are_kept_with_when_and_who(tmp_path) -> None:
    portal, _ = _portal(tmp_path)

    leaver = portal.post("/api/leaver-assurance/runs", json={"upn": LEAVER, "notify": "digest"})
    assert leaver.status_code == 200, leaver.text
    watchdog = portal.post(
        "/api/watchdog/runs", json={"within_days": 30, "as_of": "2026-07-01", "notify": "digest"}
    )
    assert watchdog.status_code == 200, watchdog.text
    provisioning = portal.post("/api/provisioning/diagnose", json={"device": "DEVICE-01"})
    assert provisioning.status_code == 200, provisioning.text

    for answer, path in (
        (leaver, "/api/leaver-assurance/runs/latest"),
        (watchdog, "/api/watchdog/runs/latest"),
        (provisioning, "/api/provisioning/diagnose/latest"),
    ):
        ran = answer.json()
        assert ran["run_at"] and ran["run_by"], path
        assert portal.get(path).json() == ran, path

    assert portal.get("/api/leaver-assurance/runs/latest").json()["upn"] == LEAVER


@pytest.mark.parametrize(
    "failure",
    [OSError("disk full"), psycopg.OperationalError("server closed the connection")],
    ids=["file", "postgres"],
)
def test_work_that_ran_is_answered_even_when_its_last_run_cannot_be_kept(
    tmp_path, monkeypatch, failure
) -> None:
    """Keeping the last run is the page's convenience; the run itself is the answer.
    Production keeps it in Postgres, whose errors are not OSErrors."""
    portal, _ = _portal(tmp_path)

    def unavailable(*_args, **_kwargs):
        raise failure

    monkeypatch.setattr(last_runs, "point_at_job", unavailable)
    monkeypatch.setattr(last_runs, "record", unavailable)

    started = portal.post("/api/fleet/runs", params={"mode": "posture"}, json={"notify": "digest"})
    assert started.status_code == 202, started.text
    assert fleet_result(portal, started)

    ran = portal.post("/api/provisioning/diagnose", json={"device": "DEVICE-01"})
    assert ran.status_code == 200, ran.text
    assert ran.json()["run_at"] is None
