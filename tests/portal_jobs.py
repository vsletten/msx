"""Follow a portal job (Gates or Fleet page) to its outcome, as the browser does."""

from __future__ import annotations

import time

from fastapi.testclient import TestClient


def finished_job(portal: TestClient, started, jobs: str = "/api/gates/jobs") -> dict:
    """The job ``started`` (a 202 answer) once it is done or failed, read from ``jobs``."""

    assert started.status_code == 202, started.text
    job = started.json()
    assert job["status"] == "running"
    deadline = time.monotonic() + 10
    while job["status"] == "running" and time.monotonic() < deadline:
        time.sleep(0.01)
        polled = portal.get(f"{jobs}/{job['job_id']}")
        assert polled.status_code == 200, polled.text
        job = polled.json()
    assert job["status"] != "running", "the job never finished"
    return job


def fleet_result(portal: TestClient, started) -> dict:
    """A fleet run's or snapshot's result, once its job is done."""

    job = finished_job(portal, started, "/api/fleet/jobs")
    assert job["status"] == "done", job
    return job["result"]
