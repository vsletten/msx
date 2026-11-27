"""Background jobs: a heartbeat says a running job lives, nothing reopens a finished one, and
a job's Microsoft reads aren't bound by the deadline of the request that started it."""

from __future__ import annotations

import threading
import time
from datetime import datetime

import httpx
import pytest
from fake_graph import token_provider

from msx_agent import sources
from msx_agent.graph.live import (
    Deadline,
    GraphDeadlineExceeded,
    LiveGraphClient,
    current_deadline,
    deadline,
)
from msx_agent.jobs import failure, load_job, start_job
from msx_agent.persistence.file import backend_for_state

DEVICES = f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices"


def _wait(predicate, seconds: float = 5.0) -> None:
    deadline = time.monotonic() + seconds
    while not predicate():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.005)


def test_a_running_job_heartbeats_and_its_outcome_is_final(tmp_path) -> None:
    backend = backend_for_state(tmp_path / "tenant_state.json")
    release = threading.Event()

    def work() -> dict:
        assert release.wait(5)
        return {"rows": []}

    job = start_job(
        "replay", "vuln-remediation", "person-1", work, backend=backend, heartbeat_seconds=0.01
    )

    def heartbeat() -> datetime:
        return datetime.fromisoformat(backend.docs.get("gate_jobs", job.job_id)["heartbeat_at"])

    # Refreshed while the work runs, and still running to a reader with a short lease.
    _wait(lambda: heartbeat() > job.heartbeat_at)
    running = load_job(job.job_id, "person-1", backend=backend, lease_seconds=1)
    assert running is not None and running.status == "running"

    release.set()
    _wait(lambda: backend.docs.get("gate_jobs", job.job_id)["status"] != "running")
    time.sleep(0.05)  # several heartbeat intervals: none may reopen the finished job
    done = load_job(job.job_id, "person-1", backend=backend, lease_seconds=0)
    assert done is not None
    assert done.status == "done"
    assert done.result == {"rows": []}


def test_a_worker_thread_that_cannot_start_leaves_a_terminal_job(tmp_path, monkeypatch) -> None:
    backend = backend_for_state(tmp_path / "tenant_state.json")

    def cannot_start(_thread) -> None:
        raise RuntimeError("no worker thread available")

    monkeypatch.setattr(threading.Thread, "start", cannot_start)

    with pytest.raises(RuntimeError, match="no worker thread available"):
        start_job(
            "cve-list",
            "vuln-remediation",
            "person-1",
            lambda: {"rows": []},
            backend=backend,
            heartbeat_seconds=1,
        )

    stored = backend.docs.list("gate_jobs")
    assert len(stored) == 1
    assert stored[0]["status"] == "failed"
    assert stored[0]["error_status"] == 500
    assert stored[0]["finished_at"] is not None


def test_a_jobs_reads_outlive_the_request_deadline_it_started_under(tmp_path) -> None:
    backend = backend_for_state(tmp_path / "tenant_state.json")
    devices = {"value": [{"id": "device-1"}]}
    live = LiveGraphClient(
        token_provider, transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=devices))
    )
    request_over = threading.Event()
    seen: list[Deadline | None] = []

    def work() -> dict:
        assert request_over.wait(5)
        seen.append(current_deadline())
        return live.get(DEVICES, "replay")

    with deadline(0.05, "a test request's budget"):
        job = start_job(
            "replay", "vuln-remediation", "person-1", work, backend=backend, heartbeat_seconds=1
        )
        time.sleep(0.1)
        # Control: the same read, made under the expired request deadline, is refused.
        with pytest.raises(GraphDeadlineExceeded, match="a test request's budget"):
            live.get(DEVICES, "request")
        request_over.set()
    # The request is over; its caller would read the job afresh, with no deadline.
    _wait(lambda: backend.docs.get("gate_jobs", job.job_id)["status"] != "running")

    done = load_job(job.job_id, "person-1", backend=backend, lease_seconds=60)
    assert done is not None
    assert (done.status, done.error) == ("done", None)
    assert done.result == devices
    # The job's read ran under no caller deadline: each read gets graph.live's own bound.
    assert seen == [None]


def test_a_job_records_its_outcome_outside_the_request_deadline_it_started_under(
    tmp_path, monkeypatch
) -> None:
    # Database waits follow the caller's deadline, so an outcome written under an
    # expired request deadline gets no time to wait for a connection or a lock.
    backend = backend_for_state(tmp_path / "tenant_state.json")
    request_over = threading.Event()
    writes: list[tuple[str, Deadline | None]] = []
    put = backend.docs.put

    def recording_put(collection, key, value, **kwargs):
        writes.append((value["status"], current_deadline()))
        return put(collection, key, value, **kwargs)

    monkeypatch.setattr(backend.docs, "put", recording_put)

    def work() -> dict:
        assert request_over.wait(5)
        return {"ok": True}

    with deadline(0.05, "a test request's budget"):
        start_job(
            "compile", "vuln-remediation", "person-1", work, backend=backend, heartbeat_seconds=60
        )
        time.sleep(0.1)
        request_over.set()
    _wait(lambda: any(status != "running" for status, _ in writes))

    assert writes[0][0] == "running"  # recorded inside the request, which was still open
    assert [entry for entry in writes if entry[0] != "running"] == [("done", None)]


def test_a_job_that_runs_out_of_time_says_so_rather_than_microsoft_refused() -> None:
    due = Deadline(0.0, 60.0, "a test bound")
    exc = GraphDeadlineExceeded(
        "GET",
        "/v1.0/deviceManagement/managedDevices",
        429,
        "TooManyRequests",
        due,
        "Microsoft answered 429 and asked us to wait 120 s",
        retry_after=120.0,
    )

    status, message = failure("replay", exc)

    assert status == 504
    assert "asked us to wait 120 s" in message
    assert "refused" not in message


def test_each_call_a_job_makes_gets_the_graph_sdks_request_timeout_not_the_edges(
    tmp_path,
) -> None:
    """Live on the pilot tenant (2026-10-16), one sign-in read of a fleet-brief job outlasted
    the edge's 60 s, though no edge waits on a job. A job's calls get the 100 s
    Microsoft's Graph SDK gives a request; a deadline declared inside still applies."""
    from msx_agent.deadline import default_deadline
    from msx_agent.hosting import EDGE_REQUEST_TIMEOUT_S
    from msx_agent.jobs import JOB_CALL_S

    backend = backend_for_state(tmp_path / "tenant_state.json")

    def work() -> dict:
        own = default_deadline()
        with deadline(1, "a deadline the work declares"):
            declared = default_deadline()
        return {"own": [own.seconds, own.why], "declared": declared.seconds}

    with deadline(0.05, "a test request's budget"):
        job = start_job(
            "replay", "vuln-remediation", "p", work, backend=backend, heartbeat_seconds=1
        )
    _wait(lambda: backend.docs.get("gate_jobs", job.job_id)["status"] != "running")

    done = load_job(job.job_id, "p", backend=backend, lease_seconds=60)
    assert done is not None and done.result is not None, done
    seconds, why = done.result["own"]
    assert seconds == JOB_CALL_S == 100 != EDGE_REQUEST_TIMEOUT_S
    assert "Graph SDK" in why
    assert done.result["declared"] == 1

    # Outside a job, a call with no declared deadline still gets the edge's limit.
    assert default_deadline().seconds == EDGE_REQUEST_TIMEOUT_S
