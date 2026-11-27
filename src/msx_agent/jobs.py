"""Work that can outlast a web request runs as a background job, so no request waits on it.

The sign-in proxy ends a request after 60 s. Some work can take longer on a real
tenant: a gates compile (one text-model call, plus a repair) and replay (one TypeSafe
call per CVE, Defender reads per device), a fleet brief, which reads every
Conditional Access failure in the tenant's sign-in log, and the tenant's CVE list, which
reads a Defender row per machine, software and CVE. On the pilot tenant on 2026-10-16, a
posture brief was still reading its 30 days of sign-ins when its request's 60 s ran
out. A POST starts the job and returns its id at once; the caller polls ``load_job``
until it is done or failed.

A job's state is a document in the ``JOBS`` collection, readable from any web replica.
Its work runs on a thread of the web process that started it, acting as the person who
started it (the thread runs in a copy of the request's context). It drops the request's
deadline (``graph.live.outlives_its_request``), so each Microsoft read gets graph.live's
own bound rather than whatever the request had left: ``JOB_CALL_S`` for each call, not
the edge's 60 s, since no edge waits on a job. While the work runs, a heartbeat thread
refreshes ``heartbeat_at``; a running job whose heartbeat is older than the lease has
lost its process, and reads back as failed.
"""

from __future__ import annotations

import contextvars
import logging
import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import httpx
from pydantic import BaseModel

from msx_agent.deadline import each_call_bounded
from msx_agent.gates.compiler import CompileError
from msx_agent.gates.storage import PolicyLoadError
from msx_agent.graph.live import GraphDeadlineExceeded, GraphRequestError, outlives_its_request
from msx_agent.judgment.backends import JudgmentError
from msx_agent.persistence import Backend
from msx_agent.persistence.protocols import MaskedDocument

LOGGER = logging.getLogger(__name__)

# Named when gates were the only jobs; the docs table's collection check lists it
# (migrations/0004_gate_jobs.sql).
JOBS = "gate_jobs"

# Each call a job makes (a Microsoft read, a database wait) gets the 100 s Microsoft's
# Graph SDK gives a request (msgraph-sdk-python-core, src/msgraph_core/_constants.py,
# DEFAULT_REQUEST_TIMEOUT = 100). Not the edge's 60 s: no request waits on a job. On
# the pilot tenant (2026-10-16) one sign-in read of a fleet brief took longer than 60 s.
JOB_CALL_S = 100.0
JOB_CALL_WHY = (
    f"a background job gives each call {JOB_CALL_S:.0f} s, the timeout Microsoft's Graph SDK "
    "gives a request"
)

JobKind = Literal[
    "compile", "replay", "fleet-posture", "fleet-changes", "fleet-snapshot", "cve-list"
]

# What a job's storage failure names: the thing it couldn't read or record.
_STORED: dict[JobKind, str] = {
    "compile": "policy draft",
    "replay": "policy replay",
    "fleet-posture": "fleet brief",
    "fleet-changes": "fleet brief",
    "fleet-snapshot": "fleet snapshot",
    "cve-list": "CVE list",
}

# What a job's other failures and lost heartbeats name.
_NOUN: dict[JobKind, str] = {
    "compile": "compile",
    "replay": "replay",
    "fleet-posture": "posture brief",
    "fleet-changes": "change brief",
    "fleet-snapshot": "snapshot",
    "cve-list": "CVE list",
}


class Job(BaseModel):
    job_id: str
    kind: JobKind
    scenario_id: str
    status: Literal["running", "done", "failed"]
    started_by: str
    # Who started it, as the page names them to anyone who opens it later.
    started_by_name: str | None = None
    started_at: datetime
    finished_at: datetime | None = None
    # The job's outcome as the API returns it (a draft bundle, a report, a brief).
    result: dict[str, Any] | None = None
    error: str | None = None
    # The status the same failure answered with when the work ran inside the request:
    # 422 carries compiler validation messages, 409 a refusal, 5xx Microsoft or a fault.
    error_status: int | None = None
    # Refreshed every heartbeat while the work runs, by the process running it.
    heartbeat_at: datetime


class JobRefused(Exception):
    """The work refused its own result, with the status and message to report."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def failure(kind: JobKind, exc: Exception) -> tuple[int, str]:
    """The status and message a failed job reports; never a secret or a response body."""

    if isinstance(exc, JobRefused):
        return exc.status, str(exc)
    if isinstance(exc, CompileError):
        return 422, str(exc)
    if isinstance(exc, (JudgmentError, PolicyLoadError, ValueError)):
        return 409, str(exc)
    if isinstance(exc, GraphDeadlineExceeded):
        # Microsoft didn't refuse: it was slow, or asked for a wait past the bound.
        return 504, f"{exc}."
    if isinstance(exc, GraphRequestError):
        # Method, redacted path, status and Graph's error code only.
        return 502, f"Microsoft refused the request: {exc}."
    if isinstance(exc, httpx.TransportError):
        progress = getattr(exc, "msx_read_progress", None)
        suffix = f" ({progress})." if isinstance(progress, str) else ""
        return 504, f"Microsoft didn't answer in time ({type(exc).__name__}).{suffix} Try again."
    if isinstance(exc, OSError):
        return 409, f"{_STORED[kind]} storage is unavailable"
    LOGGER.error("%s job failed", kind, exc_info=exc)
    return 500, f"The {_NOUN[kind]} failed ({type(exc).__name__}); the server log has the details."


def _finish(
    job: Job,
    work: Callable[[], dict[str, Any]],
    backend: Backend,
    heartbeat_seconds: float,
) -> None:
    stop = threading.Event()
    # Held for every write, so no heartbeat lands after the outcome and reopens the job.
    writing = threading.Lock()

    def beat() -> None:
        while not stop.wait(heartbeat_seconds):
            with writing:
                if stop.is_set():
                    return
                alive = job.model_copy(update={"heartbeat_at": datetime.now(UTC)})
                try:
                    backend.docs.put(JOBS, job.job_id, alive.model_dump(mode="json"))
                except Exception:
                    LOGGER.exception("%s job %s heartbeat failed", job.kind, job.job_id)

    threading.Thread(target=beat, name=f"job-{job.kind}-heartbeat", daemon=True).start()
    # The job outlives the request that started it: its Microsoft calls and its own
    # database writes (the outcome below) get their per-call bounds, not what was left
    # of the request's deadline, which has usually passed by the time it finishes.
    with outlives_its_request(), each_call_bounded(JOB_CALL_S, JOB_CALL_WHY):
        try:
            result = work()
            update: dict[str, Any] = {"status": "done", "result": result}
        except Exception as exc:
            status, message = failure(job.kind, exc)
            update = {"status": "failed", "error": message, "error_status": status}
        now = datetime.now(UTC)
        finished = job.model_copy(update={**update, "finished_at": now, "heartbeat_at": now})
        with writing:
            stop.set()
            try:
                backend.docs.put(JOBS, job.job_id, finished.model_dump(mode="json"))
            except Exception:
                LOGGER.exception("%s job %s could not record its outcome", job.kind, job.job_id)


def start_job(
    kind: JobKind,
    scenario_id: str,
    started_by: str,
    work: Callable[[], dict[str, Any]],
    *,
    backend: Backend,
    heartbeat_seconds: float,
    started_by_name: str | None = None,
) -> Job:
    """Record a running job, start ``work`` on its own thread, and return at once."""

    now = datetime.now(UTC)
    job = Job(
        job_id=uuid.uuid4().hex,
        kind=kind,
        scenario_id=scenario_id,
        status="running",
        started_by=started_by,
        started_by_name=started_by_name,
        started_at=now,
        heartbeat_at=now,
    )
    backend.docs.put(JOBS, job.job_id, job.model_dump(mode="json"), create=True)
    context = contextvars.copy_context()
    worker = threading.Thread(
        target=context.run,
        args=(_finish, job, work, backend, heartbeat_seconds),
        name=f"job-{kind}-{job.job_id}",
        daemon=True,
    )
    try:
        worker.start()
    except Exception as exc:
        status, message = failure(kind, exc)
        failed_at = datetime.now(UTC)
        failed = job.model_copy(
            update={
                "status": "failed",
                "error": message,
                "error_status": status,
                "finished_at": failed_at,
                "heartbeat_at": failed_at,
            }
        )
        try:
            backend.docs.put(JOBS, job.job_id, failed.model_dump(mode="json"))
        except Exception:
            LOGGER.exception("%s job %s could not record worker startup failure", kind, job.job_id)
        raise
    return job


def load_job(job_id: str, started_by: str, *, backend: Backend, lease_seconds: float) -> Job | None:
    """The job, to the person who started it; None for anyone else or an unknown id.

    Any process may read it. A running job whose heartbeat is older than the lease has
    lost the process that ran it (a restart, or a release that replaced it)."""

    job = shared_job(job_id, backend=backend, lease_seconds=lease_seconds)
    return job if job is not None and job.started_by == started_by else None


def shared_job(job_id: str, *, backend: Backend, lease_seconds: float) -> Job | None:
    """The job, to anyone who may open its page: a page's last run (``last_runs``)
    is the team's, so whoever opens the page sees it, whoever started it."""

    try:
        doc = backend.docs.get(JOBS, job_id)
    except MaskedDocument:
        return None  # a masked copy of the database
    if doc is None:
        return None
    job = Job.model_validate(doc)
    silent = datetime.now(UTC) - job.heartbeat_at
    if job.status == "running" and silent > timedelta(seconds=lease_seconds):
        return job.model_copy(
            update={
                "status": "failed",
                "error": (
                    f"The server stopped working on this {_NOUN[job.kind]}: no heartbeat for "
                    f"{int(silent.total_seconds())} s. Start it again."
                ),
                "error_status": 409,
            }
        )
    return job


__all__ = [
    "JOBS",
    "JOB_CALL_S",
    "Job",
    "JobKind",
    "JobRefused",
    "failure",
    "load_job",
    "shared_job",
    "start_job",
]
