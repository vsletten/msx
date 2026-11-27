"""Each scenario page's last run, kept on the server, so leaving a page loses nothing.

Reported 2026-10-23: a fleet brief page said "No fleet brief has been run" after one
had, so nothing seemed to be saved. A run's result lived only in the page that
started it. Now every run is recorded here when
it starts (a job) or finishes (a run inside its request), per tenant, and its page
reads it back when it opens: the result, or the job to keep following, with when it
ran and who ran it. Any web replica reads the same record (CLAUDE.md iron rule 6:
state that persists).

A job's record is a pointer to the job document (``jobs.JOBS``); a run that finished
inside its request is stored whole.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel

from msx_agent.persistence import Backend
from msx_agent.persistence.protocols import MaskedDocument

# migrations/0006_last_runs.sql adds it to the docs table's collection check.
LAST_RUNS = "last_runs"

# One last run per page; the fleet brief keeps posture and change briefs as one.
LastRunKey = Literal["fleet-brief", "cve-list", "leaver", "watchdog", "provisioning"]


class LastRun(BaseModel):
    """A run that finished inside its request: what it returned, when, and by whom."""

    run_at: datetime
    run_by: str
    result: dict[str, Any]


def _key(page: LastRunKey, tenant: str | None) -> str:
    # One record per tenant, as the latest access diagnosis is kept (store.py):
    # another tenant's run never replaces it.
    return page if tenant is None else f"{page}-{tenant}"


def _get(backend: Backend, page: LastRunKey, tenant: str | None) -> dict[str, Any] | None:
    try:
        return backend.docs.get(LAST_RUNS, _key(page, tenant))
    except MaskedDocument:
        return None  # a masked copy of the database: nothing to show


def point_at_job(backend: Backend, page: LastRunKey, tenant: str | None, job_id: str) -> None:
    """Record ``job_id`` as ``page``'s last run, from the moment it starts."""
    backend.docs.put(LAST_RUNS, _key(page, tenant), {"job_id": job_id})


def job_id(backend: Backend, page: LastRunKey, tenant: str | None) -> str | None:
    doc = _get(backend, page, tenant)
    value = doc.get("job_id") if doc else None
    return value if isinstance(value, str) else None


def record(
    backend: Backend,
    page: LastRunKey,
    tenant: str | None,
    result: dict[str, Any],
    run_by: str,
) -> LastRun:
    """Keep a run that finished inside its request as ``page``'s last run."""
    run = LastRun(run_at=datetime.now(UTC), run_by=run_by, result=result)
    backend.docs.put(LAST_RUNS, _key(page, tenant), run.model_dump(mode="json"))
    return run


def latest(backend: Backend, page: LastRunKey, tenant: str | None) -> LastRun | None:
    doc = _get(backend, page, tenant)
    if not doc or "job_id" in doc:
        return None
    try:
        return LastRun.model_validate(doc)
    except ValueError:
        return None  # a record from an older shape: the page starts fresh


__all__ = ["LAST_RUNS", "LastRun", "LastRunKey", "job_id", "latest", "point_at_job", "record"]
