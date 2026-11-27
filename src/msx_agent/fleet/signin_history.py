"""The sign-in log, kept a day at a time, so a fleet brief doesn't wait on Microsoft for it.

Reported 2026-10-27: the fleet brief always timed out on the Graph call for 23 days of
history. The fix asked for: read the previous day's history each night on a schedule
and keep the last 60 days or so in the database, so a brief makes no live Graph calls
for historical data. On the pilot tenant the brief's read of the 23
days before the last week outlasted its 100 s bound, run after run, and its access
findings said those days went unsearched.

A person turns it on from the Fleet brief page. msx's worker then reads each UTC day of
the sign-in log once, ``SETTLED_AFTER`` the day ends, as that person (their Microsoft
connection, as a schedule acts as its creator), and keeps the day's Conditional Access
failures: all a brief looks for in the log. A brief takes the kept days and reads only
the rest live (``posture.signin_plan``): yesterday and today, and any day not kept yet.

How long a day is kept: as long as the tenant keeps it (diagnosis.signin_retention: 30
days on P1 and P2, 7 on Free), the window the brief reports. A day kept longer would be
one no brief reads.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from pydantic import BaseModel

from msx_agent.chassis.diagnosis import signin_retention
from msx_agent.deadline import each_call_bounded
from msx_agent.fleet.posture import KeptDay, read_signins
from msx_agent.graph.live import GraphRequestError, outlives_its_request
from msx_agent.graph.port import GraphPort
from msx_agent.hosting import IDLE_CEILING, POLL_SECONDS, backoff
from msx_agent.jobs import JOB_CALL_S, JOB_CALL_WHY
from msx_agent.m365.context import acting_connection
from msx_agent.m365.tokens import ApiNotGranted, AuthorizationExpired
from msx_agent.persistence import Backend
from msx_agent.persistence.protocols import MaskedDocument
from msx_agent.portal.auth import Role

if TYPE_CHECKING:
    from msx_agent.store import TenantStore

LOGGER = logging.getLogger(__name__)

# migrations/0007_signin_history.sql adds it to the docs table's collection check.
SIGNIN_HISTORY = "signin_history"

# Learn documents no latency for the sign-in log read through Graph. The one figure it
# gives for sign-in data is that signInActivity "might take up to 24 hours to update"
# (https://learn.microsoft.com/entra/identity/monitoring-health/reference-log-latency).
# A day is read once, this long after it ends, so what reached the log late is in it;
# until then a brief reads the day from Microsoft, as it reads today.
SETTLED_AFTER = timedelta(hours=24)
# Owned: a read that failed is tried again an hour later. The read either answers within
# its bound or it doesn't; trying sooner meets the same slow log, and each try can hold
# Microsoft's call for its whole bound. Hourly still tries a slow day many times a day.
RETRY_AFTER = timedelta(hours=1)
# The loop's own database pool, not pg_backend's shared one: the worker's main loop
# closes that one after every tick (worker.run), which would close it under a day's
# read, and this loop's close would close it under the main loop's. The loop is one
# thread making one database call at a time, and a held lock reuses its connection
# (persistence.pg PgBackend.connection); the second is a spare.
POOL_SIZE = 2


class Reader(BaseModel):
    """Who the nightly read acts as on one tenant, and how it's going."""

    kind: Literal["reader"] = "reader"
    tenant: str
    person_id: str
    name: str
    since: datetime
    # How many days the tenant keeps, as of the last read: the days wanted.
    window_days: int | None = None
    # Why the read can't act as this person any more; a person keeps it again as themselves.
    paused: str | None = None
    # The last pass that failed before reaching a day (Entra or Microsoft didn't answer).
    error: str | None = None
    error_at: datetime | None = None


class HistoryDay(BaseModel):
    """One UTC day: what was kept of it, or its latest read that failed."""

    kind: Literal["day"] = "day"
    tenant: str
    day: date
    kept: KeptDay | None = None
    error: str | None = None
    retry_at: datetime | None = None


def _reader_key(tenant: str) -> str:
    return f"{tenant}.reader"


def _day_key(tenant: str, day: date) -> str:
    return f"{tenant}.{day.isoformat()}"


def _midnight(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=UTC)


def _get(backend: Backend, key: str) -> dict[str, Any] | None:
    try:
        return backend.docs.get(SIGNIN_HISTORY, key)
    except MaskedDocument:
        return None  # a masked copy of the database: nothing kept


def reader(backend: Backend, tenant: str) -> Reader | None:
    doc = _get(backend, _reader_key(tenant))
    return Reader.model_validate(doc) if doc else None


def _readers(backend: Backend) -> list[Reader]:
    return [
        Reader.model_validate(doc)
        for doc in backend.docs.list(SIGNIN_HISTORY)
        if doc.get("kind") == "reader"
    ]


def days(backend: Backend, tenant: str) -> dict[date, HistoryDay]:
    found = [
        HistoryDay.model_validate(doc)
        for doc in backend.docs.list(SIGNIN_HISTORY)
        if doc.get("kind") == "day" and doc.get("tenant") == tenant
    ]
    return {entry.day: entry for entry in found}


def kept(backend: Backend, tenant: str) -> dict[date, KeptDay]:
    """The kept days a brief on ``tenant`` reads instead of Microsoft."""
    return {day: entry.kept for day, entry in days(backend, tenant).items() if entry.kept}


def keep(backend: Backend, tenant: str, person_id: str, name: str, now: datetime) -> Reader:
    """Read ``tenant``'s sign-in log nightly as this person from now on.

    What earlier readers kept stays: those days were read all the same."""
    previous = reader(backend, tenant)
    started = Reader(
        tenant=tenant,
        person_id=person_id,
        name=name,
        since=now,
        window_days=previous.window_days if previous else None,
    )
    backend.docs.put(SIGNIN_HISTORY, _reader_key(tenant), started.model_dump(mode="json"))
    return started


def _delete(backend: Backend, key: str) -> None:
    try:
        backend.docs.delete(SIGNIN_HISTORY, key)
    except FileNotFoundError:
        pass  # already gone: a pass let the day go, or another stop got there first


def stop(backend: Backend, tenant: str) -> None:
    """Stop reading ``tenant``'s sign-in log, and let go of what was kept.

    The reader goes first, so a pass under way sees it stopped and keeps nothing more."""
    _delete(backend, _reader_key(tenant))
    for day in days(backend, tenant):
        _delete(backend, _day_key(tenant, day))


def wanted_days(now: datetime, window_days: int) -> list[date]:
    """The days a brief at ``now`` reads, newest first: from yesterday back as many days
    as the tenant keeps. Today hasn't ended."""
    today = now.astimezone(UTC).date()
    return [today - timedelta(days=back) for back in range(1, window_days + 1)]


def due_at(entry: HistoryDay | None, day: date) -> datetime | None:
    """When ``day`` should be read: ``SETTLED_AFTER`` it ends, and never before a failed
    read's ``retry_at``. None: kept."""
    if entry is not None and entry.kept is not None:
        return None
    at = _midnight(day) + timedelta(days=1) + SETTLED_AFTER
    if entry is not None and entry.retry_at is not None:
        at = max(at, entry.retry_at)
    return at


def _still(backend: Backend, current: Reader) -> bool:
    """``current`` is still the tenant's reader: nobody stopped the read or kept it as
    themselves since this pass began. A pass writes nothing for a reader that isn't."""
    now = reader(backend, current.tenant)
    return now is not None and (now.person_id, now.since) == (current.person_id, current.since)


def _put_reader(backend: Backend, current: Reader) -> None:
    if _still(backend, current):
        backend.docs.put(
            SIGNIN_HISTORY, _reader_key(current.tenant), current.model_dump(mode="json")
        )


def _pause(backend: Backend, current: Reader, why: str) -> None:
    _put_reader(backend, current.model_copy(update={"paused": why}))


def _refused(error: Exception) -> bool:
    """Microsoft refused the person, not the moment: every read would be refused alike.
    A 401 or 403 means their role doesn't read the sign-in log (docs/m365-permissions.md
    G8) or the subscriptions (G29)."""
    if isinstance(error, (AuthorizationExpired, ApiNotGranted)):
        return True
    return isinstance(error, GraphRequestError) and error.status in (401, 403)


def sync(
    store: TenantStore,
    *,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    should_stop: Callable[[], bool] = lambda: False,
) -> int:
    """Read every due day of every kept tenant, newest first; return how many were read."""
    if store.m365 is None:
        return 0  # no tenant here (e.g. a laptop): nothing to read
    read = 0
    for current in _readers(store.backend):
        if should_stop():
            break
        if current.paused is None:
            read += _sync_tenant(store, current, clock, should_stop)
    return read


def _sync_tenant(
    store: TenantStore,
    current: Reader,
    clock: Callable[[], datetime],
    should_stop: Callable[[], bool],
) -> int:
    runtime = store.m365
    assert runtime is not None
    backend = store.backend
    if not _anything_due(backend, current, clock()):
        return 0
    connection = runtime.connections.get(UUID(current.person_id))
    if connection is None or not runtime.live(connection) or connection.tenant_id != current.tenant:
        _pause(
            backend,
            current,
            f"{current.name} is no longer signed in to Microsoft on msx, so the nightly "
            "read can't act as them.",
        )
        return 0
    token = acting_connection.set(connection)
    read = 0
    try:
        # As a background job's calls are: each its own bound, no request's deadline.
        with outlives_its_request(), each_call_bounded(JOB_CALL_S, JOB_CALL_WHY):
            # Turning it on takes msx's Operator role (portal.auth); losing it stops it,
            # as the roles Entra confirms now say.
            verified = runtime.verified(connection)
            if verified is None or runtime.role(verified) < Role.operator:
                _pause(
                    backend,
                    current,
                    f"{current.name} no longer has msx's Operator role, which the nightly "
                    "read needs.",
                )
                return 0
            client = store.client()
            window_days = signin_retention(client).window.days
            current = current.model_copy(
                update={"window_days": window_days, "error": None, "error_at": None}
            )
            _put_reader(backend, current)
            wanted = wanted_days(clock(), window_days)
            entries = days(backend, current.tenant)
            for day in wanted:
                if should_stop() or not _still(backend, current):
                    break
                entry = entries.get(day)
                at = due_at(entry, day)
                if at is None or at > clock():
                    continue
                entry = _read_day(client, current, day, entry, clock)
                if not _still(backend, current):
                    break  # stopped while this day was read: keep nothing more
                backend.docs.put(
                    SIGNIN_HISTORY, _day_key(current.tenant, day), entry.model_dump(mode="json")
                )
                read += 1
            for day in set(entries) - set(wanted):
                if day < wanted[-1]:  # older than the tenant keeps: no brief reads it
                    _delete(backend, _day_key(current.tenant, day))
    except Exception as error:
        if _refused(error):
            why = f"Microsoft refused the nightly read as {current.name}: {error}"
            _pause(backend, current, why)
        else:
            # Entra or Microsoft didn't answer, or a day couldn't be stored: the page
            # says so, and the pass is tried again RETRY_AFTER later.
            LOGGER.exception("sign-in history: reading %s's log failed", current.tenant)
            _put_reader(
                backend, current.model_copy(update={"error": str(error), "error_at": clock()})
            )
    finally:
        acting_connection.reset(token)
    return read


def _read_day(
    client: GraphPort,
    current: Reader,
    day: date,
    entry: HistoryDay | None,
    clock: Callable[[], datetime],
) -> HistoryDay:
    started = clock()
    start = _midnight(day)
    try:
        signins = read_signins(client, start, start + timedelta(days=1))
        error = signins.unanswered
    except GraphRequestError as refused:
        if _refused(refused):
            raise  # about the person, not the day: the pass pauses
        signins, error = None, str(refused)
    if error is not None or signins is None:
        failed = entry or HistoryDay(tenant=current.tenant, day=day)
        return failed.model_copy(update={"error": error, "retry_at": clock() + RETRY_AFTER})
    return HistoryDay(
        tenant=current.tenant,
        day=day,
        kept=KeptDay(
            day=day,
            url=signins.call.url,
            read_at=started,
            read_by=current.name,
            pages=signins.pages,
            rows=signins.rows,
            seconds=signins.seconds,
            signins=signins.signins,
        ),
    )


def _anything_due(backend: Backend, current: Reader, now: datetime) -> bool:
    due = next_due(backend, now, [current])
    return due is not None and due <= now


def next_due(
    backend: Backend, now: datetime, readers: list[Reader] | None = None
) -> datetime | None:
    """When the next pass of any kept tenant is due; None: nothing to read."""
    times: list[datetime] = []
    for current in _readers(backend) if readers is None else readers:
        if current.paused is not None:
            continue
        if current.error_at is not None:
            times.append(current.error_at + RETRY_AFTER)
            continue
        if current.window_days is None:
            times.append(now)  # never read: how many days it keeps is still to learn
            continue
        entries = days(backend, current.tenant)
        times.extend(
            at
            for day in wanted_days(now, current.window_days)
            if (at := due_at(entries.get(day), day)) is not None
        )
    return min(times, default=None)


def _settled(now: datetime, window_days: int) -> list[date]:
    """The wanted days already ``SETTLED_AFTER`` their end: the ones that can be kept."""
    return [
        day
        for day in wanted_days(now, window_days)
        if _midnight(day) + timedelta(days=1) + SETTLED_AFTER <= now
    ]


def status(backend: Backend, tenant: str, now: datetime) -> dict[str, Any]:
    """What the Fleet brief page shows of the nightly read on ``tenant``."""
    current = reader(backend, tenant)
    entries = days(backend, tenant)
    window = current.window_days if current and current.window_days else None
    wanted = wanted_days(now, window) if window else []
    kept_days = sorted(day for day in wanted if (entry := entries.get(day)) and entry.kept)
    read_at = [entry.kept.read_at for entry in entries.values() if entry.kept]
    due = next_due(backend, now, [current]) if current else None
    if current and current.window_days is None and current.error_at is None:
        # Never read: due at once, but with no reader the loop (run) slept its idle
        # ceiling, so the first pass starts within that of turning it on. On the pilot tenant,
        # 2026-10-27, it started six minutes after.
        due = current.since + timedelta(seconds=IDLE_CEILING)
    return {
        "keeping": current is not None,
        "reader": None
        if current is None
        else {
            "name": current.name,
            "since": current.since.isoformat(),
            "paused": current.paused,
            "error": current.error,
        },
        "window_days": window,
        "kept_days": len(kept_days),
        # Yesterday isn't kept until it settles: a brief reads it from Microsoft.
        "keepable_days": len(_settled(now, window)) if window else None,
        "oldest": kept_days[0].isoformat() if kept_days else None,
        "newest": kept_days[-1].isoformat() if kept_days else None,
        "last_read_at": max(read_at).isoformat() if read_at else None,
        "failing": [
            {
                "day": day.isoformat(),
                "error": entry.error,
                "retry_at": entry.retry_at.isoformat() if entry.retry_at else None,
            }
            for day in wanted
            if (entry := entries.get(day)) is not None and entry.kept is None and entry.error
        ],
        "next_read_at": due.isoformat() if due is not None else None,
    }


def own_store() -> TenantStore:
    """A store on the loop's own database pool (``POOL_SIZE``), or the file backend
    without a database."""
    from msx_agent.store import TenantStore

    url = os.environ.get("DATABASE_URL")
    if not url:
        return TenantStore()
    from msx_agent.persistence.pg import PgBackend

    return TenantStore(backend=PgBackend(url, max_size=POOL_SIZE))


def run(
    store_factory: Callable[[], TenantStore],
    stop: threading.Event,
    *,
    once: bool = False,
) -> None:
    """The worker's sign-in history loop: read what's due, then sleep until the next pass
    is, at most ``IDLE_CEILING``; after a pass that raised, the worker recipe's backoff.

    Its own thread and database pool (``worker.run``, ``own_store``), so a long day's
    read never holds up the notifications and schedules the main loop sends and runs."""
    from msx_agent.m365.runtime import install_m365

    delay = POLL_SECONDS
    while not stop.is_set():
        store = store_factory()
        try:
            install_m365(store)
            sync(store, should_stop=stop.is_set)
            now = datetime.now(UTC)
            due = next_due(store.backend, now)
            delay = IDLE_CEILING if due is None else (due - now).total_seconds()
            delay = min(IDLE_CEILING, max(POLL_SECONDS, delay))
        except Exception:
            if once:
                raise
            delay = backoff(delay)
            LOGGER.exception("sign-in history pass failed; retrying in %.0f s", delay)
        finally:
            if store.m365 is not None:
                store.m365.close()
            store.backend.close()
        if once:
            return
        stop.wait(delay)


__all__ = [
    "POOL_SIZE",
    "RETRY_AFTER",
    "SETTLED_AFTER",
    "SIGNIN_HISTORY",
    "HistoryDay",
    "Reader",
    "days",
    "due_at",
    "keep",
    "kept",
    "next_due",
    "own_store",
    "reader",
    "run",
    "status",
    "stop",
    "sync",
    "wanted_days",
]
