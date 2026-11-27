"""Storage only: lifecycle decisions and model validation stay in domain stores."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from datetime import datetime
from typing import Any, Protocol

from msx_agent.wording import plural

Document = dict[str, Any]


class MaskedDocument(Exception):
    """The record exists but its JSON document is masked in this copy of the database."""

    def __init__(self, reference: str):
        super().__init__(
            f"{reference} is masked in this copy of the database; create a new record."
        )


class StagingLost(RuntimeError):
    """A read's staged rows aren't all there at its commit: the read outlived the staging's
    prune (``InventoryRepo.prune_staging``). The commit keeps nothing; the read fails."""

    def __init__(self, staged: int, found: int):
        super().__init__(
            f"msx staged {plural(staged, 'row')} for this read but found {found} when keeping them"
        )


class PlanRepo(Protocol):
    def get(self, plan_id: str) -> Document | None: ...
    def put(self, plan_id: str, doc: Document) -> None: ...
    def list(self) -> list[Document]: ...
    def reference(self, plan_id: str) -> str: ...


class ExecutionLedger(Protocol):
    """Runs and grant reservations; writes persist changed records durably."""

    def read(self) -> Document: ...
    def write(self, payload: Document) -> None: ...

    def check_visible(self, kind: str, key: str) -> None: ...

    def renew_lease(
        self, run_id: str, worker_token: str, *, at: datetime, expires_at: datetime
    ) -> bool | None: ...

    def admission_snapshot(self, grant_class_key: str) -> Document | None: ...


class GrantRepo(Protocol):
    def read(self) -> Document: ...
    def write(self, payload: Document) -> None: ...

    def check_visible(self, kind: str, key: str) -> None: ...


class ScheduleRepo(Protocol):
    def read(self) -> Document: ...
    def write(self, payload: Document) -> None: ...

    def check_visible(self, kind: str, key: str) -> None: ...


class OutboxRepo(Protocol):
    """Notifications by dedup key. One sender at a time: ``claim`` marks a due entry
    ``sending`` under a token until ``until``; only that token's ``finish`` lands."""

    def list(self) -> list[Document]: ...
    def append(self, entries: list[Document]) -> list[str]: ...
    def claim(
        self, dedup_key: str, token: str, *, now: datetime, until: datetime
    ) -> Document | None: ...
    def finish(self, dedup_key: str, token: str, doc: Document) -> bool: ...


class DocRepo(Protocol):
    """Keyed documents and collections, including gate drafts addressed by id."""

    def get(self, collection: str, key: str) -> Document | None: ...
    def put(self, collection: str, key: str, doc: Document, *, create: bool = False) -> None: ...
    def delete(self, collection: str, key: str) -> None: ...
    def list(self, collection: str) -> list[Document]: ...
    def reference(self, collection: str, key: str) -> str: ...
    def key(self, collection: str, reference: str) -> str: ...


class InventoryRepo(Protocol):
    """Inventory sync (``fleet.inventory``, docs/inventory-sync-design.md): each
    tenant's sync (who it acts as and each dataset's last pass), the rows it kept, and
    their changes, as ``{"dataset", "key", "change", "at", "doc"}`` with ``at`` in ISO
    form.

    Each sync document carries a ``fence`` that every write replaces. A write after
    ``start`` names the fence it read and lands only while that is still the stored one,
    checked in the write's own transaction: a pass under a sync that was stopped, turned
    on again or written by another pass keeps nothing (INV-1). ``start`` keeps the
    datasets of the sync it replaces, read in the same transaction.

    A read stages what it reads a page at a time under its ``run`` (INV-6: no read holds
    a whole dataset in memory): a full read's rows (``stage``, which answers the keys the
    run had staged already), a changes read's changes (``stage_changes``, each staged
    once; it answers how many were new). Then, in one transaction (INV-9), and only if
    the run still holds the ``staged`` count the read staged (``prune_staging`` drops runs
    that outlived their reads): ``replace`` keeps the staged changes not kept before,
    records the changes between the kept rows and the staged ones
    (``ignore``: the columns not compared, or None to record none; ``to_the_second``: the
    times compared without their fraction of a second, the text before a ".") and replaces the rows
    with them (INV-3: a changes read's changes change no row).
    It prunes old changes, drops the run's staging and saves the sync document
    ``doc(rows, changes)`` builds, and answers those counts, or None when fenced out. A
    change is kept once per dataset, key, kind and time (INV-3).

    Readers page through what was kept (INV-15), each page with the sync document read
    in the same snapshot, so a page's rows and the read they came from never disagree.
    ``page`` answers up to ``limit`` of a dataset's rows after the key ``after``, in key
    order; ``changes_page`` up to ``limit`` changes newest first (``at``, then dataset,
    key and change) after ``after``, those four, filtered by ``dataset``, ``change`` and
    ``since``. A row (for a change, the row it left: a ``changed`` change's ``row``)
    passes ``filters`` when each named column's value, as text (a string as itself,
    anything else as its JSON), equals the filter's ignoring case."""

    def sync(self, tenant: str) -> Document | None: ...
    def syncs(self) -> list[Document]: ...
    def start(self, tenant: str, doc: Document) -> Document: ...
    def update(self, tenant: str, fence: str, doc: Document) -> bool: ...
    def stage(
        self, run: str, tenant: str, dataset: str, rows: dict[str, Document]
    ) -> list[str]: ...
    def stage_changes(
        self, run: str, tenant: str, dataset: str, changes: list[Document]
    ) -> int: ...
    def unstage(self, run: str) -> None: ...
    def replace(
        self,
        tenant: str,
        fence: str,
        dataset: str,
        run: str,
        *,
        staged: int,
        at: datetime,
        ignore: tuple[str, ...] | None,
        to_the_second: tuple[str, ...] = (),
        doc: Callable[[int, int], Document],
        prune_before: datetime,
    ) -> tuple[int, int] | None: ...
    def rows(self, tenant: str, dataset: str) -> dict[str, Document]: ...
    def changes(self, tenant: str, since: datetime) -> list[Document]: ...
    def page(
        self,
        tenant: str,
        dataset: str,
        *,
        filters: Mapping[str, str],
        after: str | None,
        limit: int,
    ) -> tuple[Document | None, list[tuple[str, Document]]]: ...
    def changes_page(
        self,
        tenant: str,
        *,
        dataset: str | None,
        change: str | None,
        since: datetime | None,
        filters: Mapping[str, str],
        after: tuple[datetime, str, str, str] | None,
        limit: int,
    ) -> tuple[Document | None, list[Document]]: ...
    def prune(self, tenant: str, before: datetime) -> None: ...
    def prune_staging(self, before: datetime) -> None: ...
    def drop(self, tenant: str) -> None: ...


class ConnectionRepo(Protocol):
    """Delegated Microsoft connections keyed by person id (m365_connections, M3).

    Token caches inside are sealed by ``msx_agent.m365.vault``; this layer only
    stores them."""

    def get(self, person_id: str) -> Document | None: ...
    def put(self, person_id: str, doc: Document) -> None: ...
    def list(self) -> list[Document]: ...


class Locks(Protocol):
    def mutex(self, name: str) -> AbstractContextManager[None]: ...
    def read(self, name: str) -> AbstractContextManager[None]: ...


class Backend(Protocol):
    uses_postgres: bool
    plans: PlanRepo
    executions: ExecutionLedger
    grants: GrantRepo
    schedules: ScheduleRepo
    outbox: OutboxRepo
    docs: DocRepo
    connections: ConnectionRepo
    inventory: InventoryRepo
    locks: Locks

    masked_count: int

    def remember_person(self, person_id: str, email: str, name: str) -> None: ...
    def tick_worker(self, worker: str) -> None: ...
    def last_worker_tick(self) -> str | None: ...
    def close(self) -> None: ...
