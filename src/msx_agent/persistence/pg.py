"""Document repositories with immediately committed writes and session mutexes.

Migrations (``migrations/*.sql``) are applied by the operator, in filename order,
and by the test harness. Constructing this backend does
not open a connection or run DDL. DATABASE_URL is passed to psycopg unchanged.
"""

from __future__ import annotations

import base64
import threading
from collections.abc import Callable, Mapping
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime
from time import monotonic
from typing import Any

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from msx_agent.deadline import default_deadline
from msx_agent.hosting import EDGE_REQUEST_TIMEOUT_S
from msx_agent.persistence.protocols import Document, MaskedDocument, StagingLost


@dataclass
class _Held:
    connection: psycopg.Connection
    names: set[str] = field(default_factory=set)
    snapshots: dict[str, Document] = field(default_factory=dict)


_HELD: ContextVar[dict[str, _Held] | None] = ContextVar("msx_pg_mutexes", default=None)
_CACHE: dict[str, PgBackend] = {}
_CACHE_LOCK = threading.Lock()
_LOCAL_LOCKS: dict[tuple[str, str], threading.Lock] = {}
# A connection for every thread that can hold one at once, so waiting on the pool
# is the exception: the web process runs sync endpoints on AnyIO's default limiter
# of 40 threads (https://anyio.readthedocs.io/en/stable/threads.html), plus the
# schedule timer and its lease heartbeat. Never more than half of Neon's smallest
# direct-connection cap, max(100, ...) less 7 reserved for its superuser
# (https://neon.com/docs/reference/compatibility): web and worker each hold a pool,
# and the worker's sign-in history loop a small one of its own (2 connections,
# fleet.signin_history.POOL_SIZE), still within the half.
ANYIO_THREADS = 40
NEON_MIN_CONNECTIONS = 100 - 7
POOL_MAX_SIZE = min(ANYIO_THREADS + 2, NEON_MIN_CONNECTIONS // 2)
_LEDGER_QUERIES = {
    "execution": {
        "runs": "SELECT doc FROM execution_runs WHERE doc <> '{}'::jsonb",
        "legacy_schedule_reservations": (
            "SELECT doc FROM grant_reservations WHERE source = 'legacy-scheduler' "
            "AND doc <> '{}'::jsonb"
        ),
    },
    "schedule": {
        "schedules": "SELECT doc FROM schedules WHERE doc <> '{}'::jsonb",
        "runs": "SELECT doc FROM schedule_runs WHERE doc <> '{}'::jsonb",
    },
}


def wait_left() -> float:
    """How long one database wait (in-process admission, pool checkout, row or
    advisory lock) may take: what is left of the caller's deadline, or, with none
    declared, the per-call bound every msx call gets (deadline.default_deadline)."""
    return max(0.0, default_deadline().at - monotonic())


_READY_ONLY_S = 0.001


def _lock_timeout(seconds: float) -> str:
    # lock_timeout 0 disables the timeout, so a spent deadline still waits 1 ms at most.
    return f"{max(1, int(seconds * 1000))}ms"


@contextmanager
def _local_mutex(url: str, name: str):
    # Share admission across backend/pool instances for the same database.
    with _CACHE_LOCK:
        local = _LOCAL_LOCKS.setdefault((url, name), threading.Lock())
    if not local.acquire(timeout=wait_left()):
        raise psycopg.errors.LockNotAvailable("Another execution is in progress; retry.")
    try:
        yield
    finally:
        local.release()


def _prior(backend: PgBackend, name: str) -> Document | None:
    held = (_HELD.get() or {}).get(backend.url)
    return held.snapshots.get(name) if held is not None and name in held.names else None


def _snapshot(backend: PgBackend, name: str, payload: Document) -> None:
    held = (_HELD.get() or {}).get(backend.url)
    if held is not None and name in held.names:
        held.snapshots[name] = deepcopy(payload)


def _ledger_query(queries: dict[str, str]):
    # One statement gives paired collections one committed database snapshot.
    return sql.SQL("SELECT {}").format(
        sql.SQL(", ").join(sql.SQL("ARRAY({})").format(sql.SQL(q)) for q in queries.values())
    )


def _read_ledger(backend: PgBackend, name: str) -> Document:
    # The matching mutex makes the snapshot authoritative. Callers mutate read
    # results, so keep the baseline used for write deltas private.
    queries = _LEDGER_QUERIES[name]
    prior = _prior(backend, name)
    if prior is not None:
        return {key: deepcopy(prior.get(key, [])) for key in queries}
    with backend.connection() as conn:
        payload = dict(zip(queries, conn.execute(_ledger_query(queries)).fetchone(), strict=True))
    _snapshot(backend, name, payload)
    return payload


def _snapshot_after_write(
    backend: PgBackend,
    name: str,
    payload: Document,
    row_keys: dict[str, str],
    *,
    replaced: tuple[str, ...] = (),
) -> None:
    prior = _prior(backend, name)
    complete = prior is not None and row_keys.keys() <= payload.keys()
    if complete:
        for field, key in row_keys.items():
            ids = {row[key] for row in payload[field]}
            if len(ids) != len(payload[field]) or (
                field not in replaced and not {row[key] for row in prior[field]} <= ids
            ):
                complete = False
                break
    if complete:
        _snapshot(backend, name, payload)
    else:
        # Upserts retain omitted rows. Partial batches (or repeated keys) cannot
        # stand in for a database read, even though all their writes committed.
        held = (_HELD.get() or {}).get(backend.url)
        if held is not None and name in held.names:
            held.snapshots.pop(name, None)


@contextmanager
def _ledger_transaction(backend: PgBackend):
    # Queue BEGIN, changed rows and COMMIT together. Exiting the pipeline waits
    # for every result, so callers may publish a snapshot only after durability.
    # Connection.transaction() creates nested pipeline contexts and syncs at
    # their boundaries. Explicit commands preserve a single network wait.
    with backend.connection() as conn:
        if not conn.autocommit or conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
            raise ValueError("ledger batches require an idle autocommit session")
        try:
            with conn.pipeline():
                conn.execute("BEGIN")
                yield conn
                conn.execute("COMMIT")
        except BaseException:
            conn.rollback()
            raise


def pg_backend(url: str) -> PgBackend:
    with _CACHE_LOCK:
        if url not in _CACHE or _CACHE[url].pool.closed:
            _CACHE[url] = PgBackend(url)
        return _CACHE[url]


def _visible(doc: Document, reference: str) -> Document:
    if doc == {}:
        raise MaskedDocument(reference)
    return doc


def _upsert(conn, table: str, keys: dict[str, Any], fields: dict[str, Any], doc: Document):
    values = {**keys, **fields, "doc": Jsonb(doc)}
    updates = [name for name in values if name not in keys]
    conn.execute(
        sql.Composed(
            [
                sql.SQL("INSERT INTO "),
                sql.Identifier(table),
                sql.SQL(" ("),
                sql.SQL(",").join(map(sql.Identifier, values)),
                sql.SQL(") VALUES ("),
                sql.SQL(",").join(sql.Placeholder() for _ in values),
                sql.SQL(") ON CONFLICT ("),
                sql.SQL(",").join(map(sql.Identifier, keys)),
                sql.SQL(") DO UPDATE SET "),
                sql.SQL(",").join(
                    sql.Composed([sql.Identifier(k), sql.SQL(" = EXCLUDED."), sql.Identifier(k)])
                    for k in updates
                ),
                sql.SQL(" WHERE "),
                sql.Identifier(table),
                sql.SQL(".doc IS DISTINCT FROM EXCLUDED.doc"),
            ]
        ),
        list(values.values()),
    )


class PgLocks:
    def __init__(self, backend: PgBackend):
        self.backend = backend

    def read(self, name: str):
        # SQL reads see committed rows. Mutation guards still take mutex(), and
        # plan writes independently compare-and-set their revision in SQL.
        return nullcontext()

    @contextmanager
    def mutex(self, name: str):
        held = (_HELD.get() or {}).get(self.backend.url)
        if held is not None and name in held.names:
            yield
            return
        # In-process contenders must not occupy the entire pool while waiting
        # for the same database mutex. Only outermost acquisitions need local
        # admission: nested names reuse the held session and advisory-lock order.
        admission = _local_mutex(self.backend.url, name) if held is None else nullcontext()
        with admission, self.backend.connection() as conn:
            prior = _HELD.get() or {}
            held = prior.get(self.backend.url)
            if held is not None and name in held.names:
                yield
                return
            token = None
            if held is None:
                held = _Held(conn)
                token = _HELD.set({**prior, self.backend.url: held})
            attempted = False
            # The lock wait gets what is left of the caller's deadline; statements
            # under the held mutex (their row locks too) share it, and the outermost
            # release restores the session's per-call bound.
            limit = (
                "SELECT set_config('lock_timeout', %s, false)",
                (_lock_timeout(wait_left()),),
            )
            try:
                queries = _LEDGER_QUERIES.get(name)
                if queries is None:
                    with conn.pipeline():
                        attempted = True
                        conn.execute(*limit)
                        conn.execute("SELECT pg_advisory_lock(hashtext(%s))", (f"msx:{name}",))
                else:
                    # The read is a separate statement AFTER the blocking lock;
                    # its snapshot must include the previous owner's commit.
                    with conn.pipeline():
                        attempted = True
                        conn.execute(*limit)
                        conn.execute("SELECT pg_advisory_lock(hashtext(%s))", (f"msx:{name}",))
                        cursor = conn.execute(_ledger_query(queries))
                held.names.add(name)
                if queries is not None:
                    _snapshot(
                        self.backend, name, dict(zip(queries, cursor.fetchone(), strict=True))
                    )
                yield
            finally:
                try:
                    if attempted:
                        held.snapshots.pop(name, None)
                        held.names.discard(name)
                        if token is None:
                            # Nested: the outer mutex is still held, and its statements
                            # keep the caller's limit until the outermost release.
                            conn.execute(
                                "SELECT pg_advisory_unlock(hashtext(%s))", (f"msx:{name}",)
                            )
                        else:
                            conn.execute(
                                "SELECT pg_advisory_unlock(hashtext(%s)), "
                                "set_config('lock_timeout', %s, false)",
                                (f"msx:{name}", _lock_timeout(EDGE_REQUEST_TIMEOUT_S)),
                            )
                finally:
                    if token is not None:
                        _HELD.reset(token)


class PgPlans:
    def __init__(self, backend: PgBackend):
        self.backend = backend

    def reference(self, plan_id: str) -> str:
        return plan_id

    def get(self, plan_id: str) -> Document | None:
        with self.backend.connection() as conn:
            row = conn.execute("SELECT doc FROM plans WHERE plan_id = %s", (plan_id,)).fetchone()
        return _visible(row[0], f"plan {plan_id}") if row else None

    def list(self) -> list[Document]:
        with self.backend.connection() as conn:
            return [
                row[0] for row in conn.execute("SELECT doc FROM plans WHERE doc <> '{}'::jsonb")
            ]

    def put(self, plan_id: str, doc: Document) -> None:
        transitions = doc.get("transitions", [])
        approved = next(
            (t["at"] for t in reversed(transitions) if t["to_status"] == "approved"), None
        )
        basis = doc.get("approval_basis") or {}
        # Autonomous policy approvals retain a human basis in the document,
        # but only a recorded person identity justifies the promoted person kind.
        # NULL is admitted by the nullable approval_kind CHECK for service actors.
        kind = (
            "grant"
            if basis.get("kind") == "grant"
            else "person"
            if approved and doc.get("approved_by_id")
            else None
        )
        values = {
            "plan_id": plan_id,
            "scenario_id": doc["scenario_id"],
            "status": doc["status"],
            "revision": doc["revision"],
            "approval_kind": kind,
            "approved_by": doc.get("approved_by_id"),
            "approved_entra_oid": doc.get("approved_entra_oid"),
            "approved_at": approved,
            "created_at": doc["created_at"],
            "updated_at": transitions[-1]["at"] if transitions else doc["created_at"],
            "doc": Jsonb(doc),
        }
        with self.backend.connection() as conn:
            row = conn.execute(
                sql.Composed(
                    [
                        sql.SQL("INSERT INTO plans ("),
                        sql.SQL(",").join(map(sql.Identifier, values)),
                        sql.SQL(") VALUES ("),
                        sql.SQL(",").join(sql.Placeholder() for _ in values),
                        sql.SQL(") ON CONFLICT (plan_id) DO UPDATE SET "),
                        sql.SQL(",").join(
                            sql.Composed(
                                [sql.Identifier(k), sql.SQL(" = EXCLUDED."), sql.Identifier(k)]
                            )
                            for k in values
                            if k != "plan_id"
                        ),
                        sql.SQL(" WHERE plans.revision = EXCLUDED.revision - 1 RETURNING plan_id"),
                    ]
                ),
                list(values.values()),
            ).fetchone()
            if row is None:
                raise ValueError("stale plan revision in Postgres")


class PgExecutions:
    def __init__(self, backend: PgBackend):
        self.backend = backend

    def check_visible(self, kind: str, key: str) -> None:
        column = "plan_id" if kind == "plan" else "run_id"
        self.backend.check_visible("execution_runs", column, key)

    def admission_snapshot(self, grant_class_key: str) -> Document:
        # Advisory locking is unnecessary for a read-only refusal decision.
        # One statement sees the grant and every capacity source at one instant;
        # the canonical execution guard still locks and rechecks before writes.
        with self.backend.connection() as conn:
            row = conn.execute(
                "SELECT (SELECT doc FROM standing_grants WHERE class_key=%s "
                "ORDER BY version DESC LIMIT 1), "
                "ARRAY(SELECT doc FROM execution_runs WHERE doc <> '{}'::jsonb), "
                "ARRAY(SELECT doc FROM grant_reservations WHERE source='legacy-scheduler' "
                "AND doc <> '{}'::jsonb), "
                "ARRAY(SELECT doc FROM schedule_runs WHERE doc <> '{}'::jsonb)",
                (grant_class_key,),
            ).fetchone()
        snapshot = dict(zip(("grant", "runs", "reservations", "schedule_runs"), row, strict=True))
        snapshot["grant"] = snapshot["grant"] or None
        return snapshot

    def renew_lease(
        self, run_id: str, worker_token: str, *, at: datetime, expires_at: datetime
    ) -> bool:
        held = (_HELD.get() or {}).get(self.backend.url)
        admission = _local_mutex(self.backend.url, "execution") if held is None else nullcontext()
        with admission, _ledger_transaction(self.backend) as conn:
            # Separate statements preserve a fresh UPDATE snapshot after any
            # lock wait. COMMIT releases the transaction lock only after the
            # renewal is durable; all commands share one pipeline round trip.
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('msx:execution'))")
            cursor = conn.execute(
                "UPDATE execution_runs SET lease_expires_at=%s, revision=revision+1, "
                "doc=doc || jsonb_build_object('lease_expires_at',%s::text, "
                "'updated_at',%s::text,'revision',revision+1) "
                "WHERE run_id=%s AND status='running' AND worker_token=%s "
                "AND doc <> '{}'::jsonb RETURNING run_id",
                (expires_at, expires_at.isoformat(), at.isoformat(), run_id, worker_token),
            )
        if held is not None:
            held.snapshots.pop("execution", None)
        return cursor.fetchone() is not None

    def read(self) -> Document:
        return _read_ledger(self.backend, "execution")

    def write(self, payload: Document) -> None:
        prior = _prior(self.backend, "execution")
        if prior is not None and payload == prior:
            return
        old_runs = {r["run_id"]: r for r in (prior or {}).get("runs", [])}
        old_reservations = {
            r["reservation_id"]: r for r in (prior or {}).get("legacy_schedule_reservations", [])
        }
        with _ledger_transaction(self.backend) as conn:
            for run in payload.get("runs", []):
                if old_runs.get(run["run_id"]) == run:
                    continue
                _upsert(
                    conn,
                    "execution_runs",
                    {"run_id": run["run_id"]},
                    {
                        "plan_id": run["plan_id"],
                        "status": run["status"],
                        "revision": run["revision"],
                        "worker_token": run.get("worker_token"),
                        "lease_expires_at": run.get("lease_expires_at"),
                        "first_write_at": run.get("first_write_at"),
                        "completed_at": run.get("completed_at"),
                        "grant_id": run.get("grant_id"),
                        "grant_version": run.get("grant_version"),
                        "source": run["sources"][0],
                    },
                    run,
                )
                if run.get("capacity_reserved"):
                    reservation = {
                        "reservation_id": run["run_id"],
                        "grant_class_key": run["grant_class_key"],
                        "grant_id": run.get("grant_id"),
                        "grant_version": run.get("grant_version"),
                        "policy_local_date": run["policy_local_date"],
                        "reserved_targets": run["reserved_targets"],
                        "origin": "execution",
                    }
                    previous = old_runs.get(run["run_id"], {})
                    reservation_fields = (
                        "grant_class_key",
                        "grant_id",
                        "grant_version",
                        "policy_local_date",
                        "reserved_targets",
                    )
                    if not previous.get("capacity_reserved") or any(
                        previous.get(key) != run.get(key) for key in reservation_fields
                    ):
                        self._reservation(conn, "execution", reservation)
            for reservation in payload.get("legacy_schedule_reservations", []):
                if old_reservations.get(reservation["reservation_id"]) != reservation:
                    self._reservation(conn, "legacy-scheduler", reservation)
        _snapshot_after_write(
            self.backend,
            "execution",
            payload,
            {"runs": "run_id", "legacy_schedule_reservations": "reservation_id"},
        )

    @staticmethod
    def _reservation(conn, source: str, doc: Document):
        _upsert(
            conn,
            "grant_reservations",
            {"source": source, "source_id": doc["reservation_id"]},
            {
                "grant_id": doc.get("grant_id"),
                "grant_version": doc.get("grant_version"),
                "local_date": doc["policy_local_date"],
                "targets": doc["reserved_targets"],
            },
            doc,
        )


class PgGrants:
    def __init__(self, backend: PgBackend):
        self.backend = backend

    def check_visible(self, kind: str, key: str) -> None:
        with self.backend.connection() as conn:
            row = conn.execute(
                "SELECT doc FROM standing_grants WHERE class_key=%s ORDER BY version DESC LIMIT 1",
                (key,),
            ).fetchone()
        if row:
            _visible(row[0], f"standing grant {key}")

    def read(self) -> Document:
        with self.backend.connection() as conn:
            rows = conn.execute(
                "SELECT DISTINCT ON (class_key) class_key, doc FROM standing_grants "
                "ORDER BY class_key, version DESC"
            )
            return {key: doc for key, doc in rows if doc != {}}

    def write(self, payload: Document) -> None:
        with self.backend.connection() as conn, conn.transaction():
            for key, doc in payload.items():
                latest = conn.execute(
                    "SELECT version, doc FROM standing_grants WHERE class_key=%s "
                    "ORDER BY version DESC LIMIT 1",
                    (key,),
                ).fetchone()
                if latest and latest[1] == {} and doc["version"] <= latest[0]:
                    raise MaskedDocument(f"standing grant {key}")
                _upsert(
                    conn,
                    "standing_grants",
                    {"class_key": key, "version": doc["version"]},
                    {
                        "grant_id": doc["grant_id"],
                        "granted_by": doc.get("granted_by_id"),
                        "granted_at": doc["granted_at"],
                        "expires_at": doc.get("expires_at"),
                        "daily_cap": (doc.get("granted_scope") or {}).get("max_targets_per_day"),
                        "m365_connection_id": doc.get("m365_connection_id"),
                    },
                    doc,
                )


class PgSchedules:
    def __init__(self, backend: PgBackend):
        self.backend = backend

    def check_visible(self, kind: str, key: str) -> None:
        table, column = (
            ("schedules", "schedule_id") if kind == "schedule" else ("schedule_runs", "run_id")
        )
        self.backend.check_visible(table, column, key)

    def read(self) -> Document:
        return _read_ledger(self.backend, "schedule")

    def write(self, payload: Document) -> None:
        prior = _prior(self.backend, "schedule")
        if prior is not None and payload == prior:
            return
        old_schedules = {s["id"]: s for s in (prior or {}).get("schedules", [])}
        old_runs = {r["id"]: r for r in (prior or {}).get("runs", [])}
        with _ledger_transaction(self.backend) as conn:
            schedules = payload.get("schedules", [])
            if prior is None or set(old_schedules) != {doc["id"] for doc in schedules}:
                conn.execute(
                    "DELETE FROM schedules WHERE NOT (schedule_id = ANY(%s)) "
                    "AND doc <> '{}'::jsonb",
                    ([doc["id"] for doc in schedules],),
                )
            for doc in schedules:
                if old_schedules.get(doc["id"]) == doc:
                    continue
                _upsert(
                    conn,
                    "schedules",
                    {"schedule_id": doc["id"]},
                    {
                        "status": "enabled" if doc["enabled"] else "paused",
                        "created_by": doc.get("created_by_id"),
                    },
                    doc,
                )
            for doc in payload.get("runs", []):
                if old_runs.get(doc["id"]) == doc:
                    continue
                _upsert(
                    conn,
                    "schedule_runs",
                    {"run_id": doc["id"]},
                    {
                        "schedule_id": doc["schedule_id"],
                        "due_at": doc["scheduled_for"],
                        "status": doc["status"],
                        "execute_after": doc.get("execute_after"),
                        "lease_until": doc.get("lease_until"),
                        "plan_id": doc.get("plan_id"),
                    },
                    doc,
                )
        _snapshot_after_write(
            self.backend,
            "schedule",
            payload,
            {"schedules": "id", "runs": "id"},
            replaced=("schedules",),
        )


class PgOutbox:
    def __init__(self, backend: PgBackend):
        self.backend = backend

    def list(self) -> list[Document]:
        with self.backend.connection() as conn:
            return [
                row[0]
                for row in conn.execute(
                    "SELECT doc FROM outbox WHERE doc <> '{}'::jsonb ORDER BY id"
                )
            ]

    def append(self, entries: list[Document]) -> list[str]:
        # The notifier owns the dedup key (once per scenario, channel, event and tenant
        # day). Only the process whose row lands may deliver it, so web and worker
        # recording the same event can't both send it.
        stored = []
        with self.backend.connection() as conn, conn.transaction():
            for doc in entries:
                row = conn.execute(
                    "INSERT INTO outbox (dedup_key,created_at,channel,scenario,doc) "
                    "VALUES (%s,%s,%s,%s,%s) "
                    "ON CONFLICT (dedup_key) DO NOTHING RETURNING dedup_key",
                    (
                        doc["dedup_key"],
                        doc["at"],
                        doc["channel"],
                        doc.get("scenario", ""),
                        Jsonb(doc),
                    ),
                ).fetchone()
                if row is not None:
                    stored.append(row[0])
        return stored

    def claim(
        self, dedup_key: str, token: str, *, now: datetime, until: datetime
    ) -> Document | None:
        # One sender per entry: a due pending entry, or one whose sender's claim lapsed
        # (a process that died mid-send), becomes this token's until ``until``.
        with self.backend.connection() as conn:
            row = conn.execute(
                "UPDATE outbox SET doc = doc || jsonb_build_object("
                "'status', 'sending', 'claim_token', %s::text, 'claim_until', %s::text) "
                "WHERE dedup_key = %s AND ("
                "(doc->>'status' = 'pending' AND (doc->>'next_attempt_at' IS NULL "
                "OR (doc->>'next_attempt_at')::timestamptz <= %s)) "
                "OR (doc->>'status' = 'sending' AND (doc->>'claim_until')::timestamptz <= %s)) "
                "RETURNING doc",
                (token, until.isoformat(), dedup_key, now, now),
            ).fetchone()
        return row[0] if row else None

    def finish(self, dedup_key: str, token: str, doc: Document) -> bool:
        # Fenced by the claim: a sender whose claim lapsed and was taken records nothing.
        with self.backend.connection() as conn:
            row = conn.execute(
                "UPDATE outbox SET doc = %s WHERE dedup_key = %s AND doc->>'claim_token' = %s "
                "RETURNING dedup_key",
                (Jsonb(doc), dedup_key, token),
            ).fetchone()
        return row is not None


class PgDocs:
    def __init__(self, backend: PgBackend):
        self.backend = backend

    def reference(self, collection: str, key: str) -> str:
        return f"{collection}:{key}"

    def key(self, collection: str, reference: str) -> str:
        return reference.removeprefix(f"{collection}:")

    def get(self, collection: str, key: str) -> Document | None:
        with self.backend.connection() as conn:
            row = conn.execute(
                "SELECT doc FROM docs WHERE collection=%s AND key=%s", (collection, key)
            ).fetchone()
        return _visible(row[0], self.reference(collection, key)) if row else None

    def list(self, collection: str) -> list[Document]:
        with self.backend.connection() as conn:
            return [
                row[0]
                for row in conn.execute(
                    "SELECT doc FROM docs WHERE collection=%s AND doc <> '{}'::jsonb", (collection,)
                )
            ]

    def put(self, collection: str, key: str, doc: Document, *, create: bool = False) -> None:
        with self.backend.connection() as conn:
            if create:
                try:
                    conn.execute(
                        "INSERT INTO docs (collection,key,doc) VALUES (%s,%s,%s)",
                        (collection, key, Jsonb(doc)),
                    )
                except psycopg.errors.UniqueViolation as exc:
                    raise FileExistsError(self.reference(collection, key)) from exc
            else:
                _upsert(
                    conn,
                    "docs",
                    {"collection": collection, "key": key},
                    {"updated_at": datetime.now(UTC)},
                    doc,
                )

    def delete(self, collection: str, key: str) -> None:
        with self.backend.connection() as conn:
            if (
                conn.execute(
                    "DELETE FROM docs WHERE collection=%s AND key=%s RETURNING key",
                    (collection, key),
                ).fetchone()
                is None
            ):
                raise FileNotFoundError(self.reference(collection, key))


class PgInventory:
    """inventory_syncs, inventory_rows and inventory_changes (migrations/0008), and
    inventory_staging (0009): the data in ``doc``, which a masked copy blanks, so a
    masked copy keeps no inventory (``InventoryRepo``). A commit finds the changes and
    moves the rows in SQL, so no commit holds a dataset in memory either."""

    def __init__(self, backend: PgBackend):
        self.backend = backend

    @staticmethod
    def _fenced(conn, tenant: str, fence: str) -> bool:
        row = conn.execute(
            "SELECT doc FROM inventory_syncs WHERE tenant=%s FOR UPDATE", (tenant,)
        ).fetchone()
        return row is not None and row[0].get("fence") == fence

    def sync(self, tenant: str) -> Document | None:
        with self.backend.connection() as conn:
            row = conn.execute(
                "SELECT doc FROM inventory_syncs WHERE tenant=%s", (tenant,)
            ).fetchone()
        return _visible(row[0], f"inventory sync {tenant}") if row else None

    def syncs(self) -> list[Document]:
        with self.backend.connection() as conn:
            return [
                row[0]
                for row in conn.execute("SELECT doc FROM inventory_syncs WHERE doc <> '{}'::jsonb")
            ]

    def start(self, tenant: str, doc: Document) -> Document:
        # The datasets of the sync it replaces, read under the same row lock as the write.
        with self.backend.connection() as conn:
            row = conn.execute(
                "INSERT INTO inventory_syncs (tenant, doc) VALUES (%s, %s) "
                "ON CONFLICT (tenant) DO UPDATE SET doc = EXCLUDED.doc || jsonb_build_object("
                "'datasets', COALESCE(inventory_syncs.doc->'datasets', '{}'::jsonb)) "
                "RETURNING doc",
                (tenant, Jsonb({**doc, "datasets": {}})),
            ).fetchone()
        return row[0]

    def update(self, tenant: str, fence: str, doc: Document) -> bool:
        with self.backend.connection() as conn, conn.transaction():
            if not self._fenced(conn, tenant, fence):
                return False
            conn.execute("UPDATE inventory_syncs SET doc=%s WHERE tenant=%s", (Jsonb(doc), tenant))
            return True

    def stage(self, run: str, tenant: str, dataset: str, rows: dict[str, Document]) -> list[str]:
        if not rows:
            return []
        keys = list(rows)
        with self.backend.connection() as conn:
            staged = {
                key
                for (key,) in conn.execute(
                    "INSERT INTO inventory_staging (run, tenant, dataset, key, doc) "
                    "SELECT %s, %s, %s, key, doc "
                    "FROM unnest(%s::text[], %s::jsonb[]) AS s(key, doc) "
                    "ON CONFLICT (run, key) WHERE change IS NULL DO NOTHING RETURNING key",
                    (run, tenant, dataset, keys, [Jsonb(rows[key]) for key in keys]),
                )
            }
        return [key for key in keys if key not in staged]

    def stage_changes(self, run: str, tenant: str, dataset: str, changes: list[Document]) -> int:
        if not changes:
            return 0
        with self.backend.connection() as conn:
            return len(
                conn.execute(
                    "INSERT INTO inventory_staging (run, tenant, dataset, key, change, at, doc) "
                    "SELECT %s, %s, %s, key, change, at, doc FROM unnest("
                    "%s::text[], %s::text[], %s::timestamptz[], %s::jsonb[]) "
                    "AS s(key, change, at, doc) "
                    "ON CONFLICT (run, key, change, at) WHERE change IS NOT NULL DO NOTHING "
                    "RETURNING 1",
                    (
                        run,
                        tenant,
                        dataset,
                        [change["key"] for change in changes],
                        [change["change"] for change in changes],
                        [datetime.fromisoformat(change["at"]) for change in changes],
                        [Jsonb(change["doc"]) for change in changes],
                    ),
                ).fetchall()
            )

    def unstage(self, run: str) -> None:
        with self.backend.connection() as conn:
            conn.execute("DELETE FROM inventory_staging WHERE run=%s", (run,))

    @staticmethod
    def _staged(conn, run: str, staged: int) -> int:
        """The run's staged rows (not changes), once all it staged are found, and locked
        until the commit ends: a prune can't take them from under it."""
        rows, found = conn.execute(
            "SELECT count(*) FILTER (WHERE change IS NULL), count(*) FROM ("
            "SELECT change FROM inventory_staging WHERE run=%s FOR UPDATE) AS run",
            (run,),
        ).fetchone()
        if found != staged:
            raise StagingLost(staged, found)
        return rows

    @staticmethod
    def _record_staged_changes(conn, params: dict[str, Any]) -> int:
        """Keep the run's staged changes not kept before (INV-3); how many."""
        return conn.execute(
            "INSERT INTO inventory_changes (tenant, dataset, key, change, at, doc) "
            "SELECT %(tenant)s, %(dataset)s, key, change, at, doc FROM inventory_staging "
            "WHERE run = %(run)s AND change IS NOT NULL "
            "ON CONFLICT (tenant, dataset, key, change, at) DO NOTHING",
            params,
        ).rowcount

    @staticmethod
    def _keep(conn, tenant: str, run: str, doc: Document, prune_before: datetime) -> None:
        conn.execute("DELETE FROM inventory_staging WHERE run=%s", (run,))
        conn.execute(
            "DELETE FROM inventory_changes WHERE tenant=%s AND at < %s", (tenant, prune_before)
        )
        conn.execute("UPDATE inventory_syncs SET doc=%s WHERE tenant=%s", (Jsonb(doc), tenant))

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
    ) -> tuple[int, int] | None:
        with self.backend.connection() as conn, conn.transaction():
            if not self._fenced(conn, tenant, fence):
                conn.execute("DELETE FROM inventory_staging WHERE run=%s", (run,))
                return None
            rows = self._staged(conn, run, staged)
            params = {
                "tenant": tenant,
                "dataset": dataset,
                "run": run,
                "at": at,
                "ignore": list(ignore or ()),
                "to_the_second": list(to_the_second),
            }
            changes = self._record_staged_changes(conn, params)
            if ignore is not None:
                changes += conn.execute(
                    "INSERT INTO inventory_changes (tenant, dataset, key, change, at, doc) "
                    "SELECT %(tenant)s, %(dataset)s, s.key, 'added', %(at)s, s.doc "
                    "FROM inventory_staging s WHERE s.run = %(run)s AND s.change IS NULL "
                    "AND NOT EXISTS ("
                    "SELECT 1 FROM inventory_rows r WHERE r.tenant = %(tenant)s "
                    "AND r.dataset = %(dataset)s AND r.key = s.key)",
                    params,
                ).rowcount
                changes += conn.execute(
                    "INSERT INTO inventory_changes (tenant, dataset, key, change, at, doc) "
                    "SELECT %(tenant)s, %(dataset)s, r.key, 'removed', %(at)s, r.doc "
                    "FROM inventory_rows r WHERE r.tenant = %(tenant)s "
                    "AND r.dataset = %(dataset)s AND NOT EXISTS ("
                    "SELECT 1 FROM inventory_staging s WHERE s.run = %(run)s "
                    "AND s.change IS NULL AND s.key = r.key)",
                    params,
                ).rowcount
                # Each column whose value differs, either side's columns, the ignored left out
                # and a time to the second compared without its fraction.
                changes += conn.execute(
                    "INSERT INTO inventory_changes (tenant, dataset, key, change, at, doc) "
                    "SELECT %(tenant)s, %(dataset)s, s.key, 'changed', %(at)s, "
                    "jsonb_build_object('columns', to_jsonb(c.columns), 'before', c.before, "
                    "'row', s.doc) "
                    "FROM inventory_staging s JOIN inventory_rows r ON r.tenant = %(tenant)s "
                    "AND r.dataset = %(dataset)s AND r.key = s.key "
                    "CROSS JOIN LATERAL ("
                    "SELECT array_agg(k ORDER BY k) AS columns, jsonb_object_agg(k, r.doc -> k) "
                    "AS before FROM (SELECT jsonb_object_keys(s.doc) "
                    "UNION SELECT jsonb_object_keys(r.doc)) AS keys(k) "
                    "WHERE k <> ALL(%(ignore)s::text[]) "
                    "AND COALESCE(CASE WHEN k = ANY(%(to_the_second)s::text[]) "
                    "THEN to_jsonb(split_part(s.doc ->> k, '.', 1)) ELSE s.doc -> k END, 'null') "
                    "IS DISTINCT FROM COALESCE(CASE WHEN k = ANY(%(to_the_second)s::text[]) "
                    "THEN to_jsonb(split_part(r.doc ->> k, '.', 1)) ELSE r.doc -> k END, "
                    "'null')) c "
                    "WHERE s.run = %(run)s AND s.change IS NULL AND c.columns IS NOT NULL",
                    params,
                ).rowcount
            conn.execute(
                "DELETE FROM inventory_rows r WHERE r.tenant = %(tenant)s "
                "AND r.dataset = %(dataset)s AND NOT EXISTS ("
                "SELECT 1 FROM inventory_staging s WHERE s.run = %(run)s "
                "AND s.change IS NULL AND s.key = r.key)",
                params,
            )
            conn.execute(
                "INSERT INTO inventory_rows (tenant, dataset, key, doc) "
                "SELECT %(tenant)s, %(dataset)s, key, doc FROM inventory_staging "
                "WHERE run = %(run)s AND change IS NULL "
                "ON CONFLICT (tenant, dataset, key) DO UPDATE "
                "SET doc = EXCLUDED.doc WHERE inventory_rows.doc IS DISTINCT FROM EXCLUDED.doc",
                params,
            )
            self._keep(conn, tenant, run, doc(rows, changes), prune_before)
            return rows, changes

    def rows(self, tenant: str, dataset: str) -> dict[str, Document]:
        with self.backend.connection() as conn:
            return {
                key: doc
                for key, doc in conn.execute(
                    "SELECT key, doc FROM inventory_rows "
                    "WHERE tenant=%s AND dataset=%s AND doc <> '{}'::jsonb",
                    (tenant, dataset),
                )
            }

    def changes(self, tenant: str, since: datetime) -> list[Document]:
        with self.backend.connection() as conn:
            return [
                {
                    "dataset": dataset,
                    "key": key,
                    "change": change,
                    # In UTC, as written: Postgres answers in the session's time zone.
                    "at": at.astimezone(UTC).isoformat(),
                    "doc": doc,
                }
                for dataset, key, change, at, doc in conn.execute(
                    "SELECT dataset, key, change, at, doc FROM inventory_changes "
                    "WHERE tenant=%s AND at >= %s AND doc <> '{}'::jsonb ORDER BY at DESC, id DESC",
                    (tenant, since),
                )
            ]

    @staticmethod
    def _snapshot(conn, tenant: str) -> Document | None:
        """The sync, as the snapshot the page's rows come from sees it (INV-15)."""
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        row = conn.execute(
            "SELECT doc FROM inventory_syncs WHERE tenant=%s AND doc <> '{}'::jsonb", (tenant,)
        ).fetchone()
        return row[0] if row else None

    @staticmethod
    def _matching(row: sql.Composable, filters: Mapping[str, str]) -> list[sql.Composable]:
        # ->> gives a string as itself and anything else as its JSON (INV-15).
        return [
            sql.SQL("lower({} ->> {}) = lower({})").format(
                row, sql.Literal(column), sql.Literal(value)
            )
            for column, value in filters.items()
        ]

    def page(
        self,
        tenant: str,
        dataset: str,
        *,
        filters: Mapping[str, str],
        after: str | None,
        limit: int,
    ) -> tuple[Document | None, list[tuple[str, Document]]]:
        where = [
            sql.SQL("tenant = {}").format(sql.Literal(tenant)),
            sql.SQL("dataset = {}").format(sql.Literal(dataset)),
            sql.SQL("doc <> '{}'::jsonb"),
            *self._matching(sql.Identifier("doc"), filters),
        ]
        if after is not None:
            where.append(sql.SQL("key > {}").format(sql.Literal(after)))
        query = sql.SQL(
            "SELECT key, doc FROM inventory_rows WHERE {} ORDER BY key LIMIT {}"
        ).format(sql.SQL(" AND ").join(where), sql.Literal(limit))
        with self.backend.connection() as conn, conn.transaction():
            sync = self._snapshot(conn, tenant)
            return sync, [(key, doc) for key, doc in conn.execute(query)]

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
    ) -> tuple[Document | None, list[Document]]:
        row = sql.SQL("(CASE WHEN change = 'changed' THEN doc -> 'row' ELSE doc END)")
        where = [
            sql.SQL("tenant = {}").format(sql.Literal(tenant)),
            sql.SQL("doc <> '{}'::jsonb"),
            *self._matching(row, filters),
        ]
        if dataset is not None:
            where.append(sql.SQL("dataset = {}").format(sql.Literal(dataset)))
        if change is not None:
            where.append(sql.SQL("change = {}").format(sql.Literal(change)))
        if since is not None:
            where.append(sql.SQL("at >= {}").format(sql.Literal(since)))
        if after is not None:
            at, *rest = after
            where.append(
                # The first bound is implied by the second; it lets (tenant, at) start the
                # scan at the cursor rather than at the newest change.
                sql.SQL(
                    "at <= {at} AND "
                    "(at < {at} OR (at = {at} AND (dataset, key, change) > ({rest})))"
                ).format(at=sql.Literal(at), rest=sql.SQL(", ").join(map(sql.Literal, rest)))
            )
        query = sql.SQL(
            "SELECT dataset, key, change, at, doc FROM inventory_changes WHERE {} "
            "ORDER BY at DESC, dataset, key, change LIMIT {}"
        ).format(sql.SQL(" AND ").join(where), sql.Literal(limit))
        with self.backend.connection() as conn, conn.transaction():
            sync = self._snapshot(conn, tenant)
            return sync, [
                {
                    "dataset": name,
                    "key": key,
                    "change": kind,
                    # In UTC, as written: Postgres answers in the session's time zone.
                    "at": at.astimezone(UTC).isoformat(),
                    "doc": doc,
                }
                for name, key, kind, at, doc in conn.execute(query)
            ]

    def prune(self, tenant: str, before: datetime) -> None:
        with self.backend.connection() as conn:
            conn.execute(
                "DELETE FROM inventory_changes WHERE tenant=%s AND at < %s", (tenant, before)
            )

    def prune_staging(self, before: datetime) -> None:
        with self.backend.connection() as conn:
            conn.execute("DELETE FROM inventory_staging WHERE staged_at < %s", (before,))

    def drop(self, tenant: str) -> None:
        with self.backend.connection() as conn, conn.transaction():
            conn.execute("SELECT 1 FROM inventory_syncs WHERE tenant=%s FOR UPDATE", (tenant,))
            conn.execute("DELETE FROM inventory_syncs WHERE tenant=%s", (tenant,))
            conn.execute("DELETE FROM inventory_rows WHERE tenant=%s", (tenant,))
            conn.execute("DELETE FROM inventory_changes WHERE tenant=%s", (tenant,))
            conn.execute("DELETE FROM inventory_staging WHERE tenant=%s", (tenant,))


class PgConnections:
    """m365_connections: the sealed cache in ``cache bytea``, the rest in ``doc``.

    A masked or blanked row reads as no connection (``{}``) rather than 410: it
    is looked up on every request, and a masked copy is never live (D7)."""

    def __init__(self, backend: PgBackend):
        self.backend = backend

    @staticmethod
    def _doc(row) -> Document:
        doc, cache = row
        if doc == {} or not cache:
            return {}
        return {**doc, "cache": base64.b64encode(bytes(cache)).decode()}

    def get(self, person_id: str) -> Document | None:
        with self.backend.connection() as conn:
            row = conn.execute(
                "SELECT doc, cache FROM m365_connections WHERE person_id = %s", (person_id,)
            ).fetchone()
        return self._doc(row) if row else None

    def put(self, person_id: str, doc: Document) -> None:
        body = {key: value for key, value in doc.items() if key != "cache"}
        cache = base64.b64decode(doc.get("cache") or "")
        with self.backend.connection() as conn:
            _upsert(
                conn,
                "m365_connections",
                {"person_id": person_id},
                {
                    "connection_id": doc["connection_id"],
                    "tenant_id": doc["tenant_id"],
                    "oid": doc["oid"],
                    "connected_at": doc["connected_at"],
                    "last_used_at": doc.get("last_used_at"),
                    "revoked_at": doc.get("revoked_at"),
                    "cache": cache,
                },
                body,
            )

    def list(self) -> list[Document]:
        with self.backend.connection() as conn:
            rows = conn.execute(
                "SELECT doc, cache FROM m365_connections WHERE doc <> '{}'::jsonb "
                "ORDER BY connected_at"
            ).fetchall()
        return [doc for doc in map(self._doc, rows) if doc]


class PgBackend:
    uses_postgres = True

    def __init__(self, url: str, *, max_size: int = POOL_MAX_SIZE):
        self.url = url
        self.pool = ConnectionPool(
            url,
            min_size=0,
            max_size=max_size,
            # Close pooled connections after a second idle, so a serverless
            # database can suspend between polls (hosting.py, the worker recipe).
            max_idle=1,
            open=True,
            kwargs={"autocommit": True},
            configure=self._configure,
            name="msx",
        )
        self.locks = PgLocks(self)
        self.plans = PgPlans(self)
        self.executions = PgExecutions(self)
        self.grants = PgGrants(self)
        self.schedules = PgSchedules(self)
        self.docs = PgDocs(self)
        self.outbox = PgOutbox(self)
        self.connections = PgConnections(self)
        self.inventory = PgInventory(self)

    @staticmethod
    def _configure(conn):
        # A lock wait outside any mutex gets the per-call bound every msx call has
        # (hosting.EDGE_REQUEST_TIMEOUT_S); a held mutex narrows it to the caller's
        # time left. Setting it per checkout would add a round trip to every query.
        conn.execute(
            "SELECT set_config('lock_timeout', %s, false)",
            (_lock_timeout(EDGE_REQUEST_TIMEOUT_S),),
        )

    @contextmanager
    def connection(self):
        held = (_HELD.get() or {}).get(self.url)
        if held is not None:
            yield held.connection
        else:
            # A spent deadline still takes a ready connection, without waiting:
            # psycopg_pool refuses even an idle one at a timeout of 0.
            with self.pool.connection(timeout=max(wait_left(), _READY_ONLY_S)) as conn:
                yield conn

    def check_visible(self, table: str, column: str, key: str) -> None:
        with self.connection() as conn:
            row = conn.execute(
                sql.Composed(
                    [
                        sql.SQL("SELECT doc FROM "),
                        sql.Identifier(table),
                        sql.SQL(" WHERE "),
                        sql.Identifier(column),
                        sql.SQL(" = %s"),
                    ]
                ),
                (key,),
            ).fetchone()
        if row:
            _visible(row[0], f"{table} {key}")

    def remember_person(self, person_id: str, email: str, name: str) -> None:
        now = datetime.now(UTC)
        doc = {
            "id": person_id,
            "email": email,
            "name": name,
            "first_seen": now.isoformat(),
            "last_seen": now.isoformat(),
        }
        with self.connection() as conn:
            conn.execute(
                "INSERT INTO people (id,email,name,first_seen,last_seen,doc) "
                "VALUES (%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (id) DO UPDATE SET email=EXCLUDED.email,name=EXCLUDED.name,"
                "last_seen=EXCLUDED.last_seen,"
                "doc=EXCLUDED.doc || jsonb_build_object('first_seen',people.first_seen)",
                (person_id, email, name, now, now, Jsonb(doc)),
            )

    def tick_worker(self, worker: str) -> None:
        now = datetime.now(UTC)
        with self.connection() as conn:
            _upsert(
                conn,
                "worker_heartbeat",
                {"worker": worker},
                {"ticked_at": now},
                {"worker": worker, "ticked_at": now.isoformat()},
            )

    def last_worker_tick(self) -> str | None:
        with self.connection() as conn:
            row = conn.execute("SELECT max(ticked_at) FROM worker_heartbeat").fetchone()
        return row[0].isoformat() if row and row[0] else None

    @property
    def masked_count(self) -> int:
        with self.connection() as conn:
            return sum(
                conn.execute(
                    sql.Composed(
                        [
                            sql.SQL("SELECT count(*) FROM "),
                            sql.Identifier(table),
                            sql.SQL(" WHERE doc = '{}'::jsonb"),
                        ]
                    )
                ).fetchone()[0]
                for table in (
                    "people",
                    "plans",
                    "execution_runs",
                    "grant_reservations",
                    "standing_grants",
                    "schedules",
                    "schedule_runs",
                    "outbox",
                    "docs",
                    "worker_heartbeat",
                    "m365_connections",
                )
            )

    def close(self) -> None:
        self.pool.close()
