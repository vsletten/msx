"""Postgres-specific durability, lock, masking, and race acceptance proof."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from threading import Barrier, Event

import psycopg
import pytest
from fake_tenant.client import FakeTenantClient
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb
from test_plan_execution import _plan

from msx_agent import persistence
from msx_agent.hosting import EDGE_REQUEST_TIMEOUT_S
from msx_agent.identity import person_id
from msx_agent.persistence.pg import MaskedDocument, PgBackend
from msx_agent.plan.execution import ExecutionStatus
from msx_agent.plan.policy import AutonomyLevel, GrantScope
from msx_agent.portal.app import create_app
from msx_agent.store import TenantStore


@pytest.fixture
def pg(pg_backend_factory):
    return pg_backend_factory("acceptance")


@contextmanager
def peer(pg):
    backend = PgBackend(pg.url)
    try:
        yield backend
    finally:
        backend.close()


def test_backend_uses_url_unchanged_and_static_health_opens_no_connection(tmp_path, monkeypatch):
    # A bogus host makes an accidental database touch fail; constructor and
    # readiness must not even try it. No DDL runs at application startup.
    url = "postgresql://fixture@127.0.0.1:1/no_database?connect_timeout=1"
    with peer(type("Configured", (), {"url": url})()) as backend:
        assert backend.url == url
        assert backend.pool.min_size == 0 and backend.pool.max_idle == 1
        assert backend.pool.get_stats().get("connections_num", 0) == 0
        monkeypatch.setenv("DATABASE_URL", url)
        monkeypatch.setattr("msx_agent.persistence.pg.pg_backend", lambda configured: backend)
        # Call the unpatched selector even in the PG suite.
        from importlib import reload

        select = reload(persistence).select_backend
        assert select(tmp_path, tmp_path / "state.json") is backend
        portal = TestClient(create_app(TenantStore(data_dir=tmp_path, backend=backend)))
        assert portal.get("/api/health").status_code == 200
        assert backend.pool.get_stats().get("connections_num", 0) == 0


def test_advisory_lock_is_reentrant_and_excludes_a_separate_pool(pg):
    waiting, entered = Event(), Event()
    with peer(pg) as other, ThreadPoolExecutor(max_workers=1) as workers:

        def contender():
            waiting.set()
            with other.locks.mutex("execution"):
                entered.set()

        with pg.locks.mutex("execution"):
            with pg.connection() as conn:
                first_pid = conn.info.backend_pid
                # No caller declared a deadline: the wait gets the per-call bound.
                query = "SELECT setting::float FROM pg_settings WHERE name = 'lock_timeout'"
                limit_ms = conn.execute(query).fetchone()[0]
                assert (
                    EDGE_REQUEST_TIMEOUT_S * 1000 - 1000 < limit_ms <= EDGE_REQUEST_TIMEOUT_S * 1000
                )
            with other.locks.mutex("execution"), pg.locks.mutex("schedule"):
                with other.connection() as conn:
                    assert conn.info.backend_pid == first_pid
            task = workers.submit(contender)
            assert waiting.wait(2)
            assert not entered.wait(0.1)
            # Repo writes commit while the session lock remains held.
            pg.docs.put("replay", "committed", {"state": "durable"})
            with psycopg.connect(pg.url) as observer:
                assert observer.execute("SELECT doc FROM docs WHERE key='committed'").fetchone()[
                    0
                ] == {"state": "durable"}
                assert (
                    observer.execute(
                        "SELECT pg_try_advisory_lock(hashtext('msx:execution'))"
                    ).fetchone()[0]
                    is False
                )
        task.result(timeout=2)
        assert entered.is_set()


def test_separate_coordinators_share_one_run_and_commit_before_graph(pg, tmp_path, monkeypatch):
    first = TenantStore(data_dir=tmp_path, backend=pg)
    plan = _plan(first, human=True)
    original = FakeTenantClient.post
    calls = []

    def observed(client, *args, **kwargs):
        # Independent session sees the marker before any external effect.
        with psycopg.connect(pg.url) as conn:
            rows = conn.execute(
                "SELECT first_write_at, status FROM execution_runs WHERE plan_id=%s",
                (plan.plan_id,),
            ).fetchall()
        assert len(rows) == 1 and rows[0][0] is not None and rows[0][1] == "running"
        calls.append(args[0])
        return original(client, *args, **kwargs)

    monkeypatch.setattr(FakeTenantClient, "post", observed)
    barrier = Barrier(2)
    with peer(pg) as other, ThreadPoolExecutor(max_workers=2) as workers:
        second = TenantStore(data_dir=tmp_path, backend=other)

        def execute(store):
            barrier.wait(timeout=5)
            return store.execution().execute(plan.plan_id, source="portal")

        results = list(workers.map(execute, (first, second)))
    assert len({run.run_id for run in results}) == 1
    assert all(run.status is ExecutionStatus.EXECUTED for run in results)
    assert len(calls) == 2  # health-script creation and device dispatch, once each
    with psycopg.connect(pg.url) as conn:
        assert conn.execute("SELECT count(*) FROM execution_runs").fetchone()[0] == 1
    # A fresh client retains the fixture write overlay.
    assert first.client()._state["device_health_scripts"]


def test_sql_unique_plan_and_revision_guard_remain_independent_of_domain_lock(pg, tmp_path):
    store = TenantStore(data_dir=tmp_path, backend=pg)
    plan = _plan(store, human=True)
    payload = plan.model_dump(mode="json")
    with pytest.raises(ValueError, match="stale plan revision"):
        pg.plans.put(plan.plan_id, payload)
    run = store.execution().store.get_or_create(plan, "portal")
    with (
        psycopg.connect(pg.url, autocommit=True) as conn,
        pytest.raises(psycopg.errors.UniqueViolation),
    ):
        conn.execute(
            "INSERT INTO execution_runs (run_id,plan_id,status,revision,source,doc) "
            "VALUES (%s,%s,'queued',1,'portal',%s)",
            ("second-run", plan.plan_id, Jsonb(run.model_dump(mode="json"))),
        )


def test_masked_rows_are_skipped_counted_and_direct_load_is_410(pg, tmp_path):
    store = TenantStore(data_dir=tmp_path, backend=pg)
    hidden = _plan(store, human=True)
    visible = _plan(store, human=True)
    run = store.execution().store.get_or_create(hidden, "portal")
    grant = store.approvals().grant(
        "masked-class",
        by="fixture-person",
        now=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(days=30),
    )
    with psycopg.connect(pg.url, autocommit=True) as conn:
        conn.execute("UPDATE plans SET doc='{}' WHERE plan_id=%s", (hidden.plan_id,))
        conn.execute("UPDATE execution_runs SET doc='{}' WHERE run_id=%s", (run.run_id,))
        conn.execute("UPDATE standing_grants SET doc='{}' WHERE class_key=%s", (grant.class_key,))
        conn.execute("INSERT INTO docs (collection,key,doc) VALUES ('replay','masked','{}')")
    assert [plan.plan_id for plan in store.list_plans()] == [visible.plan_id]
    assert store.execution().store.list() == []
    assert store.approvals().list() == []
    assert pg.docs.list("replay") == []
    for read in (
        lambda: store.execution().store.get(run.run_id),
        lambda: store.execution().store.get_or_create(hidden, "portal"),
        lambda: store.approvals().find(grant.class_key),
        lambda: pg.docs.get("replay", "masked"),
    ):
        with pytest.raises(MaskedDocument, match="masked in this copy of the database"):
            read()
    portal = TestClient(create_app(store))
    response = portal.get(f"/api/plans/{hidden.plan_id}")
    assert response.status_code == 410 and "masked" in response.text
    assert portal.get("/api/status").json()["masked_count"] == 4


def test_grant_history_keeps_versions_and_person_columns(pg, tmp_path):
    store = TenantStore(data_dir=tmp_path, backend=pg)
    for cap in (1, 2):
        store.approvals().grant(
            "fixture-class",
            by="person@example.test",
            now=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(days=30),
            autonomy=AutonomyLevel.APPROVE_CLASS,
            granted_scope=GrantScope(max_targets_per_run=1, max_targets_per_day=cap),
        )
    current = store.approvals().find("fixture-class")
    assert current.version == 2
    with psycopg.connect(pg.url) as conn:
        rows = conn.execute(
            "SELECT version,daily_cap,granted_by FROM standing_grants ORDER BY version"
        ).fetchall()
    assert rows == [
        (1, 1, person_id("person@example.test")),
        (2, 2, person_id("person@example.test")),
    ]


@pytest.mark.parametrize("action", ["execute", "verify"])
def test_masked_execution_docs_preserve_http_410(pg, tmp_path, action):
    store = TenantStore(data_dir=tmp_path, backend=pg)
    portal = TestClient(create_app(store))
    created = portal.post(
        "/api/plans",
        json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1, "judgment": "rules"},
    )
    plan_id = created.json()["plan_id"]
    assert portal.post(f"/api/plans/{plan_id}/approve", json={}).status_code == 200
    if action != "execute":
        assert portal.post(f"/api/plans/{plan_id}/execute", json={}).status_code == 200
    else:
        store.execution().store.get_or_create(store.load(plan_id), "portal")
    with psycopg.connect(pg.url, autocommit=True) as conn:
        conn.execute("UPDATE execution_runs SET doc='{}' WHERE plan_id=%s", (plan_id,))
    response = portal.post(f"/api/plans/{plan_id}/{action}", json={})
    assert response.status_code == 410, response.text
    assert "masked in this copy of the database" in response.text


def test_outbox_dedup_survives_concurrent_connections(pg):
    doc = {
        "at": datetime.now(UTC).isoformat(),
        "channel": "teams",
        "event": "fixture event",
        "request": {"payload": {}},
        "scenario": "patch-exposure",
        "dedup_key": "patch-exposure:teams:fixture-event:2026-10-15",
    }
    barrier = Barrier(2)
    with peer(pg) as other, ThreadPoolExecutor(max_workers=2) as workers:

        def append(backend):
            barrier.wait(timeout=5)
            return backend.outbox.append([doc])

        stored = list(workers.map(append, (pg, other)))
    assert pg.outbox.list() == [doc]
    # Exactly one process stored it, so exactly one delivers it.
    assert sorted(stored) == [[], [doc["dedup_key"]]]


def test_people_are_upserted_by_uuid_and_first_seen_is_retained(pg):
    uid = str(person_id("person@example.test"))
    pg.remember_person(uid, "person@example.test", "First name")
    with psycopg.connect(pg.url) as conn:
        first = conn.execute("SELECT first_seen FROM people WHERE id=%s", (uid,)).fetchone()[0]
    pg.remember_person(uid, "person@example.test", "Current name")
    with psycopg.connect(pg.url) as conn:
        rows = conn.execute("SELECT first_seen,last_seen,name FROM people").fetchall()
    assert rows == [(first, rows[0][1], "Current name")]
    assert rows[0][1] >= first


def test_a_pages_last_run_is_kept_in_postgres_and_a_masked_one_reads_as_none(pg):
    """migrations/0006_last_runs.sql admits the collection; a masked copy of the
    database (an emptied document) reads back as no last run, not an error."""
    from msx_agent import last_runs

    last_runs.point_at_job(pg, "fleet-brief", "tenant-a", "job-1")
    assert last_runs.job_id(pg, "fleet-brief", "tenant-a") == "job-1"
    run = last_runs.record(pg, "watchdog", "tenant-a", {"headline": "ok"}, "Rae Approver")
    assert last_runs.latest(pg, "watchdog", "tenant-a") == run
    assert last_runs.latest(pg, "watchdog", "tenant-b") is None

    with psycopg.connect(pg.url, autocommit=True) as conn:
        conn.execute("UPDATE docs SET doc='{}' WHERE collection='last_runs'")
    assert last_runs.job_id(pg, "fleet-brief", "tenant-a") is None
    assert last_runs.latest(pg, "watchdog", "tenant-a") is None


def test_the_kept_sign_in_log_is_kept_in_postgres_and_a_masked_one_reads_as_none(pg):
    """migrations/0007_signin_history.sql admits the collection; a masked copy of the
    database (an emptied document) reads back as nothing kept, not an error."""
    from datetime import UTC, date, datetime

    from msx_agent.fleet import signin_history
    from msx_agent.fleet.posture import KeptDay

    now = datetime(2026, 10, 27, 15, tzinfo=UTC)
    signin_history.keep(pg, "tenant-a", "person-1", "Rae Reader", now)
    day = date(2026, 10, 26)
    kept = KeptDay(
        day=day,
        url="https://graph.microsoft.com/beta/auditLogs/signIns",
        read_at=now,
        read_by="Rae Reader",
        pages=1,
        rows=0,
        seconds=1.0,
        signins=[],
    )
    entry = signin_history.HistoryDay(tenant="tenant-a", day=day, kept=kept)
    pg.docs.put(signin_history.SIGNIN_HISTORY, f"tenant-a.{day}", entry.model_dump(mode="json"))
    assert signin_history.kept(pg, "tenant-a") == {day: kept}
    assert signin_history.reader(pg, "tenant-a").name == "Rae Reader"
    assert signin_history.kept(pg, "tenant-b") == {}

    with psycopg.connect(pg.url, autocommit=True) as conn:
        conn.execute("UPDATE docs SET doc='{}' WHERE collection='signin_history'")
    assert signin_history.reader(pg, "tenant-a") is None
    assert signin_history.kept(pg, "tenant-a") == {}


def _inventory_commit(pg, fence, rows, at, *, sync_doc=None, doc=None, run="run-1"):
    """A full read of devices: its rows staged, then kept, comparing every column."""
    from datetime import timedelta

    pg.inventory.stage(run, "tenant-a", "devices", rows)
    sync_doc = sync_doc or {
        **pg.inventory.sync("tenant-a"),
        "datasets": {"devices": {"rows": len(rows)}},
    }
    return pg.inventory.replace(
        "tenant-a",
        fence,
        "devices",
        run,
        staged=len(rows),
        at=at,
        ignore=(),
        doc=doc or (lambda _rows, _changes: sync_doc),
        prune_before=at - timedelta(days=30),
    )


def test_the_inventory_is_kept_in_postgres_and_a_masked_one_reads_as_none(pg):
    """migrations/0008_inventory.sql: a masked copy of the database (each doc
    emptied) keeps no sync, rows or changes, rather than failing (INV-1, INV-9)."""
    from datetime import UTC, datetime

    from msx_agent.fleet import inventory

    now = datetime(2026, 10, 27, 15, tzinfo=UTC)
    started = inventory.keep(pg, "tenant-a", "person-1", "Rae Reader", now)
    device = {"Device ID": "d-1", "Device name": "PC-ONE"}
    change = {"key": "d-1", "change": "added", "at": now.isoformat(), "doc": device}
    assert _inventory_commit(pg, started.fence, {"d-1": device}, now) == (1, 1)

    assert inventory.sync(pg, "tenant-a").name == "Rae Reader"
    assert pg.inventory.rows("tenant-a", "devices") == {"d-1": device}
    assert pg.inventory.changes("tenant-a", now) == [{**change, "dataset": "devices"}]
    assert inventory.sync(pg, "tenant-b") is None

    with psycopg.connect(pg.url, autocommit=True) as conn:
        for table in (
            "inventory_syncs",
            "inventory_rows",
            "inventory_changes",
            "inventory_staging",
        ):
            conn.execute(f"UPDATE {table} SET doc='{{}}'")
    assert inventory.sync(pg, "tenant-a") is None
    assert pg.inventory.syncs() == []
    assert pg.inventory.rows("tenant-a", "devices") == {}
    assert pg.inventory.changes("tenant-a", now) == []


def test_a_change_kept_before_step_3_has_its_row_once_migrated(pg):
    """migrations/0010_inventory_changes_row.sql: step 2 kept a changed device's row under
    "device", and every reader reads "row" (INV-15), filters included."""
    from pathlib import Path

    from msx_agent.fleet import inventory

    now = datetime(2026, 10, 27, 15, tzinfo=UTC)
    started = inventory.keep(pg, "tenant-a", "person-1", "Rae Reader", now)
    device = {"Device ID": "d-1", "Device name": "PC-ONE", "Compliance": "Noncompliant"}
    assert _inventory_commit(pg, started.fence, {"d-1": device}, now) == (1, 1)
    step_2 = {"columns": ["Compliance"], "before": {"Compliance": "Compliant"}, "device": device}
    current = {"columns": ["OS"], "before": {"OS": "Windows"}, "row": device}
    with psycopg.connect(pg.url, autocommit=True) as conn:
        for hours, doc in ((1, step_2), (2, current)):
            conn.execute(
                "INSERT INTO inventory_changes (tenant, dataset, key, change, at, doc) "
                "VALUES ('tenant-a', 'devices', 'd-1', 'changed', %s, %s)",
                (now + timedelta(hours=hours), Jsonb(doc)),
            )
        migration = Path(__file__).parents[1] / "migrations/0010_inventory_changes_row.sql"
        conn.execute(migration.read_text())

    _, found = pg.inventory.changes_page(
        "tenant-a",
        dataset="devices",
        change="changed",
        since=None,
        filters={"Device name": "pc-one"},
        after=None,
        limit=10,
    )
    docs = sorted((change["doc"] for change in found), key=lambda doc: doc["columns"])
    assert docs == [
        {**step_2, "row": device},  # "device" stays for a release that reads it
        current,
    ]


def test_an_inventory_commit_is_fenced_and_all_or_nothing(pg):
    """INV-1: a pass whose sync was stopped or turned on again keeps nothing. INV-9: a
    commit that fails leaves the rows, changes and pass record as they were."""
    from datetime import UTC, datetime, timedelta

    from msx_agent.fleet import inventory

    now = datetime(2026, 10, 27, 15, tzinfo=UTC)
    first = inventory.keep(pg, "tenant-a", "person-1", "Rae Reader", now)
    kept = {"d-1": {"Device ID": "d-1"}}
    assert _inventory_commit(pg, first.fence, kept, now) == (1, 1)
    record = pg.inventory.sync("tenant-a")
    changes = pg.inventory.changes("tenant-a", now - timedelta(days=1))

    # A commit that fails once it has replaced the rows and found the changes: all undone.
    def refused(_rows: int, _changes: int) -> dict:
        raise RuntimeError("refused")

    with pytest.raises(RuntimeError):
        _inventory_commit(pg, first.fence, {"d-2": {"Device ID": "d-2"}}, now, doc=refused)
    assert pg.inventory.rows("tenant-a", "devices") == kept
    assert pg.inventory.changes("tenant-a", now - timedelta(days=1)) == changes
    assert pg.inventory.sync("tenant-a") == record
    pg.inventory.unstage("run-1")

    # Turned on again by someone else: the first sync's pass lands nowhere.
    inventory.keep(pg, "tenant-a", "person-2", "Otto", now)
    assert _inventory_commit(pg, first.fence, {}, now, sync_doc=record) is None
    assert not pg.inventory.update("tenant-a", first.fence, record)
    assert pg.inventory.rows("tenant-a", "devices") == kept
    assert inventory.sync(pg, "tenant-a").name == "Otto"

    # Stopped: everything kept goes.
    inventory.stop(pg, "tenant-a")
    assert inventory.sync(pg, "tenant-a") is None
    assert pg.inventory.rows("tenant-a", "devices") == {}


def test_turning_the_inventory_sync_on_again_keeps_what_the_stored_sync_had(pg):
    """keep() carries the datasets over in the write itself, from the row that's there
    then: a pass or a stop just before can't leave it claiming rows it hasn't."""
    from datetime import UTC, datetime

    from msx_agent.fleet import inventory

    now = datetime(2026, 10, 27, 15, tzinfo=UTC)
    first = inventory.keep(pg, "tenant-a", "person-1", "Rae Reader", now)
    assert _inventory_commit(pg, first.fence, {"d-1": {"Device ID": "d-1"}}, now)

    again = inventory.keep(pg, "tenant-a", "person-2", "Otto", now)
    assert again.datasets["devices"] is not None
    assert again.fence != first.fence

    inventory.stop(pg, "tenant-a")
    assert inventory.keep(pg, "tenant-a", "person-2", "Otto", now).datasets == {}

    with psycopg.connect(pg.url, autocommit=True) as conn:
        conn.execute("UPDATE inventory_syncs SET doc='{}'")  # a masked copy of the database
    assert inventory.keep(pg, "tenant-a", "person-2", "Otto", now).datasets == {}


def test_a_read_whose_staging_was_pruned_keeps_nothing(pg):
    """INV-9: a read that outlived the staging's prune finds fewer rows than it staged at
    its commit, and keeps nothing rather than replacing the rows with what's left."""
    from datetime import UTC, datetime, timedelta

    from msx_agent.fleet import inventory
    from msx_agent.persistence.protocols import StagingLost

    now = datetime(2026, 10, 27, 15, tzinfo=UTC)
    first = inventory.keep(pg, "tenant-a", "person-1", "Rae Reader", now)
    kept = {"d-1": {"Device ID": "d-1"}, "d-2": {"Device ID": "d-2"}}
    assert _inventory_commit(pg, first.fence, kept, now)

    assert pg.inventory.stage("run-2", "tenant-a", "devices", {"d-1": {"Device ID": "d-1"}}) == []
    pg.inventory.prune_staging(datetime.now(UTC) + timedelta(seconds=1))
    assert pg.inventory.stage("run-2", "tenant-a", "devices", {"d-2": {"Device ID": "d-2"}}) == []
    with pytest.raises(StagingLost):
        pg.inventory.replace(
            "tenant-a",
            pg.inventory.sync("tenant-a")["fence"],
            "devices",
            "run-2",
            staged=2,
            at=now,
            ignore=(),
            doc=lambda _rows, _changes: {},
            prune_before=now - timedelta(days=30),
        )
    assert pg.inventory.rows("tenant-a", "devices") == kept


def test_staging_answers_the_keys_a_read_staged_twice(pg):
    rows = {"d-1": {"Device ID": "d-1"}, "d-2": {"Device ID": "d-2"}}
    assert pg.inventory.stage("run-1", "tenant-a", "devices", rows) == []
    again = {"d-2": {"Device ID": "d-2"}, "d-3": {"Device ID": "d-3"}}
    assert pg.inventory.stage("run-1", "tenant-a", "devices", again) == ["d-2"]
    assert pg.inventory.stage("run-2", "tenant-a", "devices", again) == []


def test_a_staging_prune_waits_for_a_commit_under_way(pg):
    """A prune can't take a read's staged rows from under its commit (found in review):
    the commit locks them when it counts them, so the prune waits for it."""
    import threading
    from datetime import UTC, datetime, timedelta

    from msx_agent.fleet import inventory

    now = datetime(2026, 10, 27, 15, tzinfo=UTC)
    first = inventory.keep(pg, "tenant-a", "person-1", "Rae Reader", now)
    rows = {f"k{i}": {"Device ID": f"k{i}"} for i in range(4)}
    pg.inventory.stage("run-1", "tenant-a", "devices", rows)
    with psycopg.connect(pg.url, autocommit=True) as conn:
        conn.execute("UPDATE inventory_staging SET staged_at = now() - interval '7 hours'")
    record = pg.inventory.sync("tenant-a")
    counting, finish = threading.Event(), threading.Event()
    answered: list = []

    def doc(_rows: int, _changes: int) -> dict:
        counting.set()
        finish.wait(10)
        return record

    commit = threading.Thread(
        target=lambda: answered.append(
            pg.inventory.replace(
                "tenant-a",
                first.fence,
                "devices",
                "run-1",
                staged=4,
                at=now,
                ignore=(),
                doc=doc,
                prune_before=now - timedelta(days=30),
            )
        )
    )
    commit.start()
    assert counting.wait(10)
    prune = threading.Thread(
        target=lambda: pg.inventory.prune_staging(datetime.now(UTC) - timedelta(hours=6))
    )
    prune.start()
    prune.join(0.5)
    assert prune.is_alive()  # waiting on the commit's lock
    finish.set()
    commit.join(10)
    prune.join(10)

    assert answered == [(4, 4)]
    assert pg.inventory.rows("tenant-a", "devices") == rows
