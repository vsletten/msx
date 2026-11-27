"""Ledger upsert volume is proportional to changed rows, not retained history."""

from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg.types.json import Jsonb

from msx_agent.persistence import pg as persistence_pg
from msx_agent.schedule.model import ScheduleCreate
from msx_agent.store import TenantStore


@pytest.fixture
def pg(pg_backend_factory):
    return pg_backend_factory("ledger-deltas")


@pytest.mark.parametrize("kind", ["executions", "schedules"])
def test_large_ledger_noop_and_single_row_delta(pg, monkeypatch, kind):
    now = datetime(2026, 10, 8, tzinfo=UTC).isoformat()
    docs = [
        {
            "run_id": f"run-{i}",
            "plan_id": f"plan-{i}",
            "status": "queued",
            "revision": 0,
            "sources": ["portal"],
        }
        if kind == "executions"
        else {
            "id": f"run-{i}",
            "schedule_id": "schedule-1",
            "scheduled_for": now,
            "status": "claimed",
        }
        for i in range(5000)
    ]
    # Bulk seed genuine SQL rows without paying one round trip per fixture row.
    with psycopg.connect(pg.url, autocommit=True) as conn, conn.cursor() as cur:
        if kind == "executions":
            cur.executemany(
                "INSERT INTO execution_runs (run_id,plan_id,status,revision,source,doc) "
                "VALUES (%s,%s,'queued',0,'portal',%s)",
                [(d["run_id"], d["plan_id"], Jsonb(d)) for d in docs],
            )
        else:
            cur.executemany(
                "INSERT INTO schedule_runs (run_id,schedule_id,due_at,status,doc) "
                "VALUES (%s,'schedule-1',%s,'claimed',%s)",
                [(d["id"], now, Jsonb(d)) for d in docs],
            )
    upserts = []
    original = persistence_pg._upsert

    def counted(conn, table, keys, fields, doc):
        upserts.append((table, keys))
        return original(conn, table, keys, fields, doc)

    monkeypatch.setattr(persistence_pg, "_upsert", counted)
    repo = getattr(pg, kind)
    name = "execution" if kind == "executions" else "schedule"
    with pg.locks.mutex(name):
        payload = repo.read()
        repo.write(payload)
        repo.write(payload)
        assert upserts == []
        payload["runs"][0]["status"] = "failed"
        repo.write(payload)
        assert len(upserts) == 1
        upserts.clear()
        repo.write(payload)
        assert upserts == []
    persisted = repo.read()["runs"]
    assert len(persisted) == 5000
    assert sum(d["status"] == "failed" for d in persisted) == 1
    assert sum(d["status"] == docs[0]["status"] for d in persisted) == 4999


def test_execution_reservations_are_written_only_when_changed(pg, monkeypatch):
    run = {
        "run_id": "run-1",
        "plan_id": "plan-1",
        "status": "queued",
        "revision": 0,
        "sources": ["portal"],
        "capacity_reserved": True,
        "grant_class_key": "fixture-class",
        "grant_id": "grant-1",
        "grant_version": 1,
        "policy_local_date": "2026-10-08",
        "reserved_targets": 2,
    }
    legacy = {
        "reservation_id": "legacy-1",
        "grant_class_key": "fixture-class",
        "policy_local_date": "2026-10-08",
        "reserved_targets": 1,
    }
    payload = {"runs": [run], "legacy_schedule_reservations": [legacy]}
    pg.executions.write(payload)
    tables = []
    original = persistence_pg._upsert

    def counted(conn, table, *args):
        tables.append(table)
        return original(conn, table, *args)

    monkeypatch.setattr(persistence_pg, "_upsert", counted)
    with pg.locks.mutex("execution"):
        payload = pg.executions.read()
        pg.executions.write(payload)
        assert tables == []
        payload["runs"][0]["status"] = "running"
        pg.executions.write(payload)
        assert tables == ["execution_runs"]
        tables.clear()
        payload["runs"][0]["reserved_targets"] = 3
        payload["legacy_schedule_reservations"][0]["reserved_targets"] = 2
        pg.executions.write(payload)
        assert tables.count("execution_runs") == 1
        assert tables.count("grant_reservations") == 2
    with psycopg.connect(pg.url) as conn:
        assert conn.execute(
            "SELECT source,targets FROM grant_reservations ORDER BY source"
        ).fetchall() == [("execution", 3), ("legacy-scheduler", 2)]


@pytest.mark.parametrize("backend", ["file", "pg"])
def test_idle_claim_due_does_not_write_even_with_history(pg, tmp_path, monkeypatch, backend):
    from msx_agent.persistence.file import FileBackend

    selected = pg if backend == "pg" else FileBackend(tmp_path, tmp_path / "state.json")
    store = TenantStore(data_dir=tmp_path, backend=selected).schedules()
    now = datetime(2026, 10, 8, tzinfo=UTC)
    schedule = store.add(
        ScheduleCreate(
            scenario_id="vra-expedite",
            params={"cve_id": "CVE-2026-0001"},
            created_by="fixture-person",
            cadence="*/5 * * * *",
            timezone="UTC",
            run_now=True,
        ),
        now=now,
    )
    assert len(store.claim_due(now=now)) == 1

    def unexpected_write(payload):
        pytest.fail("an idle schedule tick must not write its ledger")

    monkeypatch.setattr(store.repo, "write", unexpected_write)
    assert store.claim_due(now=now + timedelta(seconds=30)) == []
    assert len(store.list_runs(schedule.id)) == 1


def test_schedule_delta_removal_retains_masked_rows_and_run_history(pg, monkeypatch):
    payload = {
        "schedules": [{"id": "visible", "enabled": True}],
        "runs": [
            {
                "id": "run-1",
                "schedule_id": "visible",
                "scheduled_for": "2026-10-08T00:00:00Z",
                "status": "claimed",
            }
        ],
    }
    pg.schedules.write(payload)
    with psycopg.connect(pg.url, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO schedules (schedule_id,status,doc) VALUES ('masked','paused','{}')"
        )
    tables = []
    original = persistence_pg._upsert

    def counted(conn, table, *args):
        tables.append(table)
        return original(conn, table, *args)

    monkeypatch.setattr(persistence_pg, "_upsert", counted)
    with pg.locks.mutex("schedule"):
        payload = pg.schedules.read()
        pg.schedules.write(payload)
        assert tables == []
        payload["schedules"][0]["enabled"] = False
        pg.schedules.write(payload)
        assert tables == ["schedules"]
        tables.clear()
        payload["schedules"] = []
        pg.schedules.write(payload)
        assert tables == []
    with psycopg.connect(pg.url) as conn:
        assert conn.execute("SELECT schedule_id,doc FROM schedules").fetchall() == [("masked", {})]
        assert conn.execute("SELECT count(*) FROM schedule_runs").fetchone()[0] == 1


def test_failed_delta_rolls_back_and_retry_is_not_suppressed(pg, monkeypatch):
    payload = {
        "runs": [
            {
                "run_id": "run-1",
                "plan_id": "plan-1",
                "status": "queued",
                "revision": 0,
                "sources": ["portal"],
            }
        ]
    }
    pg.executions.write(payload)
    payload["runs"][0]["status"] = "running"
    original = persistence_pg._upsert

    def fail_after_write(*args):
        original(*args)
        raise RuntimeError("injected failure after row upsert")

    with pg.locks.mutex("execution"):
        with monkeypatch.context() as patcher:
            patcher.setattr(persistence_pg, "_upsert", fail_after_write)
            with pytest.raises(RuntimeError, match="injected failure"):
                pg.executions.write(payload)
        assert pg.executions.read()["runs"][0]["status"] == "queued"
        pg.executions.write(payload)
    with psycopg.connect(pg.url) as conn:
        assert conn.execute("SELECT status FROM execution_runs").fetchone()[0] == "running"
