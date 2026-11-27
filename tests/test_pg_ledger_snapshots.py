"""Ledger snapshots are reusable only while the matching mutex remains held."""

from copy import deepcopy

import psycopg
import pytest


@pytest.fixture(params=["executions", "schedules"])
def ledger(request, pg_backend_factory):
    backend = pg_backend_factory("ledger-snapshot")
    if request.param == "executions":
        name, table = "execution", "execution_runs"
        doc = {
            "run_id": "run-1",
            "plan_id": "plan-1",
            "status": "queued",
            "revision": 0,
            "sources": ["portal"],
        }
        payload = {"runs": [doc], "legacy_schedule_reservations": []}
    else:
        name, table = "schedule", "schedule_runs"
        doc = {
            "id": "run-1",
            "schedule_id": "schedule-1",
            "scheduled_for": "2026-10-08T00:00:00Z",
            "status": "claimed",
        }
        payload = {"schedules": [], "runs": [doc]}
    repo = getattr(backend, request.param)
    repo.write(payload)
    return backend, repo, name, table, payload


def test_snapshot_reads_copy_mutable_docs_and_observe_own_commits(ledger, monkeypatch):
    backend, repo, name, table, initial = ledger
    queries = []
    execute = psycopg.Connection.execute

    def counted(conn, query, *args, **kwargs):
        rendered = query.as_string(conn) if hasattr(query, "as_string") else str(query)
        if rendered.startswith("SELECT ARRAY(") and "doc <> '{}'::jsonb" in rendered:
            queries.append(rendered)
        return execute(conn, query, *args, **kwargs)

    monkeypatch.setattr(psycopg.Connection, "execute", counted)
    with backend.locks.mutex(name):
        first = repo.read()
        first["runs"][0]["status"] = "failed"
        assert repo.read() == initial  # caller mutation cannot poison the baseline
        repo.write(first)
        assert repo.read() == first
        first["runs"].clear()
        assert len(repo.read()["runs"]) == 1
        assert len(queries) == 1  # one paired snapshot, no rereads
        with psycopg.connect(backend.url) as observer:
            assert observer.execute(f"SELECT status FROM {table}").fetchone()[0] == "failed"
            assert not observer.execute(
                "SELECT pg_try_advisory_lock(hashtext(%s))", (f"msx:{name}",)
            ).fetchone()[0]
    assert repo.read()["runs"][0]["status"] == "failed"
    assert len(queries) == 2


def test_snapshot_expires_and_is_never_reused_under_a_different_mutex(ledger):
    backend, repo, name, table, initial = ledger
    with backend.locks.mutex(name):
        assert repo.read() == initial
    changed = deepcopy(initial)
    changed["runs"][0]["status"] = "failed"
    # A separate pool writes after the first owner releases its mutex.
    from msx_agent.persistence.pg import PgBackend

    peer = PgBackend(backend.url)
    try:
        with peer.locks.mutex(name):
            getattr(peer, "executions" if name == "execution" else "schedules").write(changed)
    finally:
        peer.close()
    with backend.locks.mutex(name):
        assert repo.read() == changed
    with backend.locks.mutex("dispatch"):
        assert repo.read() == changed
        # This simulates a separate correctly locked writer while dispatch stays
        # held: dispatch alone must never extend the ledger snapshot's lifetime.
        with backend.locks.mutex(name):
            repo.write(initial)
        assert repo.read() == initial
    assert repo.read() == initial


def test_snapshot_read_retains_paired_keys_after_a_minimal_write(ledger):
    backend, repo, name, table, initial = ledger
    with backend.locks.mutex(name):
        repo.write({"runs": initial["runs"]})
        assert repo.read() == initial


def test_sql_failure_rolls_back_the_batch_and_keeps_snapshot_retryable(ledger):
    backend, repo, name, table, initial = ledger
    changed = deepcopy(initial)
    changed["runs"][0]["status"] = "failed"
    invalid = deepcopy(changed["runs"][0])
    invalid["run_id" if name == "execution" else "id"] = "run-2"
    if name == "execution":
        invalid["plan_id"] = "plan-2"
    invalid["status"] = "invalid-status"
    changed["runs"].append(invalid)
    with backend.locks.mutex(name):
        assert repo.read() == initial
        with pytest.raises(psycopg.errors.CheckViolation):
            repo.write(changed)
        assert repo.read() == initial
        with psycopg.connect(backend.url) as observer:
            assert observer.execute(f"SELECT doc FROM {table}").fetchall() == [
                (initial["runs"][0],)
            ]
            assert not observer.execute(
                "SELECT pg_try_advisory_lock(hashtext(%s))", (f"msx:{name}",)
            ).fetchone()[0]
        changed["runs"].pop()
        repo.write(changed)
        assert repo.read() == changed
    assert repo.read() == changed


def test_python_failure_after_queued_write_rolls_back_the_whole_batch(ledger):
    backend, repo, name, table, initial = ledger
    changed = deepcopy(initial)
    changed["runs"][0]["status"] = "failed"
    invalid = deepcopy(changed["runs"][0])
    invalid["run_id" if name == "execution" else "id"] = "run-2"
    if name == "execution":
        invalid["plan_id"] = "plan-2"
    invalid["not_json"] = object()
    changed["runs"].append(invalid)
    with backend.locks.mutex(name):
        with pytest.raises(TypeError, match="JSON serializable"):
            repo.write(changed)
        assert repo.read() == initial
        with psycopg.connect(backend.url) as observer:
            assert observer.execute(f"SELECT doc FROM {table}").fetchall() == [
                (initial["runs"][0],)
            ]
        changed["runs"].pop()
        repo.write(changed)
        assert repo.read() == changed


def test_failed_prefetch_releases_the_session_lock_and_leaves_connection_usable(
    ledger, monkeypatch
):
    from msx_agent.persistence import pg

    backend, repo, name, _, initial = ledger
    with monkeypatch.context() as patch:
        patch.setattr(pg, "_ledger_query", lambda _: "SELECT 1 / 0")
        with pytest.raises(psycopg.errors.DivisionByZero), backend.locks.mutex(name):
            pytest.fail("failed prefetch must not enter the protected body")
    with psycopg.connect(backend.url) as observer:
        assert observer.execute(
            "SELECT pg_try_advisory_lock(hashtext(%s))", (f"msx:{name}",)
        ).fetchone()[0]
    with backend.locks.mutex(name):
        assert repo.read() == initial


def test_partial_write_does_not_hide_retained_companion_rows(ledger):
    backend, repo, name, table, initial = ledger
    seeded = deepcopy(initial)
    if name == "execution":
        seeded["legacy_schedule_reservations"] = [
            {
                "reservation_id": "legacy-1",
                "grant_class_key": "class-1",
                "policy_local_date": "2026-10-08",
                "reserved_targets": 1,
            }
        ]
        partial = {"runs": initial["runs"]}
    else:
        seeded["schedules"] = [{"id": "schedule-1", "enabled": True}]
        partial = {"schedules": seeded["schedules"]}
    repo.write(seeded)
    with backend.locks.mutex(name):
        assert repo.read() == seeded
        repo.write(partial)
        assert repo.read() == seeded
    assert repo.read() == seeded


def test_subset_upserts_do_not_hide_retained_runs(ledger):
    backend, repo, name, table, initial = ledger
    seeded = deepcopy(initial)
    second = deepcopy(seeded["runs"][0])
    second["run_id" if name == "execution" else "id"] = "run-2"
    if name == "execution":
        second["plan_id"] = "plan-2"
    seeded["runs"].append(second)
    repo.write(seeded)
    with backend.locks.mutex(name):
        assert len(repo.read()["runs"]) == 2
        repo.write(initial)
        key = "run_id" if name == "execution" else "id"
        assert {row[key]: row for row in repo.read()["runs"]} == {
            row[key]: row for row in seeded["runs"]
        }
    assert len(repo.read()["runs"]) == 2


def test_repeated_upsert_keys_are_read_as_one_persisted_row(ledger):
    backend, repo, name, table, initial = ledger
    changed = deepcopy(initial)
    second = deepcopy(changed["runs"][0])
    second["status"] = "failed"
    changed["runs"].append(second)
    with backend.locks.mutex(name):
        repo.read()
        repo.write(changed)
        assert repo.read()["runs"] == [second]
    assert repo.read()["runs"] == [second]
