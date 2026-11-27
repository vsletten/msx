"""Cross-model review regressions: masking, reset, contention and bounded writes."""

import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier, Event, Thread

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg_pool import PoolTimeout
from test_plan_execution import NOW, _plan
from test_schedules import _add_due

from msx_agent.monitor.notify import NotificationConfig
from msx_agent.persistence import pg as pg_module
from msx_agent.portal.app import BUSY_RETRY_AFTER, create_app
from msx_agent.store import TenantStore


def test_masked_notification_config_is_gone_until_replaced(pg_backend_factory, tmp_path):
    backend = pg_backend_factory("masked-notifications")
    store = TenantStore(data_dir=tmp_path, backend=backend)
    portal = TestClient(create_app(store))
    config = NotificationConfig().model_dump(mode="json")
    backend.docs.put("notification_config", "config", config)
    with psycopg.connect(backend.url, autocommit=True) as conn:
        conn.execute("UPDATE docs SET doc='{}' WHERE collection='notification_config'")
    assert portal.get("/api/notifications/config").status_code == 410
    assert portal.get("/api/notifications/outbox").json() == []
    assert portal.put("/api/notifications/config", json=config).status_code == 200
    assert portal.get("/api/notifications/config").status_code == 200


def test_external_dispatch_timeout_is_retryable_without_a_write(
    pg_backend_factory, tmp_path, monkeypatch
):
    # A short request deadline: the dispatch lock's wait gets what the request has left.
    monkeypatch.setattr("msx_agent.portal.app.EDGE_REQUEST_TIMEOUT_S", 0.2)
    backend = pg_backend_factory("dispatch-timeout")
    store = TenantStore(data_dir=tmp_path, backend=backend)
    plan = _plan(store, human=True)
    with psycopg.connect(backend.url, autocommit=True) as blocker:
        blocker.execute("SELECT pg_advisory_lock(hashtext('msx:dispatch'))")
        response = TestClient(create_app(store)).post(f"/api/plans/{plan.plan_id}/execute", json={})
    assert response.status_code == 503 and response.headers["Retry-After"] == BUSY_RETRY_AFTER
    assert "retry" in response.json()["detail"].lower()
    assert store.execution().store.list() == []
    assert store.client()._state["device_health_scripts"] == []


@pytest.mark.parametrize("origin", ["identity", "route"])
def test_pool_timeout_is_retryable_in_middleware_and_routes(
    origin, pg_backend_factory, tmp_path, monkeypatch
):
    backend = pg_backend_factory("pool-timeout")
    store = TenantStore(data_dir=tmp_path, backend=backend)

    def exhausted(*_args, **_kwargs):
        raise PoolTimeout("test pool is busy")

    if origin == "identity":
        monkeypatch.setattr(backend, "remember_person", exhausted)
    else:
        monkeypatch.setattr(backend.plans, "list", exhausted)
    response = TestClient(create_app(store)).get("/api/plans")
    assert response.status_code == 503 and response.headers["Retry-After"] == BUSY_RETRY_AFTER
    assert "retry" in response.json()["detail"].lower()


def test_unchanged_ledgers_send_no_upserts_and_one_change_writes_one_run(
    pg_backend_factory, tmp_path, monkeypatch
):
    backend = pg_backend_factory("bounded-writes")
    store = TenantStore(data_dir=tmp_path, backend=backend)
    plan = _plan(store, human=True)
    store.execution().store.get_or_create(plan, "portal")
    _add_due(store.schedules(), binding=None)
    calls = []
    original = pg_module._upsert

    def observed(conn, table, *args):
        calls.append(table)
        return original(conn, table, *args)

    monkeypatch.setattr(pg_module, "_upsert", observed)
    with backend.locks.mutex("execution"):
        payload = backend.executions.read()
        backend.executions.write(payload)
    with backend.locks.mutex("schedule"):
        backend.schedules.write(backend.schedules.read())
    assert calls == []
    with backend.locks.mutex("execution"):
        payload = backend.executions.read()
        payload["runs"][0]["revision"] += 1
        backend.executions.write(payload)
    assert calls == ["execution_runs"]
    calls.clear()
    monkeypatch.setattr(backend.schedules, "write", lambda _payload: calls.append("write"))
    assert store.schedules().claim_due(now=NOW - timedelta(days=1)) == []
    assert calls == []


def test_mutex_contenders_leave_pool_capacity_for_unrelated_reads(pg_backend_factory):
    backend = pg_backend_factory("pool-contention")
    backend.pool.resize(0, 2)
    backend.docs.put("replay", "available", {"readable": True})
    started = Barrier(3)

    def contender():
        started.wait(timeout=5)
        with backend.locks.mutex("dispatch"):
            pass

    with psycopg.connect(backend.url, autocommit=True) as blocker:
        blocker.execute("SELECT pg_advisory_lock(hashtext('msx:dispatch'))")
        with ThreadPoolExecutor(max_workers=3) as pool:
            contenders = [pool.submit(contender) for _ in range(2)]
            try:
                started.wait(timeout=5)
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    if blocker.execute(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE wait_event='advisory' AND datname=current_database()"
                    ).fetchone()[0]:
                        break
                    Event().wait(0.01)
                else:
                    pytest.fail("the external database mutex had no contender")
                Event().wait(0.1)
                query = pool.submit(backend.docs.get, "replay", "available")
                assert query.result(timeout=0.5) == {"readable": True}
            finally:
                blocker.execute("SELECT pg_advisory_unlock(hashtext('msx:dispatch'))")
            for contender_task in contenders:
                contender_task.result(timeout=5)


def test_batched_ledger_failure_rolls_back_and_retains_its_session_lock(
    pg_backend_factory, tmp_path
):
    store = TenantStore(data_dir=tmp_path, backend=pg_backend_factory("batch-rollback"))
    plan = _plan(store, human=True)
    original = store.execution().store.get_or_create(plan, "portal").model_dump(mode="json")
    changed = {**original, "revision": original["revision"] + 1}
    duplicate = {**original, "run_id": "duplicate-canonical-run"}
    with store.backend.locks.mutex("execution"):
        with pytest.raises(psycopg.errors.UniqueViolation):
            store.backend.executions.write({"runs": [changed, duplicate]})
        with psycopg.connect(store.backend.url) as conn:
            assert conn.execute("SELECT doc FROM execution_runs").fetchall() == [(original,)]
            assert not conn.execute(
                "SELECT pg_try_advisory_lock(hashtext('msx:execution'))"
            ).fetchone()[0]
        store.backend.docs.put("replay", "after-rollback", {"usable": True})
    assert store.backend.docs.get("replay", "after-rollback") == {"usable": True}


def test_contention_after_claim_requeues_unwritten_run_for_same_plan_retry(
    pg_backend_factory, tmp_path, monkeypatch
):
    # The plan outlives its request, so each of its waits gets the per-call bound.
    # Shortened: the claim's execution-lock wait gives up before the blocker lets
    # go, and the requeue's own wait, a fresh bound, outlasts it.
    monkeypatch.setattr("msx_agent.deadline.EDGE_REQUEST_TIMEOUT_S", 0.2)
    backend = pg_backend_factory("claimed-contention")
    store = TenantStore(data_dir=tmp_path, backend=backend)
    plan = _plan(store, human=True)
    original = store.client
    releases = []
    with psycopg.connect(backend.url, autocommit=True) as blocker:

        def contended_client(**kwargs):
            client = original(**kwargs)
            blocker.execute("SELECT pg_advisory_lock(hashtext('msx:execution'))")

            def release():
                Event().wait(0.3)
                blocker.execute("SELECT pg_advisory_unlock(hashtext('msx:execution'))")

            thread = Thread(target=release)
            thread.start()
            releases.append(thread)
            return client

        monkeypatch.setattr(store, "client", contended_client)
        portal = TestClient(create_app(store))
        response = portal.post(f"/api/plans/{plan.plan_id}/execute", json={})
        for thread in releases:
            thread.join(timeout=5)
        assert response.status_code == 503 and response.headers["Retry-After"] == BUSY_RETRY_AFTER
    run = store.execution().find_by_plan(plan.plan_id)
    assert run.status.value == "queued" and run.first_write_at is None
    assert run.worker_token is None
    monkeypatch.setattr(store, "client", original)
    assert original()._state["device_health_scripts"] == []
    assert portal.post(f"/api/plans/{plan.plan_id}/execute", json={}).status_code == 200
    assert store.execution().find_by_plan(plan.plan_id).run_id == run.run_id
    assert len(original()._state["device_health_scripts"]) == 1


def test_contention_after_write_marker_stays_uncertain(pg_backend_factory, tmp_path, monkeypatch):
    store = TenantStore(data_dir=tmp_path, backend=pg_backend_factory("written-contention"))
    plan = _plan(store, human=True)
    original = store.client

    def unavailable_client(**kwargs):
        client = original(**kwargs)

        def busy(*_args, **_kwargs):
            raise PoolTimeout("database unavailable after write intent")

        monkeypatch.setattr(client, "post", busy)
        return client

    monkeypatch.setattr(store, "client", unavailable_client)
    response = TestClient(create_app(store)).post(f"/api/plans/{plan.plan_id}/execute", json={})
    assert response.status_code == 409
    run = store.execution().find_by_plan(plan.plan_id)
    assert run.status.value == "uncertain" and run.first_write_at is not None


def test_verification_contention_leaves_executed_run_retryable(
    pg_backend_factory, tmp_path, monkeypatch
):
    store = TenantStore(data_dir=tmp_path, backend=pg_backend_factory("verify-contention"))
    plan = _plan(store, human=True)
    portal = TestClient(create_app(store))
    route = f"/api/plans/{plan.plan_id}"
    assert portal.post(route + "/execute", json={}).status_code == 200
    original = store.client

    def busy():
        raise PoolTimeout("verification database busy")

    monkeypatch.setattr(store, "client", busy)
    response = portal.post(route + "/verify", json={})
    assert response.status_code == 503 and response.headers["Retry-After"] == BUSY_RETRY_AFTER
    assert store.execution().find_by_plan(plan.plan_id).status.value == "executed"
    monkeypatch.setattr(store, "client", original)
    assert portal.post(route + "/verify", json={}).status_code == 200
