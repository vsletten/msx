"""Regression proof for local lock admission and retryable portal contention."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Barrier, Event, Thread
from time import monotonic

import anyio
import anyio.to_thread
import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient
from live_harness import LIVE_ENV, make_live, set_env
from psycopg_pool import PoolTimeout
from test_plan_execution import _plan

from msx_agent.graph.live import EDGE_REQUEST_TIMEOUT_S, deadline
from msx_agent.monitor.notify import NotificationConfig, Notifier
from msx_agent.persistence import pg as pg_module
from msx_agent.persistence.pg import PgBackend
from msx_agent.portal.app import BUSY_RETRY_AFTER, create_app
from msx_agent.store import TenantStore


def limit_ms(conn) -> float:
    """The session's lock_timeout in milliseconds (pg_settings' unit for it)."""
    query = "SELECT setting FROM pg_settings WHERE name = 'lock_timeout'"
    return float(conn.execute(query).fetchone()[0])


@pytest.fixture
def pg(pg_backend_factory):
    return pg_backend_factory("lock-admission")


def test_local_waiters_across_pools_leave_unrelated_reads_available(pg):
    # More waiters than the pool capacity must wait before connection checkout.
    other = PgBackend(pg.url)
    pg.pool.resize(0, 2)
    other.pool.resize(0, 2)
    ready = Barrier(9)
    workers = ThreadPoolExecutor(max_workers=9)

    def contender(index):
        ready.wait(timeout=5)
        backend = pg if index % 2 else other
        with backend.locks.mutex("dispatch"):
            return True

    try:
        with pg.locks.mutex("dispatch"):
            tasks = [workers.submit(contender, i) for i in range(8)]
            ready.wait(timeout=5)

            # Read repeatedly so the probe cannot win only the initial race.
            def reads():
                for _ in range(20):
                    assert pg.plans.list() == []
                    assert other.plans.list() == []
                return True

            assert workers.submit(reads).result(timeout=2)
        assert all(task.result(timeout=5) for task in tasks)
    finally:
        workers.shutdown(wait=True)
        other.close()


def test_backend_instances_share_admission_before_any_pool_checkout(pg, monkeypatch):
    waiting, borrowed = Event(), Event()
    other = PgBackend(pg.url)
    original = other.pool.getconn

    def observed_checkout(*args, **kwargs):
        borrowed.set()
        return original(*args, **kwargs)

    monkeypatch.setattr(other.pool, "getconn", observed_checkout)
    try:
        with ThreadPoolExecutor(max_workers=1) as workers:

            def contender():
                waiting.set()
                with other.locks.mutex("dispatch"):
                    return True

            with pg.locks.mutex("dispatch"):
                task = workers.submit(contender)
                assert waiting.wait(2)
                assert not borrowed.wait(0.2), "local peer checked out before admission"
            assert task.result(timeout=2)
        assert borrowed.is_set()
    finally:
        other.close()


def test_only_outermost_acquisition_uses_local_admission(pg, monkeypatch):
    names = []
    original = pg_module._local_mutex

    @contextmanager
    def observed(url, name):
        names.append(name)
        with original(url, name):
            yield

    monkeypatch.setattr(pg_module, "_local_mutex", observed)
    other = PgBackend(pg.url)
    try:
        with pg.locks.mutex("dispatch"):
            with other.locks.mutex("dispatch"), other.locks.mutex("execution"):
                with pg.locks.mutex("execution"):
                    assert names == ["dispatch"]
        with other.locks.mutex("execution"):
            assert names == ["dispatch", "execution"]
    finally:
        other.close()


def test_local_admission_timeout_borrows_nothing_and_allows_retry(pg, monkeypatch):
    borrowed = Event()
    original = pg.pool.getconn

    def observed(*args, **kwargs):
        borrowed.set()
        return original(*args, **kwargs)

    with ThreadPoolExecutor(max_workers=1) as workers:

        def contender():
            with pytest.raises(psycopg.errors.LockNotAvailable, match="retry"):
                with deadline(0.05, "a short test deadline"), pg.locks.mutex("dispatch"):
                    pytest.fail("must not enter the held mutex")

        with pg.locks.mutex("dispatch"):
            monkeypatch.setattr(pg.pool, "getconn", observed)
            workers.submit(contender).result(timeout=2)
            assert not borrowed.is_set()
        with pg.locks.mutex("dispatch"):
            assert borrowed.is_set()


def test_local_admission_releases_after_checkout_and_body_errors(pg, monkeypatch):
    original = pg.pool.connection

    @contextmanager
    def exhausted(*args, **kwargs):
        raise PoolTimeout("synthetic pool exhaustion")
        yield

    with monkeypatch.context() as patch:
        patch.setattr(pg.pool, "connection", exhausted)
        with pytest.raises(PoolTimeout):
            with pg.locks.mutex("dispatch"):
                pytest.fail("must not enter without a connection")
    assert pg.pool.connection == original
    with pytest.raises(ValueError, match="body failure"):
        with pg.locks.mutex("dispatch"):
            raise ValueError("body failure")
    # A fresh thread has no inherited reentrant context and must acquire anew.
    with ThreadPoolExecutor(max_workers=1) as workers:

        def acquire():
            with pg.locks.mutex("dispatch"), pg.locks.mutex("dispatch"):
                return True

        assert workers.submit(acquire).result(timeout=2)


def test_execute_cross_process_lock_timeout_is_retryable_and_releases_admission(
    pg, tmp_path, monkeypatch
):
    store = TenantStore(data_dir=tmp_path, backend=pg)
    plan = _plan(store, human=True)
    # Executing writes to the tenant, so it acts as a person signed in to Microsoft.
    set_env(monkeypatch, LIVE_ENV)
    portal = make_live(tmp_path, store=store).signed_in()
    # A short request deadline: the advisory lock's wait gets what the request has left.
    monkeypatch.setattr("msx_agent.portal.app.EDGE_REQUEST_TIMEOUT_S", 0.2)
    # A raw independent session bypasses process-local admission, modelling
    # another process rather than another backend in this process.
    with psycopg.connect(pg.url, autocommit=True) as remote:
        remote.execute("SELECT pg_advisory_lock(hashtext('msx:dispatch'))")
        started = monotonic()
        response = portal.post(f"/api/plans/{plan.plan_id}/execute", json={})
        assert monotonic() - started < 5  # within the request's own time
        assert response.status_code == 503, response.text
        assert "retry" in response.json()["detail"].lower()
        assert response.headers["Retry-After"] == BUSY_RETRY_AFTER
    # Timeout did not strand either local admission or the reentrant context.
    assert portal.post(f"/api/plans/{plan.plan_id}/execute", json={}).status_code == 200


@pytest.mark.parametrize("source", ["route", "identity"])
def test_pool_timeout_is_retryable_in_route_and_identity_middleware(
    pg, tmp_path, monkeypatch, source
):
    store = TenantStore(data_dir=tmp_path, backend=pg)
    plan = _plan(store, human=True)
    portal = TestClient(create_app(store), raise_server_exceptions=False)

    def exhausted(*args, **kwargs):
        raise PoolTimeout("private database details must not escape")

    if source == "route":
        monkeypatch.setattr(pg.plans, "get", exhausted)
    else:
        monkeypatch.setattr(pg, "remember_person", exhausted)
    response = portal.post(f"/api/plans/{plan.plan_id}/execute", json={})
    assert response.status_code == 503, response.text
    assert "retry" in response.json()["detail"].lower()
    assert response.headers["Retry-After"] == BUSY_RETRY_AFTER
    assert "private database" not in response.text
    assert portal.get("/api/health").status_code == 200


def test_the_pool_holds_a_connection_for_every_request_thread_and_two_fit_neon(pg):
    async def request_threads():
        return anyio.to_thread.current_default_thread_limiter().total_tokens

    assert pg.pool.max_size >= anyio.run(request_threads)
    # Web and worker each hold a pool; Neon's smallest compute allows 100, 7 reserved.
    assert 2 * pg.pool.max_size <= 100 - 7


def test_a_requests_database_waits_share_its_deadline(pg):
    with psycopg.connect(pg.url, autocommit=True) as remote:
        remote.execute("SELECT pg_advisory_lock(hashtext('msx:dispatch'))")
        remote.execute("SELECT pg_advisory_lock(hashtext('msx:execution'))")
        started = monotonic()
        with deadline(0.5, "a short test deadline"):
            for name in ("dispatch", "execution"):
                with pytest.raises(psycopg.errors.LockNotAvailable):
                    with pg.locks.mutex(name):
                        pytest.fail("must not enter a held mutex")
        # Two waits, one deadline: the second gets only what the first left.
        assert monotonic() - started < 0.9


def test_a_database_wait_takes_the_callers_deadline_not_a_budget_of_its_own(pg):
    with psycopg.connect(pg.url, autocommit=True) as remote:
        remote.execute("SELECT pg_advisory_lock(hashtext('msx:dispatch'))")
        started = monotonic()
        with deadline(0.3, "a short test deadline"):
            with pytest.raises(psycopg.errors.LockNotAvailable):
                with pg.locks.mutex("dispatch"):
                    pytest.fail("must not enter a held mutex")
        assert monotonic() - started < 2


def test_outside_any_deadline_each_database_wait_gets_the_per_call_bound(pg):
    # A worker's or a plan's wait, which no request bounds, gets what any msx call
    # without a caller's deadline gets: the edge's 60 s, for that one wait.
    with pg.locks.mutex("dispatch"):
        held = pg_module._HELD.get()[pg.url].connection
        assert limit_ms(held) == pytest.approx(EDGE_REQUEST_TIMEOUT_S * 1000, abs=1000)
    # A row lock outside any mutex waits the same bound.
    with pg.pool.connection() as conn:
        assert limit_ms(conn) == EDGE_REQUEST_TIMEOUT_S * 1000


def test_a_nested_release_keeps_the_outer_mutexs_time_limit(pg):
    with deadline(5, "a test deadline"):
        with pg.locks.mutex("dispatch"):
            held = pg_module._HELD.get()[pg.url].connection
            with pg.locks.mutex("execution"):
                pass
            # Still under dispatch: its statements keep the request's deadline.
            assert limit_ms(held) <= 5000
    assert limit_ms(held) == EDGE_REQUEST_TIMEOUT_S * 1000  # restored at the outermost


def test_a_send_that_spent_the_requests_time_still_records_what_answered(pg, tmp_path):
    # The send ends past the request's deadline while the only connection is busy:
    # the answer is still recorded, not left "sending" for a resend once its claim
    # lapses.
    pg.pool.resize(1, 1)
    holding = Event()

    def hold_the_only_connection():
        with pg.pool.connection():
            holding.set()
            Event().wait(0.5)

    def on_the_wire(_request: httpx.Request) -> httpx.Response:
        Thread(target=hold_the_only_connection).start()
        assert holding.wait(2)
        Event().wait(0.3)  # past the request's 0.2 s
        return httpx.Response(202)

    config = NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/x")
    notifier = Notifier(tmp_path, config, backend=pg, transport=httpx.MockTransport(on_the_wire))
    with deadline(0.2, "a short test deadline"):
        (entry,) = notifier.notify(["Device failed: X"])
    assert entry.status == "delivered"
    assert [stored.status for stored in notifier.outbox()] == ["delivered"]
