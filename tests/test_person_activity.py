"""Person metadata writes are bounded even under polling and asset bursts."""

import asyncio
import re
import threading
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from fastapi.testclient import TestClient
from psycopg_pool import PoolTimeout

from msx_agent.identity import person_id
from msx_agent.portal.app import create_app
from msx_agent.portal.auth import resolve_actor
from msx_agent.portal.store import PortalStore


@pytest.fixture
def activity_portal(tmp_path, monkeypatch):
    monkeypatch.setenv("MSX_AUTH_PROVIDER", "proxy")
    store = PortalStore(data_dir=tmp_path)
    writes = []
    remember = store.backend.remember_person

    def record(*args):
        remember(*args)
        writes.append(args)

    monkeypatch.setattr(store.backend, "remember_person", record)
    return TestClient(create_app(store)), store, writes


def headers(email="person@checks.invalid"):
    return {"x-forwarded-email": email, "x-forwarded-preferred-username": "Test Person"}


def test_polling_and_assets_share_five_minute_activity_window(activity_portal, monkeypatch):
    portal, _, writes = activity_portal
    clock = [1000.0]
    monkeypatch.setattr("msx_agent.portal.app.monotonic", lambda: clock[0], raising=False)
    index = portal.get("/", headers=headers())
    assert index.status_code == 200
    match = re.search(r'"(/assets/[^\"]+\.js)"', index.text)
    assert match is not None
    asset = match.group(1)
    for path in [asset, "/api/me", "/api/status", "/api/me", "/api/health"]:
        assert portal.get(path, headers=headers()).status_code == 200
    assert writes == [
        (str(person_id("person@checks.invalid")), "person@checks.invalid", "Test Person")
    ]
    clock[0] += 299.999
    assert portal.get("/api/me", headers=headers()).status_code == 200
    assert len(writes) == 1
    clock[0] += 0.001
    assert portal.get("/api/me", headers=headers()).status_code == 200
    assert len(writes) == 2


def test_activity_window_is_keyed_by_person(activity_portal):
    portal, _, writes = activity_portal
    for email in ["first@checks.invalid", "second@checks.invalid", " FIRST@checks.invalid "]:
        response = portal.get("/api/me", headers=headers(email))
        assert response.status_code == 200
        assert response.json()["id"] == str(person_id(email))
    assert [write[0] for write in writes] == [
        str(person_id("first@checks.invalid")),
        str(person_id("second@checks.invalid")),
    ]


def test_health_and_refused_requests_do_not_record_activity(activity_portal):
    portal, _, writes = activity_portal
    assert portal.get("/api/health", headers=headers()).status_code == 200
    assert portal.get("/api/me").status_code == 401
    assert (
        portal.post(
            "/api/reset", headers=headers() | {"origin": "https://other.invalid"}, json={}
        ).status_code
        == 403
    )
    assert writes == []


def test_failed_activity_write_is_not_cached(activity_portal, monkeypatch):
    portal, store, writes = activity_portal
    record = store.backend.remember_person
    attempts = []

    def fail_once(*args):
        attempts.append(args)
        if len(attempts) == 1:
            raise PoolTimeout("busy")
        record(*args)

    monkeypatch.setattr(store.backend, "remember_person", fail_once)
    assert portal.get("/api/me", headers=headers()).status_code == 503
    assert portal.get("/api/me", headers=headers()).status_code == 200
    assert portal.get("/api/me", headers=headers()).status_code == 200
    assert len(attempts) == 2
    assert len(writes) == 1


def test_concurrent_requests_record_person_once(activity_portal, monkeypatch):
    portal, store, writes = activity_portal
    entered = threading.Event()
    release = threading.Event()
    record = store.backend.remember_person

    def blocked(*args):
        entered.set()
        assert release.wait(timeout=5)
        record(*args)

    monkeypatch.setattr(store.backend, "remember_person", blocked)

    async def burst():
        all_entered = asyncio.Event()
        arrivals = 0

        def observed_actor(request):
            nonlocal arrivals
            arrivals += 1
            if arrivals == 20:
                all_entered.set()
            return resolve_actor(request)

        monkeypatch.setattr("msx_agent.portal.app.resolve_actor", observed_actor)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=portal.app), base_url="http://testserver"
        ) as client:
            first = asyncio.create_task(client.get("/api/me", headers=headers()))
            others = []
            try:
                assert await asyncio.to_thread(entered.wait, 5)
                others = [
                    asyncio.create_task(client.get("/api/me", headers=headers())) for _ in range(19)
                ]
                # All requests reach the middleware before releasing the first DB write.
                await asyncio.wait_for(all_entered.wait(), timeout=5)
                assert (await client.get("/api/health")).status_code == 200
            finally:
                release.set()
            responses = await asyncio.gather(first, *others)
            assert all(response.status_code == 200 for response in responses)

    asyncio.run(burst())
    assert len(writes) == 1


def test_different_people_do_not_wait_for_each_others_activity_write(activity_portal, monkeypatch):
    portal, store, _ = activity_portal
    first_person = str(person_id("first@checks.invalid"))
    entered = threading.Event()
    release = threading.Event()
    calls = []

    def block_first(person, email, name):
        calls.append((person, email, name))
        if person == first_person:
            entered.set()
            assert release.wait(timeout=5)

    monkeypatch.setattr(store.backend, "remember_person", block_first)

    async def independent_requests():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=portal.app), base_url="http://testserver"
        ) as client:
            first = asyncio.create_task(
                client.get("/api/me", headers=headers("first@checks.invalid"))
            )
            try:
                assert await asyncio.to_thread(entered.wait, 5)
                second = await asyncio.wait_for(
                    client.get("/api/me", headers=headers("second@checks.invalid")),
                    timeout=1,
                )
                assert second.status_code == 200
            finally:
                release.set()
            assert (await first).status_code == 200

    asyncio.run(independent_requests())
    assert {call[0] for call in calls} == {
        first_person,
        str(person_id("second@checks.invalid")),
    }


def test_concurrent_requests_from_different_event_loops_coalesce(activity_portal):
    portal, _, writes = activity_portal
    start = threading.Barrier(10)

    def request():
        start.wait(timeout=5)
        return portal.get("/api/me", headers=headers())

    with ThreadPoolExecutor(max_workers=10) as pool:
        responses = list(pool.map(lambda _: request(), range(10)))
    assert all(response.status_code == 200 for response in responses)
    assert len(writes) == 1


def test_activity_cache_is_bounded(activity_portal, monkeypatch):
    portal, _, writes = activity_portal
    monkeypatch.setattr("msx_agent.portal.app._PERSON_ACTIVITY_CACHE_SIZE", 2, raising=False)
    for email in [
        "first@checks.invalid",
        "second@checks.invalid",
        "third@checks.invalid",
        "second@checks.invalid",
    ]:
        assert portal.get("/api/me", headers=headers(email)).status_code == 200
    assert len(writes) == 3
    assert portal.get("/api/me", headers=headers("first@checks.invalid")).status_code == 200
    assert len(writes) == 4


def test_new_app_does_not_inherit_another_stores_activity_cache(activity_portal):
    portal, store, writes = activity_portal
    assert portal.get("/api/me", headers=headers()).status_code == 200
    other = TestClient(create_app(store))
    assert other.get("/api/me", headers=headers()).status_code == 200
    assert len(writes) == 2
