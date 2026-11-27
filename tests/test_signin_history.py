"""The sign-in log kept a day at a time, and briefs that read it (fleet.signin_history).

Reported 2026-10-27: the fleet brief always timed out on the Graph call for 23 days of
history; msx should read the previous day's sign-ins each night and keep them, so a
brief stops pulling history from Microsoft live.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, date, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from live_harness import make_live
from test_fleet import _P2, _SIGNINS, _SKUS, _collection, _empty_tenant, _live

from msx_agent import worker
from msx_agent.fleet import inventory, signin_history
from msx_agent.fleet.posture import KeptDay, SignIn, build_posture_brief
from msx_agent.graph import live as live_graph
from msx_agent.hosting import IDLE_CEILING
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore

NOW = datetime(2026, 10, 27, 15, tzinfo=UTC)


def _blocked(signin_id: str, at: str, upn: str) -> dict[str, Any]:
    return {
        "id": signin_id,
        "createdDateTime": at,
        "userPrincipalName": upn,
        "conditionalAccessStatus": "failure",
        "status": {"errorCode": 53003, "failureReason": "Blocked"},
        "appliedConditionalAccessPolicies": [
            {"displayName": "Block legacy auth", "result": "failure"}
        ],
    }


def _kept(day: date, *signins: dict[str, Any]) -> KeptDay:
    return KeptDay(
        day=day,
        url=f"https://graph.microsoft.com/beta/auditLogs/signIns?kept={day.isoformat()}",
        read_at=datetime(day.year, day.month, day.day, tzinfo=UTC) + timedelta(days=1, hours=1),
        read_by="Rae Reader",
        pages=1,
        rows=len(signins),
        seconds=4.2,
        signins=[SignIn.model_validate(signin) for signin in signins],
    )


def _filters(requests: list[str]) -> list[tuple[str, str]]:
    """Each sign-in request's (from, to), as the filter wrote them."""
    ranges = []
    for url in requests:
        where = parse_qs(urlsplit(url).query)["$filter"][0]
        ranges.append((where.split(" ge ")[1].split(" ")[0], where.split(" lt ")[1].rstrip(")")))
    return ranges


def _tenant_with_signins(answer) -> tuple[Any, list[str]]:
    seen: list[str] = []

    def signins(request: httpx.Request) -> dict[str, Any]:
        seen.append(str(request.url))
        return answer(request)

    tenant = _empty_tenant()
    tenant[_SKUS] = _collection(_P2)
    tenant[_SIGNINS] = signins
    return _live(tenant), seen


# -- a brief over kept days --------------------------------------------------


def test_with_every_day_kept_a_brief_reads_only_today_from_microsoft() -> None:
    client, seen = _tenant_with_signins(lambda _request: _collection())
    days = {NOW.date() - timedelta(days=back): back for back in range(1, 31)}
    oldest = NOW.date() - timedelta(days=30)
    kept = {day: _kept(day) for day in days}
    # The oldest day began before the brief's 30 days: only its part inside counts.
    kept[oldest] = _kept(
        oldest,
        _blocked("before", f"{oldest.isoformat()}T09:00:00Z", "early@fleet.example"),
        _blocked("inside", f"{oldest.isoformat()}T16:30:00.1234567Z", "late@fleet.example"),
    )
    kept[date(2026, 10, 20)] = _kept(
        date(2026, 10, 20), _blocked("s-20", "2026-10-20T08:00:00Z", "user9@fleet.example")
    )

    brief = build_posture_brief(client, now=NOW, kept=kept)

    assert _filters(seen) == [("2026-10-27T00:00:00.000Z", "2026-10-27T15:00:00.000Z")]
    [access] = [f for f in brief.findings if f.area == "access"]
    assert "late@fleet.example" in access.detail and "user9@fleet.example" in access.detail
    assert "early@fleet.example" not in access.detail
    assert "Searched the last 30 days of sign-ins, all that Microsoft Entra ID P2 keeps." in (
        access.detail
    )
    claims = [receipt.claim for receipt in access.receipts]
    assert "as msx's nightly read kept it at 2026-10-21 01:00 UTC" in claims[0]
    assert brief.signin_search[0].kept_at is None  # today, read now
    assert all(read.kept_at is not None for read in brief.signin_search[1:])
    assert len(brief.signin_search) == 31


def test_days_not_kept_yet_are_read_live_a_day_at_a_time() -> None:
    """While the nightly read is still catching up, the brief reads the days it hasn't
    kept, each alone: on the pilot tenant (2026-10-27) a 2.9-day read ran out of the 100 s
    bound, while one-day reads mostly answered."""
    client, seen = _tenant_with_signins(lambda _request: _collection())
    kept = {
        NOW.date() - timedelta(days=back): _kept(NOW.date() - timedelta(days=back))
        for back in (1, 2, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25)
    }

    brief = build_posture_brief(client, now=NOW, kept=kept)

    days = [f"2026-10-{day:02d}T00:00:00.000Z" for day in range(16, 26)]
    assert _filters(seen) == [
        ("2026-10-27T00:00:00.000Z", "2026-10-27T15:00:00.000Z"),
        # 2026-10-16 to 2026-10-24: nine days, nine reads.
        *reversed(list(zip(days, days[1:], strict=False))),
        # The oldest days, down to where the 30 days begin.
        ("2026-10-01T00:00:00.000Z", "2026-10-02T00:00:00.000Z"),
        ("2026-09-30T00:00:00.000Z", "2026-10-01T00:00:00.000Z"),
        ("2026-09-29T00:00:00.000Z", "2026-09-30T00:00:00.000Z"),
        ("2026-09-28T00:00:00.000Z", "2026-09-29T00:00:00.000Z"),
        ("2026-09-27T15:00:00.000Z", "2026-09-28T00:00:00.000Z"),
    ]
    assert [read.kept_at is not None for read in brief.signin_search].count(True) == 16


def test_a_kept_brief_says_which_days_microsoft_did_not_answer() -> None:
    def answer(_request: httpx.Request) -> dict[str, Any]:
        raise live_graph._DeadlinePassed

    client, _ = _tenant_with_signins(answer)
    kept = {
        NOW.date() - timedelta(days=back): _kept(NOW.date() - timedelta(days=back))
        for back in range(1, 31)
    }

    brief = build_posture_brief(client, now=NOW, kept=kept)

    [gap] = [f for f in brief.findings if f.area == "access"]
    # Today so far didn't answer: a part day, counted whole.
    assert "1 of the last 30 days" in gap.detail


# -- the nightly read --------------------------------------------------------


@pytest.fixture
def reading(live_env, tmp_path):
    """A deployment on the fake tenant whose sign-in log ADMIN keeps nightly."""
    live = make_live(tmp_path)
    connection = live.connect()
    signin_history.keep(
        live.store.backend, connection.tenant_id, str(connection.person_id), "Admin", NOW
    )
    return live, connection.tenant_id


def _signin_reads(live) -> list[str]:
    """The sign-in log requests the fake tenant answered, $batch or not."""
    urls = []
    for request in live.graph.requests:
        if request.url.path.endswith("/$batch"):
            urls.extend(
                f"https://graph.microsoft.com/beta{item['url']}"
                for item in json.loads(request.content)["requests"]
                if "auditLogs/signIns" in item["url"]
            )
        elif "auditLogs/signIns" in request.url.path:
            urls.append(str(request.url))
    return urls


def test_the_first_pass_keeps_every_settled_day_newest_first(reading) -> None:
    live, tenant = reading

    read = signin_history.sync(live.store, clock=lambda: NOW)

    # Yesterday ends tonight's day later: until then a brief reads it from Microsoft.
    assert read == 29
    ranges = _filters(_signin_reads(live))
    assert ranges[0] == ("2026-10-25T00:00:00.000Z", "2026-10-26T00:00:00.000Z")
    assert ranges[-1] == ("2026-09-27T00:00:00.000Z", "2026-09-28T00:00:00.000Z")
    entries = signin_history.days(live.store.backend, tenant)
    assert sorted(entries) == signin_history.wanted_days(NOW, 30)[1:][::-1]
    newest = entries[date(2026, 10, 25)].kept
    assert newest is not None and newest.read_by == "Admin"
    assert [signin.conditionalAccessStatus for signin in newest.signins] == ["failure"]
    assert signin_history.reader(live.store.backend, tenant).window_days == 30
    status = signin_history.status(live.store.backend, tenant, NOW)
    assert (status["kept_days"], status["keepable_days"]) == (29, 29)

    # Nothing is due again until yesterday has settled.
    before = len(live.graph.requests)
    assert signin_history.sync(live.store, clock=lambda: NOW + timedelta(hours=1)) == 0
    assert len(live.graph.requests) == before
    assert signin_history.next_due(live.store.backend, NOW) == datetime(2026, 10, 28, tzinfo=UTC)


def test_each_night_keeps_the_day_that_settled_and_lets_the_oldest_go(reading) -> None:
    live, tenant = reading
    signin_history.sync(live.store, clock=lambda: NOW)
    night = datetime(2026, 10, 28, 0, 5, tzinfo=UTC)
    live.graph.requests.clear()

    assert signin_history.sync(live.store, clock=lambda: night) == 1

    assert _filters(_signin_reads(live)) == [
        ("2026-10-26T00:00:00.000Z", "2026-10-27T00:00:00.000Z")
    ]
    entries = signin_history.days(live.store.backend, tenant)
    # A day older than the tenant keeps is let go.
    assert date(2026, 9, 27) not in entries and len(entries) == 29


def test_a_day_microsoft_does_not_answer_is_tried_again_an_hour_later(reading, monkeypatch) -> None:
    live, tenant = reading
    real = signin_history.read_signins
    slow = {"answering": False}

    def slow_on_the_25th(client, start, end, seen=None):
        read = real(client, start, end, seen)
        if start.date() == date(2026, 10, 25) and not slow["answering"]:
            read.unanswered = "Microsoft hadn't finished answering within 100 s"
        return read

    monkeypatch.setattr(signin_history, "read_signins", slow_on_the_25th)
    signin_history.sync(live.store, clock=lambda: NOW)

    entry = signin_history.days(live.store.backend, tenant)[date(2026, 10, 25)]
    assert entry.kept is None and entry.retry_at == NOW + signin_history.RETRY_AFTER
    status = signin_history.status(live.store.backend, tenant, NOW)
    assert status["kept_days"] == 28
    assert status["failing"] == [
        {
            "day": "2026-10-25",
            "error": "Microsoft hadn't finished answering within 100 s",
            "retry_at": (NOW + signin_history.RETRY_AFTER).isoformat(),
        }
    ]
    # A brief reads that day from Microsoft meanwhile.
    assert date(2026, 10, 25) not in signin_history.kept(live.store.backend, tenant)
    # Not before its retry; then kept.
    assert signin_history.sync(live.store, clock=lambda: NOW + timedelta(minutes=30)) == 0
    slow["answering"] = True
    later = NOW + signin_history.RETRY_AFTER
    assert signin_history.sync(live.store, clock=lambda: later) == 1
    entry = signin_history.days(live.store.backend, tenant)[date(2026, 10, 25)]
    assert entry.kept is not None
    assert signin_history.status(live.store.backend, tenant, later)["failing"] == []


def test_a_first_pass_that_fails_waits_its_hour_rather_than_spinning(reading, monkeypatch) -> None:
    """Cold read: a first pass that failed before learning the tenant's
    retention was due again at once, so the loop asked Graph every 10 s."""
    live, tenant = reading

    def no_answer(_client):
        raise TimeoutError("Microsoft didn't answer")

    monkeypatch.setattr(signin_history, "signin_retention", no_answer)
    assert signin_history.sync(live.store, clock=lambda: NOW) == 0

    current = signin_history.reader(live.store.backend, tenant)
    assert current.error == "Microsoft didn't answer" and current.window_days is None
    assert signin_history.next_due(live.store.backend, NOW) == NOW + signin_history.RETRY_AFTER
    before = len(live.graph.requests)
    assert signin_history.sync(live.store, clock=lambda: NOW + timedelta(seconds=10)) == 0
    assert len(live.graph.requests) == before


def test_the_loop_sleeps_until_the_next_pass_is_due_at_most_its_ceiling(
    reading, monkeypatch
) -> None:
    live, _ = reading
    from msx_agent.m365 import runtime

    monkeypatch.setattr(runtime, "install_m365", lambda store: store.m365)
    monkeypatch.setattr(live.store.backend, "close", lambda: None)
    monkeypatch.setattr(signin_history, "signin_retention", _raises(TimeoutError("no answer")))

    class OnePass:
        def __init__(self) -> None:
            self.waits: list[float] = []

        def is_set(self) -> bool:
            return bool(self.waits)

        def wait(self, seconds: float) -> None:
            self.waits.append(seconds)

    stop = OnePass()
    signin_history.run(lambda: live.store, stop)  # type: ignore[arg-type]

    # The failed pass is due again in an hour: the loop sleeps its ceiling, not 10 s.
    assert stop.waits == [IDLE_CEILING]


def _raises(error: Exception):
    def raise_it(*_args, **_kwargs):
        raise error

    return raise_it


def test_a_person_whose_role_cannot_read_the_log_pauses_it_rather_than_retrying(
    reading, monkeypatch
) -> None:
    """Microsoft's 403 is about the person, not the day: every day would be refused."""
    live, tenant = reading
    tried: list[datetime] = []

    def refused(_client, start, _end, _seen=None):
        tried.append(start)
        raise live_graph.GraphRequestError(
            "GET", "/beta/auditLogs/signIns", 403, "Authorization_RequestDenied"
        )

    monkeypatch.setattr(signin_history, "read_signins", refused)

    assert signin_history.sync(live.store, clock=lambda: NOW) == 0

    assert len(tried) == 1  # not the other 28 days
    paused = signin_history.reader(live.store.backend, tenant).paused
    assert paused and paused.startswith("Microsoft refused the nightly read as Admin")
    assert signin_history.days(live.store.backend, tenant) == {}


def test_a_refused_retention_read_pauses_too(reading, monkeypatch) -> None:
    live, tenant = reading
    monkeypatch.setattr(
        signin_history,
        "signin_retention",
        _raises(live_graph.GraphRequestError("GET", "/v1.0/subscribedSkus", 403, "Forbidden")),
    )
    signin_history.sync(live.store, clock=lambda: NOW)
    assert signin_history.reader(live.store.backend, tenant).paused


def test_the_read_pauses_when_its_person_loses_the_operator_role(live_env, tmp_path) -> None:
    live = make_live(tmp_path)
    viewer = live.connect("viewer@ops.example", roles=["MSX.Viewer"])
    signin_history.keep(
        live.store.backend, viewer.tenant_id, str(viewer.person_id), "Vee Viewer", NOW
    )

    assert signin_history.sync(live.store, clock=lambda: NOW) == 0

    assert _signin_reads(live) == []
    paused = signin_history.reader(live.store.backend, viewer.tenant_id).paused
    assert paused == "Vee Viewer no longer has msx's Operator role, which the nightly read needs."


def test_a_read_stopped_mid_pass_keeps_nothing_more(reading, monkeypatch) -> None:
    live, tenant = reading
    real = signin_history.read_signins
    calls: list[datetime] = []

    def stop_after_the_first_day(client, start, end, seen=None):
        calls.append(start)
        if len(calls) == 1:
            signin_history.stop(live.store.backend, tenant)
        return real(client, start, end, seen)

    monkeypatch.setattr(signin_history, "read_signins", stop_after_the_first_day)

    assert signin_history.sync(live.store, clock=lambda: NOW) == 0

    assert len(calls) == 1
    assert signin_history.reader(live.store.backend, tenant) is None
    assert signin_history.days(live.store.backend, tenant) == {}


def test_the_read_pauses_when_its_person_is_no_longer_signed_in(reading) -> None:
    live, tenant = reading
    signin_history.keep(
        live.store.backend, tenant, "00000000-0000-4000-8000-000000000001", "Gone Person", NOW
    )

    assert signin_history.sync(live.store, clock=lambda: NOW) == 0

    assert _signin_reads(live) == []
    paused = signin_history.reader(live.store.backend, tenant).paused
    assert paused and "Gone Person is no longer signed in to Microsoft" in paused
    assert signin_history.next_due(live.store.backend, NOW) is None


def test_no_tenant_no_read(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    signin_history.keep(store.backend, "tenant-a", "person", "Someone", NOW)
    assert signin_history.sync(store, clock=lambda: NOW) == 0


def test_stop_twice_or_after_a_pass_let_a_day_go_still_stops(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    signin_history.keep(store.backend, "tenant-a", "person", "Someone", NOW)
    signin_history.stop(store.backend, "tenant-a")
    signin_history.stop(store.backend, "tenant-a")
    assert signin_history.reader(store.backend, "tenant-a") is None


def test_the_worker_runs_the_read_in_its_own_loop_and_pool(monkeypatch) -> None:
    started: list[tuple[str, object]] = []

    def loop(store_factory, stop):
        started.append((threading.current_thread().name, store_factory))
        stop.set()

    monkeypatch.setattr(signin_history, "run", loop)
    monkeypatch.setattr(inventory, "run", loop)
    stop = threading.Event()
    stop.set()  # the main loop ends at once
    worker.run(stop=stop, read_in_background=True)
    for thread in threading.enumerate():
        if thread.name in ("msx-signin-history", "msx-inventory"):
            thread.join(timeout=5)
    assert sorted(started) == [
        ("msx-inventory", inventory.own_store),
        ("msx-signin-history", signin_history.own_store),
    ]


def test_the_loops_pool_is_its_own(pg_backend_factory, monkeypatch) -> None:
    """Cold read: both loops took pg_backend's one cached pool, and each
    closed it after its pass, under the other's work."""
    from msx_agent.persistence.pg import pg_backend

    url = pg_backend_factory("signin-history-pool").url
    monkeypatch.setenv("DATABASE_URL", url)
    shared = pg_backend(url)
    own = signin_history.own_store()
    assert own.backend is not shared
    assert own.backend.pool.max_size == signin_history.POOL_SIZE

    own.backend.close()  # the end of a sign-in history pass

    assert shared.docs.list(signin_history.SIGNIN_HISTORY) == []  # the main loop's pool
    shared.close()


# -- the page's API ----------------------------------------------------------


def test_a_person_keeps_the_log_from_the_fleet_page_and_stops_it(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    portal = TestClient(create_app(store))

    assert portal.get("/api/fleet/signin-history").json()["keeping"] is False
    kept = portal.put("/api/fleet/signin-history", json={"keep": True})
    assert kept.status_code == 200, kept.text
    assert kept.json()["keeping"] is True
    assert kept.json()["reader"]["name"]
    # Never read yet: the worker's loop wakes within its idle ceiling to read it.
    since = datetime.fromisoformat(kept.json()["reader"]["since"])
    assert datetime.fromisoformat(kept.json()["next_read_at"]) == since + timedelta(
        seconds=IDLE_CEILING
    )

    stopped = portal.put("/api/fleet/signin-history", json={"keep": False})
    assert stopped.json()["keeping"] is False


def test_a_brief_run_uses_the_kept_days(tmp_path) -> None:
    from fake_entra import TENANT
    from portal_jobs import fleet_result

    store = PortalStore(data_dir=tmp_path / "portal")
    portal = TestClient(create_app(store))
    yesterday = datetime.now(UTC).date() - timedelta(days=1)
    entry = signin_history.HistoryDay(
        tenant=TENANT,
        day=yesterday,
        kept=_kept(yesterday, _blocked("k-1", f"{yesterday}T08:00:00Z", "kept@fleet.example")),
    )
    store.backend.docs.put(
        signin_history.SIGNIN_HISTORY,
        f"{TENANT}.{yesterday.isoformat()}",
        entry.model_dump(mode="json"),
    )

    brief = fleet_result(portal, portal.post("/api/fleet/runs", json={}))

    assert "kept@fleet.example" in str(brief["findings"])
    assert any(read["kept_at"] for read in brief["signin_search"])


def test_viewers_cannot_turn_the_nightly_read_on(live_env, tmp_path) -> None:
    live = make_live(tmp_path)
    viewer = live.signed_in(roles=["MSX.Viewer"])
    assert viewer.put("/api/fleet/signin-history", json={"keep": True}).status_code == 403
    operator = live.signed_in("operator@ops.example", roles=["MSX.Operator"])
    answer = operator.put("/api/fleet/signin-history", json={"keep": True})
    assert answer.status_code == 200, answer.text
    assert answer.json()["reader"]["name"]


def test_without_a_microsoft_sign_in_the_route_refuses(live_env, tmp_path) -> None:
    live = make_live(tmp_path)
    answer = live.browser().get("/api/fleet/signin-history")
    assert answer.status_code == 409
