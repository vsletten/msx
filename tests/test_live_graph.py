"""LiveGraphClient against the fake-Graph harness: paging, errors, retries, the
write gate and transcript parity, with no tenant and no socket."""

from __future__ import annotations

import gzip
import json
import logging
import time
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from urllib.parse import unquote

import httpcore
import httpx
import pytest
from fake_graph import TOKENS, FakeGraph, token_provider
from fake_tenant.client import DATA_DIR, FakeTenantClient
from live_harness import make_live

from msx_agent import sources
from msx_agent.chassis.diagnosis import diagnose_blocked_user
from msx_agent.chassis.leaver import assure_leaver
from msx_agent.graph.live import (
    EDGE_REQUEST_TIMEOUT_S,
    GraphDeadlineExceeded,
    GraphRequestError,
    GraphWriteNotApplied,
    GraphWriteOutcomeUnknown,
    LiveGraphClient,
    LiveGraphRouteError,
    LiveWritesDisabled,
    current_deadline,
    deadline,
    deadline_transport,
)
from msx_agent.graph.port import GraphPort, GraphRouteError
from msx_agent.plan.execution import ExecutionFailureKind, ExecutionStatus, PlanExecutionCoordinator
from msx_agent.playbooks import vra_expedite

USER1 = "user1@contoso.example"
DEVICES = f"{sources.GRAPH}/v1.0/deviceManagement/managedDevices"
SIGNINS = f"{sources.GRAPH}/v1.0/auditLogs/signIns?$filter=userPrincipalName eq '{USER1}'"
GROUPS = f"{sources.GRAPH}/v1.0/groups"
CVE = "CVE-2026-0001"


@pytest.fixture
def backend(tmp_path) -> FakeTenantClient:
    return FakeTenantClient(DATA_DIR, tmp_path / "tenant_state.json")


@pytest.fixture
def fake(backend) -> FakeGraph:
    return FakeGraph(backend)


class Sleeps(list[float]):
    def __call__(self, seconds: float) -> None:
        self.append(seconds)


def _live(fake: FakeGraph, *, transport=None, **kwargs) -> LiveGraphClient:
    kwargs.setdefault("sleep", Sleeps())
    return LiveGraphClient(token_provider, transport=transport or fake.transport(), **kwargs)


def _rewrite_next_link(fake: FakeGraph, new_link) -> httpx.MockTransport:
    """Serve fixture pages, but replace each page's nextLink (tampering tests)."""

    def handle(request: httpx.Request) -> httpx.Response:
        response = fake.handle(request)
        body = json.loads(response.content)
        if "@odata.nextLink" in body:
            body["@odata.nextLink"] = new_link(body["@odata.nextLink"])
        return httpx.Response(response.status_code, json=body)

    return httpx.MockTransport(handle)


# -- contract and parity ---------------------------------------------------


def test_live_client_satisfies_graph_port(fake) -> None:
    assert isinstance(_live(fake), GraphPort)


def test_diagnosis_parity_with_fixture_client(tmp_path) -> None:
    direct = FakeTenantClient(DATA_DIR, tmp_path / "direct.json")
    served = FakeTenantClient(DATA_DIR, tmp_path / "served.json")
    live = _live(FakeGraph(served, page_size=1))

    # One instant for both: the sign-in query names it to the millisecond.
    now = datetime.now(UTC)
    expected = diagnose_blocked_user(direct, USER1, now=now)
    actual = diagnose_blocked_user(live, USER1, now=now)

    assert actual.model_dump(exclude={"generated_at"}) == expected.model_dump(
        exclude={"generated_at"}
    )
    # One transcript entry per logical call, with the caller's URL, as the fixture client records.
    assert [c.model_dump() for c in live.transcript] == [c.model_dump() for c in direct.transcript]
    assert live.write_calls == []


def test_gzipped_answers_are_decoded_once(fake, backend) -> None:
    # Graph gzips its answers to httpx's default Accept-Encoding; production's
    # first live reads failed with DecodingError when the body was decoded twice.
    encodings: list[str | None] = []

    def handle(request: httpx.Request) -> httpx.Response:
        response = fake.handle(request)
        encodings.append(response.headers.get("Content-Encoding"))
        return response

    live = _live(fake, transport=httpx.MockTransport(handle), allow_writes=True)

    devices = live.get(DEVICES)["value"]
    created = live.post(GROUPS, _group_payload())

    assert encodings == ["gzip", "gzip"]
    assert [d["id"] for d in devices] == [
        d["id"] for d in backend.get(DEVICES, purpose="expected")["value"]
    ]
    assert created["displayName"] == "msx fake-graph probe"


def test_vra_lifecycle_writes_reach_the_fixture_tenant(fake, backend) -> None:
    live = _live(fake, allow_writes=True)
    plan = vra_expedite.build_plan(live, CVE, days_until_forced_reboot=1)
    vra_expedite.run_dry_run(live, plan)
    assert fake.requests and all(r.method == "GET" for r in fake.requests)

    plan.approve("alex")
    vra_expedite.execute(live, plan)
    checks = vra_expedite.verify(live, plan)

    assert all(c.passed for c in checks)
    # The fixture tenant received exactly the writes the live client recorded.
    sent = [(c.method, c.url, c.payload) for c in live.write_calls]
    assert sent == [(c.method, c.url, c.payload) for c in backend.write_calls]
    assert [m for m, _, _ in sent] == ["POST", "POST", "POST"]
    # Defender reads carried the Defender token; Graph reads the Graph token.
    for request in fake.requests:
        origin = f"{request.url.scheme}://{request.url.host}"
        assert request.headers["Authorization"] == f"Bearer {TOKENS[origin]}"
    assert {r.url.host for r in fake.requests} == {
        "graph.microsoft.com",
        "api.security.microsoft.com",
    }


def test_unknown_leaver_404_maps_to_graph_route_error(fake, backend, tmp_path) -> None:
    direct = FakeTenantClient(DATA_DIR, tmp_path / "direct.json")
    live = _live(fake)

    expected = assure_leaver(direct, "nobody@contoso.example")
    actual = assure_leaver(live, "nobody@contoso.example")

    assert actual.model_dump(exclude={"generated_at"}) == expected.model_dump(
        exclude={"generated_at"}
    )
    with pytest.raises(GraphRouteError) as excinfo:
        live.get(f"{sources.MDE_API}/api/machines/no-such-machine")
    assert isinstance(excinfo.value, LiveGraphRouteError)
    assert excinfo.value.code == "ResourceNotFound"


# -- the write gate ----------------------------------------------------------


def test_writes_are_refused_by_default_before_any_request(fake) -> None:
    live = _live(fake)
    assert live.allow_writes is False

    for call in (
        lambda: live.post(GROUPS, {"displayName": "x"}),
        lambda: live.patch(f"{sources.GRAPH}/v1.0/groups/g", {"displayName": "x"}),
        lambda: live.delete(f"{sources.GRAPH}/v1.0/groups/g"),
    ):
        with pytest.raises(LiveWritesDisabled, match="no request was sent"):
            call()

    assert fake.requests == []
    assert live.transcript == []
    assert issubclass(LiveWritesDisabled, GraphWriteNotApplied)
    assert not issubclass(LiveWritesDisabled, OSError)  # storage handlers catch OSError


def test_allow_writes_is_fixed_at_construction(fake) -> None:
    live = _live(fake)
    with pytest.raises(AttributeError):
        live.allow_writes = True  # type: ignore[misc]


def test_read_only_client_cannot_execute_an_approved_plan(fake, backend) -> None:
    live = _live(fake)
    plan = vra_expedite.build_plan(live, CVE, days_until_forced_reboot=1)
    vra_expedite.run_dry_run(live, plan)
    plan.approve("alex")

    with pytest.raises(LiveWritesDisabled):
        vra_expedite.execute(live, plan)

    assert backend.write_calls == []
    assert all(r.method == "GET" for r in fake.requests)


# -- origins, paging, redirects ---------------------------------------------------


def test_unrecognised_origin_is_refused_before_any_request(fake) -> None:
    live = _live(fake, allow_writes=True)
    for url in (
        "https://graph.microsoft.com.evil.example/v1.0/users",
        "https://graph.microsoft.com./v1.0/users",
        "http://graph.microsoft.com/v1.0/users",
        "https://user@graph.microsoft.com/v1.0/users",
        "https://graph.microsoft.com\\@evil.example/v1.0/users",
        "https://graph.microsoft.com:8443/v1.0/users",
        " https://graph.microsoft.com/v1.0/users",
    ):
        with pytest.raises(ValueError, match="allowed API origin"):
            live.get(url)
        with pytest.raises(ValueError, match="allowed API origin"):
            live.post(url, {})
    assert fake.requests == []


def test_paging_merges_every_page_and_records_one_call(backend) -> None:
    fake = FakeGraph(backend, page_size=1)
    live = _live(fake)

    merged = live.get(DEVICES, purpose="fleet")

    expected = backend.get(DEVICES)
    assert len(expected["value"]) > 1, "the fixture must span several pages"
    assert merged == expected
    assert len(fake.requests) == len(expected["value"])
    assert "$skiptoken=1" in str(fake.requests[1].url)
    assert [c.url for c in live.transcript] == [DEVICES]


def test_cross_origin_next_link_is_refused_without_sending_the_token(backend) -> None:
    fake = FakeGraph(backend, page_size=1)
    transport = _rewrite_next_link(
        fake, lambda link: link.replace("graph.microsoft.com", "attacker.example")
    )

    with pytest.raises(GraphRequestError) as excinfo:
        _live(fake, transport=transport).get(DEVICES)

    assert excinfo.value.code == "crossOriginNextLink"
    # The failure names where Microsoft pointed, by host alone.
    assert str(excinfo.value).endswith("(crossOriginNextLink) to attacker.example")
    assert [r.url.host for r in fake.requests] == ["graph.microsoft.com"]


def test_repeating_next_link_is_refused(backend) -> None:
    fake = FakeGraph(backend, page_size=1)
    transport = _rewrite_next_link(fake, lambda _link: DEVICES)

    with pytest.raises(GraphRequestError) as excinfo:
        _live(fake, transport=transport).get(DEVICES)

    assert excinfo.value.code == "repeatedNextLink"
    assert len(fake.requests) == 1


def _endless_pages(rows_per_page: int, pages: int | None = None, pause: float = 0.0):
    """A collection served page by page: ``pages`` pages, or without end."""

    def handle(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params.get("$skiptoken", "0"))
        time.sleep(pause)
        body: dict = {
            "value": [{"id": f"{page}-{n}"} for n in range(rows_per_page)],
        }
        if pages is None or page + 1 < pages:
            body["@odata.nextLink"] = f"{DEVICES}?$skiptoken={page + 1}"
        return httpx.Response(200, json=body)

    return httpx.MockTransport(handle)


def test_a_collection_of_any_size_is_read_whole(fake) -> None:
    # 600 pages of 50 rows: past the 500 pages and 20,000 rows msx used to stop at.
    live = _live(fake, transport=_endless_pages(50, pages=600))

    rows = live.get(DEVICES)["value"]

    assert len(rows) == 30_000
    assert rows[-1] == {"id": "599-49"}


def test_paging_past_the_deadline_names_the_deadline_and_how_far_it_got(fake) -> None:
    live = _live(fake, transport=_endless_pages(10, pause=0.05))

    with deadline(0.3, "the test's own limit"), pytest.raises(GraphDeadlineExceeded) as excinfo:
        live.get(DEVICES)

    message = str(excinfo.value)
    assert "past this request's deadline (0.3 s: the test's own limit)" in message
    assert "after " in message and " pages, " in message and " rows)" in message
    assert excinfo.value.code == "deadlineExceeded"


def test_pages_are_handed_over_as_they_land(fake) -> None:
    live = _live(fake, transport=_endless_pages(3, pages=4))

    sizes = [len(page["value"]) for page in live.pages(DEVICES, "fold")]

    assert sizes == [3, 3, 3, 3]
    assert [c.url for c in live.transcript] == [DEVICES]


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_response_bodies_are_size_capped(fake, backend, method) -> None:
    live = _live(fake, allow_writes=True, max_response_bytes=64)
    expected = GraphRequestError if method == "GET" else GraphWriteOutcomeUnknown

    with pytest.raises(expected) as excinfo:
        live.get(DEVICES) if method == "GET" else live.post(GROUPS, _group_payload())

    assert excinfo.value.code == "responseTooLarge"
    assert len(backend.write_calls) == int(method == "POST")  # a capped write still landed


def test_guest_upn_hash_reaches_the_wire_intact(fake, backend) -> None:
    # Guest UPNs always contain '#EXT#'; httpx would otherwise drop all of it,
    # and the query after it, as a URL fragment.
    guest = "guest_contoso.com#EXT#@contoso.example"
    url = f"{sources.GRAPH}/v1.0/users/{guest}?$select=id,displayName"
    live = _live(fake)

    with pytest.raises(GraphRouteError) as excinfo:
        live.get(url)

    assert fake.requests[0].url.raw_path == (
        b"/v1.0/users/guest_contoso.com%23EXT%23@contoso.example?$select=id,displayName"
    )
    assert [unquote(c.url) for c in backend.transcript] == [url]  # the tenant saw it all
    assert [c.url for c in live.transcript] == [url]  # the caller's spelling is recorded
    assert "{upn}" in str(excinfo.value) and "contoso" not in str(excinfo.value)


def test_redirects_are_not_followed(fake) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        fake.requests.append(request)
        return httpx.Response(302, headers={"Location": "https://attacker.example/steal"})

    with pytest.raises(GraphRequestError) as excinfo:
        _live(fake, transport=httpx.MockTransport(handle)).get(DEVICES)

    assert excinfo.value.status == 302
    assert len(fake.requests) == 1


# -- errors and retries -------------------------------------------------------


def test_429_honours_retry_after_then_succeeds(fake, backend) -> None:
    sleeps = Sleeps()
    fake.inject(429, retry_after="3")

    body = _live(fake, sleep=sleeps).get(DEVICES)

    assert body == backend.get(DEVICES)
    assert sleeps == [3.0]
    assert len(fake.requests) == 2


def test_503_without_retry_after_backs_off_exponentially(fake) -> None:
    sleeps = Sleeps()
    fake.inject(503, times=2)

    _live(fake, sleep=sleeps).get(DEVICES)

    assert sleeps == [1.0, 2.0]


def test_retry_after_http_date_is_honoured(fake) -> None:
    sleeps = Sleeps()
    when = datetime.now(UTC) + timedelta(seconds=5)
    fake.inject(429, retry_after=format_datetime(when, usegmt=True))

    _live(fake, sleep=sleeps).get(DEVICES)

    # The header has whole-second precision, so the wait is 4-5 s, not a 1 s backoff.
    assert len(sleeps) == 1 and 3.5 < sleeps[0] <= 5


@pytest.mark.parametrize("value", ["Infinity", "NaN", "-inf"])
def test_a_retry_after_that_isnt_a_number_of_seconds_is_ignored(fake, caplog, value) -> None:
    caplog.set_level(logging.INFO)
    sleeps = Sleeps()
    fake.inject(429, retry_after=value)

    _live(fake, sleep=sleeps).get(DEVICES)

    assert sleeps == [1.0]  # the first backoff, as with no Retry-After at all
    throttled = next(r for r in caplog.records if getattr(r, "graph_status", None) == 429)
    assert throttled.graph_retry_after_s is None


def test_retry_after_past_the_deadline_fails_at_once_and_says_why(fake) -> None:
    sleeps = Sleeps()
    fake.inject(429, retry_after="120")

    with deadline(10, "the test's own limit"), pytest.raises(GraphDeadlineExceeded) as excinfo:
        _live(fake, sleep=sleeps).get(DEVICES)

    assert excinfo.value.status == 429
    assert excinfo.value.retry_after == 120
    assert str(excinfo.value) == (
        "GET /v1.0/deviceManagement/managedDevices: Microsoft answered 429 and asked us to "
        "wait 120 s; that is past this request's deadline (10 s: the test's own limit)"
    )
    assert sleeps == []
    assert len(fake.requests) == 1


def test_retry_after_that_fits_the_deadline_is_honoured_however_long(fake, backend) -> None:
    sleeps = Sleeps()
    fake.inject(429, retry_after="30")

    body = _live(fake, sleep=sleeps).get(DEVICES)  # inside the proxy's 60 s limit

    assert body == backend.get(DEVICES)
    assert sleeps == [30.0]


def test_reads_retry_until_the_deadline_not_a_fixed_count(fake, backend) -> None:
    fake.inject(429, retry_after="0", times=10)

    assert _live(fake).get(DEVICES) == backend.get(DEVICES)
    assert len(fake.requests) == 11


def test_backoff_without_retry_after_stops_when_the_next_wait_passes_the_deadline(fake) -> None:
    sleeps = Sleeps()
    fake.inject(503, times=100)

    with deadline(60, "the test's own limit"), pytest.raises(GraphDeadlineExceeded) as excinfo:
        _live(fake, sleep=sleeps).get(DEVICES)

    # The fake sleep spends no time, so only the next wait is weighed: 64 s > 60 s.
    assert sleeps == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0]
    assert "the next retry is 64 s away" in str(excinfo.value)
    assert excinfo.value.retry_after is None


def test_a_retry_that_runs_out_of_time_names_the_throttled_answer_before_it(fake) -> None:
    """Live on the pilot tenant (2026-10-27): Microsoft answered a nightly sign-in read 429
    after 60 s, its retry was unanswered at the 100 s deadline, and the failure named
    only the retry: "Microsoft hadn't finished answering"."""
    throttled = iter([httpx.Response(429, headers={"Retry-After": "0"}, json={})])

    def handle(request: httpx.Request) -> httpx.Response:
        if (answer := next(throttled, None)) is not None:
            return answer
        time.sleep(0.3)
        return httpx.Response(200, json={"value": []})

    with deadline(0.2, "the test's own limit"), pytest.raises(GraphDeadlineExceeded) as excinfo:
        _live(fake, transport=httpx.MockTransport(handle)).get(DEVICES)

    assert str(excinfo.value) == (
        "GET /v1.0/deviceManagement/managedDevices: Microsoft answered 429 after 0 s, and it "
        "hadn't finished answering the retry; that is past this request's deadline "
        "(0.2 s: the test's own limit)"
    )


def test_a_retrys_token_that_runs_out_of_time_names_the_throttled_answer_before_it(fake) -> None:
    calls = []

    def provider(audience: str) -> str:
        calls.append(audience)
        if len(calls) > 1:
            due = current_deadline()
            assert due is not None
            raise GraphDeadlineExceeded("POST", "/token", None, None, due, "Entra hadn't answered")
        return token_provider(audience)

    fake.inject(429, retry_after="0")
    live = LiveGraphClient(provider, transport=fake.transport(), sleep=Sleeps())

    with deadline(10, "the test's own limit"), pytest.raises(GraphDeadlineExceeded) as excinfo:
        live.get(DEVICES)

    assert str(excinfo.value) == (
        "GET /v1.0/deviceManagement/managedDevices: Microsoft answered 429 after 0 s, and "
        "the retry's token: POST /token: Entra hadn't answered; that is past this request's "
        "deadline (10 s: the test's own limit)"
    )


def test_a_read_unanswered_from_the_start_still_says_microsoft_hadnt_answered(fake) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        time.sleep(0.3)
        return httpx.Response(200, json={"value": []})

    with deadline(0.2, "the test's own limit"), pytest.raises(GraphDeadlineExceeded) as excinfo:
        _live(fake, transport=httpx.MockTransport(handle)).get(DEVICES)

    assert str(excinfo.value).startswith(
        "GET /v1.0/deviceManagement/managedDevices: Microsoft hadn't finished answering; "
    )


def test_with_no_declared_deadline_each_page_gets_its_own_bound(fake, monkeypatch) -> None:
    """Live on the pilot tenant (2026-10-16): a fleet-brief job's sign-in read failed at 60 s
    in total across its pages, though no caller had declared a deadline and each page
    answered within one call's bound."""
    import msx_agent.deadline as deadline_module

    monkeypatch.setattr(deadline_module, "EDGE_REQUEST_TIMEOUT_S", 0.2)
    live = _live(fake, transport=_endless_pages(10, pages=6, pause=0.05))

    rows = live.get(DEVICES)["value"]  # 6 pages, 0.3 s in all: past one call's 0.2 s

    assert len(rows) == 60


def test_a_read_with_no_declared_deadline_gets_agent_clouds_edge_limit(fake) -> None:
    fake.inject(429, retry_after=str(int(EDGE_REQUEST_TIMEOUT_S) + 30))

    with pytest.raises(GraphDeadlineExceeded) as excinfo:
        _live(fake).get(DEVICES)

    message = str(excinfo.value)
    assert f"({EDGE_REQUEST_TIMEOUT_S:.0f} s: no caller declared a deadline" in message
    assert "the sign-in proxy" in message


def test_an_inner_deadline_cannot_outlast_the_one_around_it() -> None:
    from msx_agent.graph.live import current_deadline

    with deadline(5, "outer"), deadline(500, "inner"):
        due = current_deadline()
    assert due is not None and due.why == "outer"


def test_504_is_retried_for_reads(fake, backend) -> None:
    fake.inject(504)
    assert _live(fake).get(DEVICES) == backend.get(DEVICES)
    assert len(fake.requests) == 2


@pytest.mark.parametrize("status", [500, 502, 503, 504])
def test_write_failing_after_the_backend_acted_is_never_resent(fake, backend, status) -> None:
    # The fixture tenant applies the POST, then the "gateway" answers 5xx.
    fake.inject(status, method="POST", after=True)
    live = _live(fake, allow_writes=True)

    with pytest.raises(GraphWriteOutcomeUnknown) as excinfo:
        live.post(GROUPS, _group_payload())

    assert excinfo.value.status == status
    assert [r.method for r in fake.requests] == ["POST"]
    assert len(backend.write_calls) == 1  # applied exactly once, never re-sent
    assert len(live.write_calls) == 1  # the attempt is on the record: its outcome is unknown


def test_a_throttled_write_waits_out_a_retry_after_that_fits_its_deadline(fake, backend) -> None:
    sleeps = Sleeps()
    fake.inject(429, method="POST", retry_after="10")

    with deadline(15, "the test's own limit"):
        created = _live(fake, allow_writes=True, sleep=sleeps).post(GROUPS, _group_payload())

    assert created["displayName"] == "msx fake-graph probe"
    assert sleeps == [10.0]
    assert [r.method for r in fake.requests] == ["POST", "POST"]
    assert len(backend.write_calls) == 1


def test_writes_retry_429_until_the_deadline_not_a_fixed_count(fake, backend) -> None:
    fake.inject(429, method="POST", retry_after="0", times=5)

    _live(fake, allow_writes=True).post(GROUPS, _group_payload())

    assert [r.method for r in fake.requests] == ["POST"] * 6
    assert len(backend.write_calls) == 1


def test_a_write_retry_after_past_the_deadline_is_not_applied_at_once(fake, backend) -> None:
    sleeps = Sleeps()
    fake.inject(429, method="POST", retry_after="20")

    with deadline(15, "the test's own limit"), pytest.raises(GraphWriteNotApplied) as excinfo:
        _live(fake, allow_writes=True, sleep=sleeps).post(GROUPS, _group_payload())

    assert excinfo.value.status == 429
    assert sleeps == []
    assert [r.method for r in fake.requests] == ["POST"]
    assert backend.write_calls == []


def test_a_write_backs_off_without_retry_after_until_the_next_wait_passes_the_deadline(
    fake, backend
) -> None:
    sleeps = Sleeps()
    fake.inject(429, method="POST", times=100)

    with deadline(10, "the test's own limit"), pytest.raises(GraphWriteNotApplied):
        _live(fake, allow_writes=True, sleep=sleeps).post(GROUPS, _group_payload())

    # The fake sleep spends no time, so only the next wait is weighed: 16 s > 10 s.
    assert sleeps == [1.0, 2.0, 4.0, 8.0]
    assert backend.write_calls == []


def test_a_write_with_no_declared_deadline_gets_the_per_call_bound(fake, backend) -> None:
    sleeps = Sleeps()
    fits, past = int(EDGE_REQUEST_TIMEOUT_S) - 10, int(EDGE_REQUEST_TIMEOUT_S) + 10
    fake.inject(429, method="POST", retry_after=str(fits))
    live = _live(fake, allow_writes=True, sleep=sleeps)

    live.post(GROUPS, _group_payload())
    fake.inject(429, method="POST", retry_after=str(past))
    with pytest.raises(GraphWriteNotApplied):
        live.post(GROUPS, _group_payload())

    assert sleeps == [float(fits)]  # each call gets its own bound, not what's left of one
    assert len(backend.write_calls) == 1


def test_write_with_no_time_left_is_not_sent(fake, backend) -> None:
    def slow_token(audience: str) -> str:
        time.sleep(0.3)  # e.g. a token refresh, which runs inside the dispatch lock
        return token_provider(audience)

    live = LiveGraphClient(slow_token, allow_writes=True, transport=fake.transport())
    with deadline(0.2, "the test's own limit"), pytest.raises(GraphWriteNotApplied) as excinfo:
        live.post(GROUPS, _group_payload())

    assert excinfo.value.code == "deadlineExceeded"
    assert fake.requests == []
    assert backend.write_calls == []


def test_slow_write_response_past_the_deadline_is_outcome_unknown(fake, backend) -> None:
    class Drip(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(50):
                time.sleep(0.02)
                yield b" "

    def handle(request: httpx.Request) -> httpx.Response:
        fake.handle(request)  # the fixture tenant applies the write
        return httpx.Response(201, stream=Drip())

    live = _live(fake, transport=httpx.MockTransport(handle), allow_writes=True)
    started = time.monotonic()
    with deadline(0.1, "the test's own limit"), pytest.raises(GraphWriteOutcomeUnknown) as excinfo:
        live.post(GROUPS, _group_payload())

    assert excinfo.value.code == "deadlineExceeded"
    assert time.monotonic() - started < 0.5  # gave up mid-body, not after all of it
    assert len(backend.write_calls) == 1


class _TrickleStream(httpcore.NetworkStream):
    """An in-memory socket answering one byte per ``delay`` s, each read inside its timeout."""

    def __init__(self, answer: bytes, *, delay: float = 0.0, tls_delay: float = 0.0) -> None:
        self.answer = bytearray(answer)
        self.delay = delay
        self.tls_delay = tls_delay
        self.written = bytearray()
        self.closed = False

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        if not self.answer:
            return b""
        if timeout is not None and self.delay >= timeout:
            time.sleep(timeout)
            raise httpcore.ReadTimeout("timed out")
        time.sleep(self.delay)
        return bytes([self.answer.pop(0)])

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.written += buffer

    def close(self) -> None:
        self.closed = True

    def start_tls(self, ssl_context, server_hostname=None, timeout=None) -> httpcore.NetworkStream:
        time.sleep(self.tls_delay)  # a handshake that trickles, ignoring its timeout
        return self

    def get_extra_info(self, info: str) -> None:
        return None


class _TrickleBackend(httpcore.NetworkBackend):
    """The socket layer under httpx's real HTTP/1.1 transport: one stream per connection."""

    def __init__(self, *streams: _TrickleStream, connect_delay: float = 0.0) -> None:
        self.streams = streams
        self.connect_delay = connect_delay
        self.opened: list[_TrickleStream] = []

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        time.sleep(self.connect_delay)
        stream = self.streams[len(self.opened)]
        self.opened.append(stream)
        return stream


class _AddressBackend(httpcore.NetworkBackend):
    """Only ``good`` answers; every other address stalls for its whole connect timeout.

    Handed a host name, it behaves like ``socket.create_connection``: each
    address in turn, each with the whole timeout."""

    def __init__(self, addresses: list[str], good: str | None = None) -> None:
        self.addresses = addresses
        self.good = good
        self.tried: list[str] = []
        self.resolved: list[str] = []

    def resolve(self, host: str, port: int) -> list[str]:
        self.resolved.append(host)
        return list(self.addresses)

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        for address in [host] if host in self.addresses else self.addresses:
            self.tried.append(address)
            if address == self.good:
                return _TrickleStream(NO_CONTENT)
            time.sleep(timeout)
        raise httpcore.ConnectTimeout("timed out")


NO_CONTENT = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
EMPTY_PAGE = (
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\n"
    b"Connection: close\r\n\r\n" + b'{"value":[]}'
)


def _over(network: _TrickleBackend, **kwargs) -> LiveGraphClient:
    return LiveGraphClient(
        token_provider, allow_writes=True, transport=deadline_transport(network), **kwargs
    )


def test_write_deadline_bounds_a_trickled_response_header() -> None:
    # Session A's probe: a bodyless 204 whose header arrives a byte per 5 ms,
    # every read well inside the read timeout, used to return success at 3x
    # the deadline. Each socket call now gets only the time left.
    network = _TrickleBackend(_TrickleStream(NO_CONTENT, delay=0.005))
    with (
        _over(network) as live,
        deadline(0.1, "the test's own limit"),
        pytest.raises(GraphWriteOutcomeUnknown) as excinfo,
    ):
        started = time.monotonic()
        live.post(GROUPS, _group_payload())

    assert excinfo.value.code == "deadlineExceeded"
    assert time.monotonic() - started < 0.16
    assert network.opened[0].written.startswith(b"POST /v1.0/groups ")  # it went out


def test_bodyless_write_answered_in_time_succeeds_over_a_real_transport() -> None:
    network = _TrickleBackend(_TrickleStream(NO_CONTENT))
    with _over(network) as live, deadline(0.1, "the test's own limit"):
        assert live.post(GROUPS, _group_payload()) == {}


def test_gzipped_chunked_answer_is_decoded_once_over_a_real_transport() -> None:
    body = gzip.compress(b'{"value":[{"id":"device-1"}]}')
    answer = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n"
        b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        + f"{len(body):x}\r\n".encode()
        + body
        + b"\r\n0\r\n\r\n"
    )
    network = _TrickleBackend(_TrickleStream(answer))
    with _over(network) as live:
        assert live.get(DEVICES) == {"value": [{"id": "device-1"}]}
    assert b"Accept-Encoding: gzip" in network.opened[0].written  # httpx asked for it


def test_write_deadline_passing_before_the_request_went_out_is_not_applied() -> None:
    network = _TrickleBackend(_TrickleStream(NO_CONTENT, tls_delay=0.15))
    with (
        _over(network) as live,
        deadline(0.1, "the test's own limit"),
        pytest.raises(GraphWriteNotApplied) as excinfo,
    ):
        live.post(GROUPS, _group_payload())

    assert excinfo.value.code == "deadlineExceeded"
    assert network.opened[0].written == b""  # not one request byte was sent


def test_a_send_that_overruns_the_deadline_is_outcome_unknown() -> None:
    # Bytes may be on the wire once a send starts: never call that not applied.
    class StalledSend(_TrickleStream):
        def write(self, buffer: bytes, timeout: float | None = None) -> None:
            time.sleep(0.15)
            raise httpcore.WriteTimeout("timed out")

    network = _TrickleBackend(StalledSend(NO_CONTENT))
    with (
        _over(network) as live,
        deadline(0.1, "the test's own limit"),
        pytest.raises(GraphWriteOutcomeUnknown) as excinfo,
    ):
        live.post(GROUPS, _group_payload())

    assert excinfo.value.code == "deadlineExceeded"


def test_connect_finishing_after_the_deadline_is_closed_and_not_applied() -> None:
    network = _TrickleBackend(_TrickleStream(NO_CONTENT), connect_delay=0.15)
    with (
        _over(network) as live,
        deadline(0.1, "the test's own limit"),
        pytest.raises(GraphWriteNotApplied) as excinfo,
    ):
        live.post(GROUPS, _group_payload())

    assert excinfo.value.code == "deadlineExceeded"
    assert network.opened[0].written == b""
    assert network.opened[0].closed  # httpcore never saw this socket, so we close it


def test_each_resolved_address_gets_a_share_of_the_time_left() -> None:
    # Six unreachable addresses would take six whole connect timeouts inside one
    # create_connection call; owning the loop gives each an equal share of 0.2 s.
    network = _AddressBackend([f"192.0.2.{n}" for n in range(1, 7)])
    transport = deadline_transport(network, resolve=network.resolve)
    with (
        LiveGraphClient(token_provider, allow_writes=True, transport=transport) as live,
        deadline(0.2, "the test's own limit"),
        pytest.raises(GraphWriteNotApplied),
    ):
        started = time.monotonic()
        live.post(GROUPS, _group_payload())

    assert time.monotonic() - started < 0.26
    assert network.resolved == ["graph.microsoft.com"]
    assert network.tried == [f"192.0.2.{n}" for n in range(1, 7)]  # every address had a turn


def test_write_falls_through_to_a_reachable_address() -> None:
    network = _AddressBackend(["2001:db8::1", "192.0.2.7"], good="192.0.2.7")
    transport = deadline_transport(network, resolve=network.resolve)
    with (
        LiveGraphClient(token_provider, allow_writes=True, transport=transport) as live,
        deadline(0.2, "the test's own limit"),
    ):
        assert live.post(GROUPS, _group_payload()) == {}
        assert network.tried == ["2001:db8::1", "192.0.2.7"]
    assert network.resolved == ["graph.microsoft.com"]


def test_a_calls_socket_budget_ends_with_its_callers_deadline() -> None:
    # The budget belongs to one attempt: once the write's caller is done, a read may take longer.
    network = _TrickleBackend(_TrickleStream(NO_CONTENT), _TrickleStream(EMPTY_PAGE, delay=0.002))
    with _over(network) as live:
        with deadline(0.05, "the write's caller"):
            live.post(GROUPS, _group_payload())
        started = time.monotonic()
        assert live.get(GROUPS) == {"value": []}
        assert time.monotonic() - started > 0.05


def test_production_client_enforces_the_deadline_on_every_socket_call() -> None:
    from msx_agent.graph.live import _DeadlineBackend

    with LiveGraphClient(token_provider) as live:
        # Guards the httpx internals deadline_transport() reaches into.
        assert isinstance(live._http._transport._pool._network_backend, _DeadlineBackend)


def test_deadline_transport_fails_closed_if_httpx_changes(monkeypatch) -> None:
    class Opaque(httpx.BaseTransport):
        def close(self) -> None:
            pass

    monkeypatch.setattr(httpx, "HTTPTransport", Opaque)
    with pytest.raises(RuntimeError, match="call deadline"):
        deadline_transport()


@pytest.mark.parametrize("answer", ["redirect", "unparseable"])
def test_write_answered_ambiguously_is_outcome_unknown(fake, backend, answer) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        fake.handle(request)  # the fixture tenant applies the write
        if answer == "redirect":  # e.g. 303 See Other after a processed POST
            return httpx.Response(303, headers={"Location": f"{GROUPS}/created"})
        return httpx.Response(201, content=b"<html>accepted</html>")

    live = _live(fake, transport=httpx.MockTransport(handle), allow_writes=True)
    with pytest.raises(GraphWriteOutcomeUnknown) as excinfo:
        live.post(GROUPS, _group_payload())

    assert excinfo.value.status == (303 if answer == "redirect" else 201)
    assert len(backend.write_calls) == 1


def test_write_rejected_with_4xx_is_not_applied(fake, backend) -> None:
    live = _live(fake, allow_writes=True)
    fake.inject(403, method="POST")

    with pytest.raises(GraphWriteNotApplied) as forbidden:
        live.post(GROUPS, _group_payload())
    with pytest.raises(GraphWriteNotApplied) as missing:
        live.post(f"{sources.GRAPH}/v1.0/noSuchCollection", {})

    assert (forbidden.value.status, missing.value.status) == (403, 404)
    assert backend.write_calls[-1].url.endswith("/noSuchCollection")  # routed, then 404
    assert len(backend.write_calls) == 1


@pytest.mark.parametrize(
    ("error", "applied", "expected"),
    [
        (httpx.ConnectError("refused"), False, GraphWriteNotApplied),
        (httpx.ConnectTimeout("slow handshake"), False, GraphWriteNotApplied),
        (httpx.ReadTimeout("no answer"), True, GraphWriteOutcomeUnknown),
        (httpx.RemoteProtocolError("reset"), True, GraphWriteOutcomeUnknown),
    ],
)
def test_write_transport_errors_say_whether_the_write_could_have_landed(
    fake, backend, error, applied, expected
) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if applied:
            fake.handle(request)
        raise error

    live = _live(fake, transport=httpx.MockTransport(handle), allow_writes=True)
    with pytest.raises(expected) as excinfo:
        live.post(GROUPS, _group_payload())

    assert excinfo.value.status is None
    assert excinfo.value.code == type(error).__name__
    assert len(backend.write_calls) == int(applied)


def test_read_transport_errors_propagate_unchanged(fake) -> None:
    def handle(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("no answer")

    with pytest.raises(httpx.ReadTimeout):
        _live(fake, transport=httpx.MockTransport(handle)).get(DEVICES)


# -- through the execution coordinator ----------------------------------------


def _approved_vra_plan(portal):
    client = portal.client(writes=True)
    plan = vra_expedite.build_plan(client, CVE, days_until_forced_reboot=1)
    vra_expedite.run_dry_run(client, plan)
    plan.approve("alex")
    portal.save(plan)
    return plan


def test_coordinator_executes_through_the_live_client(tmp_path, live_env) -> None:
    live = make_live(tmp_path, page_size=1)
    with live.acting():
        plan = _approved_vra_plan(live.store)
        run = PlanExecutionCoordinator(live.store).execute(plan.plan_id, source="cli")

    assert run.status is ExecutionStatus.EXECUTED
    assert [c.method for c in live.graph.backend.write_calls] == ["POST", "POST", "POST"]


def test_a_plans_writes_outlive_the_request_deadline_they_started_under(
    tmp_path, live_env, monkeypatch
) -> None:
    # A plan cut off mid-way would leave the tenant partly changed: the execution drops
    # the request's deadline, and each of its calls gets the per-call bound instead.
    live = make_live(tmp_path, page_size=1)
    real_exchange = httpx.MockTransport.handle_request

    def slow(self, request: httpx.Request) -> httpx.Response:
        time.sleep(0.05)  # each call answers well inside any bound
        return real_exchange(self, request)

    with live.acting():
        plan = _approved_vra_plan(live.store)
        monkeypatch.setattr(httpx.MockTransport, "handle_request", slow)
        with deadline(0.1, "a test request's budget"):
            run = PlanExecutionCoordinator(live.store).execute(plan.plan_id, source="portal")
            assert run.status is ExecutionStatus.EXECUTED, run.error
            assert len(live.graph.backend.write_calls) == 3  # every write, past the 0.1 s

            # Control: the same write outside the coordinator honours the request deadline.
            with pytest.raises(GraphWriteNotApplied) as excinfo:
                live.store.client(writes=True).post(GROUPS, _group_payload())

    assert excinfo.value.code == "deadlineExceeded"
    assert len(live.graph.backend.write_calls) == 3


def test_coordinator_marks_a_5xx_after_apply_uncertain_and_never_replays(
    tmp_path, live_env
) -> None:
    live = make_live(tmp_path, page_size=1)
    with live.acting():
        plan = _approved_vra_plan(live.store)
        live.graph.inject(502, method="POST", after=True)
        coordinator = PlanExecutionCoordinator(live.store)
        run = coordinator.execute(plan.plan_id, source="cli")
        again = coordinator.execute(plan.plan_id, source="cli")

    assert run.status is ExecutionStatus.UNCERTAIN
    assert run.failure_kind is ExecutionFailureKind.UNCERTAIN_WRITE
    assert run.error == "GraphWriteOutcomeUnknown: POST /v1.0/groups returned 502"
    assert "reconcile tenant state" in run.legal_next_step
    assert again.status is ExecutionStatus.UNCERTAIN
    assert len(live.graph.backend.write_calls) == 1  # applied once; no replay


def test_throttled_write_is_retried_and_applied_once(fake, backend) -> None:
    fake.inject(429, method="POST", retry_after="1")
    live = _live(fake, allow_writes=True)

    created = live.post(GROUPS, _group_payload())

    assert created["displayName"] == "msx fake-graph probe"
    assert [r.method for r in fake.requests] == ["POST", "POST"]
    assert len(backend.write_calls) == 1
    assert len(live.write_calls) == 1


def test_other_errors_carry_only_the_error_code(fake) -> None:
    def bad_token(_audience: str) -> str:
        return "not-the-token"

    live = LiveGraphClient(bad_token, transport=fake.transport())
    with pytest.raises(GraphRequestError) as excinfo:
        live.get(SIGNINS)

    assert excinfo.value.status == 401
    assert excinfo.value.code == "unauthenticated"
    assert "fake-graph error" not in str(excinfo.value)  # free-text message is dropped
    assert "not-the-token" not in str(excinfo.value)
    assert USER1 not in str(excinfo.value)  # query values never reach the message


def test_token_failure_sends_and_records_nothing(fake) -> None:
    def no_token(_audience: str) -> str:
        raise RuntimeError("refresh token expired")

    live = LiveGraphClient(no_token, allow_writes=True, transport=fake.transport())
    for call in (lambda: live.get(DEVICES), lambda: live.post(GROUPS, _group_payload())):
        with pytest.raises(RuntimeError, match="refresh token expired"):
            call()

    assert fake.requests == []
    assert live.transcript == []


def test_token_is_requested_per_attempt(fake) -> None:
    audiences: list[str] = []

    def provider(audience: str) -> str:
        audiences.append(audience)
        return token_provider(audience)

    fake.inject(429, retry_after="0")
    LiveGraphClient(provider, transport=fake.transport(), sleep=Sleeps()).get(DEVICES)

    assert audiences == [sources.GRAPH, sources.GRAPH]


# -- logging -------------------------------------------------------------------


def test_logs_carry_method_path_status_only(fake, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    live = _live(fake, allow_writes=True)

    diagnose_blocked_user(live, USER1)
    live.post(GROUPS, _group_payload())

    text = caplog.text
    assert "graph GET /beta/auditLogs/signIns -> 200" in text
    assert "graph GET /v1.0/users/{upn}/licenseDetails -> 200" in text
    assert "graph POST /v1.0/groups -> 201" in text
    for secret in (*TOKENS.values(), USER1, "$filter", "eq '", "msx fake-graph probe"):
        assert secret not in text
    # httpx's own request line (full URL, query included) is dropped for Microsoft origins.
    assert not [r for r in caplog.records if r.name == "httpx"]


def test_each_answer_is_logged_with_its_time_attempt_and_asked_for_wait(fake, caplog) -> None:
    caplog.set_level(logging.INFO)
    fake.inject(429, retry_after="3")

    _live(fake).get(DEVICES)

    answers = [r for r in caplog.records if r.name == "msx_agent.graph.live"]
    assert [(r.graph_status, r.graph_attempt, r.graph_retry_after_s) for r in answers] == [
        (429, 1, 3.0),
        (200, 2, None),
    ]
    assert all(isinstance(r.graph_ms, int) for r in answers)


def test_interpolated_control_characters_cannot_forge_log_lines(fake, caplog) -> None:
    caplog.set_level(logging.INFO)
    live = _live(fake)

    # A raw newline never makes a valid URL: refused before any request.
    with pytest.raises(ValueError, match="allowed API origin"):
        live.get(f"{sources.GRAPH}/v1.0/groups/x\ngraph DELETE /v1.0/groups/prod -> 204")
    assert fake.requests == []

    # Pre-encoded (an unvalidated UPN like "x%0A..."): logged as sent, still encoded.
    with pytest.raises(GraphRouteError):
        live.get(f"{sources.GRAPH}/v1.0/groups/x%0Agraph DELETE %2Fv1.0%2Fgroups%2Fprod -> 204")
    lines = [r.getMessage() for r in caplog.records if r.name == "msx_agent.graph.live"]
    assert len(lines) == 1 and "\n" not in lines[0] and "%0A" in lines[0]
    assert not any(line.startswith("graph DELETE") for line in caplog.text.splitlines())


def test_other_httpx_users_keep_their_request_logs(caplog) -> None:
    caplog.set_level(logging.INFO)
    transport = httpx.MockTransport(lambda _request: httpx.Response(204))
    with httpx.Client(transport=transport) as other:
        other.get("https://example.invalid/ping")
    assert [r for r in caplog.records if r.name == "httpx"]


def _group_payload() -> dict:
    # The request body create_entra_group sends (verbs/vra.py), with no members.
    return {
        "description": "",
        "displayName": "msx fake-graph probe",
        "groupTypes": [],
        "mailEnabled": False,
        "mailNickname": "msx-fake-graph-probe",
        "securityEnabled": True,
        "members@odata.bind": [],
    }


def test_every_read_gets_the_time_left_before_its_deadline(fake) -> None:
    # One rule for every read, the sign-in log included: wait as long as the
    # caller's deadline allows, and no longer.
    seen: dict[str, float] = {}

    def handle(request: httpx.Request) -> httpx.Response:
        seen[request.url.path] = request.extensions["timeout"]["read"]
        return httpx.Response(200, json={"value": []})

    live = _live(fake, transport=httpx.MockTransport(handle))
    with deadline(30, "the test's own limit"):
        live.get(
            f"{sources.GRAPH}/v1.0/auditLogs/signIns"
            "?$filter=createdDateTime ge 2026-10-08T00:00:00Z"
        )
        live.get(DEVICES)
    assert set(seen) == {"/v1.0/auditLogs/signIns", "/v1.0/deviceManagement/managedDevices"}
    assert all(29 < read <= 30 for read in seen.values())


# -- sign-in reads inside $batch, as the Entra admin center sends them ----------

BATCHED = (
    f"{sources.GRAPH}/beta/auditLogs/signIns?$filter=(createdDateTime ge 2026-10-09T00:00:00.000Z"
    " and createdDateTime lt 2026-10-16T00:00:00.000Z)&$top=150"
    "&$orderby=createdDateTime desc&source=kds"
)


def _batch_server(answer):
    """A Graph that answers only POST /beta/$batch, each request by ``answer(request)``
    -> (status, headers, body); records every batch body it was sent."""
    sent: list[tuple[dict, httpx.Headers]] = []

    def handle(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == ("POST", "/beta/$batch")
        body = json.loads(request.content)
        sent.append((body, request.headers))
        responses = []
        for inner in body["requests"]:
            status, headers, payload = answer(inner)
            responses.append(
                {"id": inner["id"], "status": status, "headers": headers, "body": payload}
            )
        return httpx.Response(200, json={"responses": responses})

    return httpx.MockTransport(handle), sent


def test_batched_sign_in_read_is_one_get_inside_a_batch_with_correlation_ids() -> None:
    def answer(inner):
        if "$skiptoken" in inner["url"]:
            return 200, {}, {"value": [{"id": "s-2"}]}
        next_link = f"{sources.GRAPH}/beta/auditLogs/signIns?$skiptoken=abc"
        return 200, {}, {"value": [{"id": "s-1"}], "@odata.nextLink": next_link}

    transport, sent = _batch_server(answer)
    live = LiveGraphClient(token_provider, transport=transport, sleep=Sleeps())

    rows = [row["id"] for page in live.batched_pages(BATCHED, "sign-ins") for row in page["value"]]

    assert rows == ["s-1", "s-2"]
    (first, outer), (second, _) = sent
    [inner] = first["requests"]
    # The URL as the caller wrote it, relative to the version: what the portal sends.
    assert inner["method"] == "GET"
    assert inner["url"] == BATCHED.removeprefix(f"{sources.GRAPH}/beta")
    assert second["requests"][0]["url"] == "/auditLogs/signIns?$skiptoken=abc"
    request_id = inner["headers"]["client-request-id"]
    assert inner["id"] == request_id == inner["headers"]["x-ms-client-request-id"]
    assert outer["client-request-id"] == request_id
    sessions = {body["requests"][0]["headers"]["x-ms-client-session-id"] for body, _ in sent}
    assert len(sessions) == 1  # one session per client, as one per browser session
    assert [c.url for c in live.transcript] == [BATCHED]  # one logical call


def test_batched_read_waits_out_a_throttled_answer_inside_the_batch() -> None:
    answers = iter([(429, {"Retry-After": "3"}, {"error": {"code": "TooManyRequests"}})])

    def answer(inner):
        return next(answers, (200, {}, {"value": []}))

    transport, sent = _batch_server(answer)
    sleeps = Sleeps()
    live = LiveGraphClient(token_provider, transport=transport, sleep=sleeps)

    assert list(live.batched_pages(BATCHED)) == [{"value": []}]
    assert sleeps == [3.0] and len(sent) == 2


def test_batched_read_refuses_a_failed_answer_or_a_batch_without_one() -> None:
    denied = {"error": {"code": "Authorization_RequestDenied"}}
    transport, _ = _batch_server(lambda inner: (403, {}, denied))
    live = LiveGraphClient(token_provider, transport=transport, sleep=Sleeps())
    with pytest.raises(GraphRequestError, match="returned 403"):
        list(live.batched_pages(BATCHED))

    empty = httpx.MockTransport(lambda request: httpx.Response(200, json={"responses": []}))
    live = LiveGraphClient(token_provider, transport=empty, sleep=Sleeps())
    with pytest.raises(GraphRequestError, match="batchWithoutAnswer"):
        list(live.batched_pages(BATCHED))


# -- PX-3: many GETs inside one $batch, read answer by answer -------------------

LOOKUPS = [f"{DEVICES}?$filter=azureADDeviceId eq 'aad-{i:04d}'" for i in range(1, 26)]


def _lookup_batches(answer, alone=None):
    """A Graph answering ``POST /v1.0/$batch``, each request by ``answer(inner, batch)``
    -> (status, headers, body), its answers in reverse order (Learn: "might appear in a
    different order"); a GET sent alone goes to ``alone(request)``. Records the URLs each
    batch carried."""
    sent: list[list[str]] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            assert alone is not None
            return httpx.Response(200, json=alone(request))
        assert (request.method, request.url.path) == ("POST", "/v1.0/$batch")
        inners = json.loads(request.content)["requests"]
        sent.append([inner["url"] for inner in inners])
        responses = []
        for inner in reversed(inners):
            status, headers, body = answer(inner, len(sent))
            responses.append(
                {"id": inner["id"], "status": status, "headers": headers, "body": body}
            )
        return httpx.Response(200, json={"responses": responses})

    return httpx.MockTransport(handle), sent


def _device_of(inner) -> dict:
    return {"value": [{"azureADDeviceId": unquote(inner["url"]).split("'")[1]}]}


def test_get_each_sends_20_to_a_batch_and_answers_each_url_in_order() -> None:
    transport, sent = _lookup_batches(lambda inner, _: (200, {}, _device_of(inner)))
    live = LiveGraphClient(token_provider, transport=transport, sleep=Sleeps())

    answers = live.get_each(LOOKUPS, "map MDE machine to Intune")

    assert [a["value"][0]["azureADDeviceId"] for a in answers] == [
        f"aad-{i:04d}" for i in range(1, 26)
    ]
    assert [len(urls) for urls in sent] == [20, 5]
    # Relative to the version, as Learn's batch requests are written.
    assert sent[0][0] == LOOKUPS[0].removeprefix(f"{sources.GRAPH}/v1.0")
    assert [(c.method, c.url, c.purpose) for c in live.transcript] == [
        ("GET", url, "map MDE machine to Intune") for url in LOOKUPS
    ]
    assert live.write_calls == [] and live.request_attempts == 2


def test_get_each_asks_throttled_requests_again_after_the_longest_retry_after() -> None:
    throttled = {1: (429, {"Retry-After": "3"}), 2: (429, {"retry-after": "7"})}

    def answer(inner, batch):
        number = int(unquote(inner["url"]).split("'")[1][-4:])
        if batch == 1 and number in throttled:
            status, headers = throttled[number]
            return status, headers, {"error": {"code": "TooManyRequests"}}
        return 200, {}, _device_of(inner)

    transport, sent = _lookup_batches(answer)
    sleeps = Sleeps()
    live = LiveGraphClient(token_provider, transport=transport, sleep=sleeps)

    answers = live.get_each(LOOKUPS[:3])

    assert [a["value"][0]["azureADDeviceId"] for a in answers] == [
        "aad-0001",
        "aad-0002",
        "aad-0003",
    ]
    assert sleeps == [7.0]  # the longest, once, for both
    assert [len(urls) for urls in sent] == [3, 2]
    assert len(live.transcript) == 3  # each GET once, though two went twice


def test_get_each_backs_off_when_no_retry_after_is_given() -> None:
    def answer(inner, batch):
        return (503, {}, None) if batch < 3 else (200, {}, _device_of(inner))

    transport, sent = _lookup_batches(answer)
    sleeps = Sleeps()
    live = LiveGraphClient(token_provider, transport=transport, sleep=sleeps)

    live.get_each(LOOKUPS[:2])

    assert sleeps == [1.0, 2.0] and len(sent) == 3


def test_get_each_fails_when_a_wait_would_end_past_the_deadline() -> None:
    def answer(inner, _):
        return 429, {"Retry-After": "120"}, {"error": {"code": "TooManyRequests"}}

    transport, _ = _lookup_batches(answer)
    live = LiveGraphClient(token_provider, transport=transport, sleep=Sleeps())

    with deadline(60, "the test's own limit"), pytest.raises(GraphDeadlineExceeded) as excinfo:
        live.get_each(LOOKUPS[:2])

    assert excinfo.value.retry_after == 120
    assert "answered 429 inside a batch and asked us to wait 120 s" in str(excinfo.value)
    assert "the test's own limit" in str(excinfo.value)


def test_get_each_fails_as_a_lone_get_would_on_any_other_failed_answer() -> None:
    denied = {"error": {"code": "Authorization_RequestDenied"}}
    transport, _ = _lookup_batches(lambda inner, _: (403, {}, denied))
    live = LiveGraphClient(token_provider, transport=transport, sleep=Sleeps())
    with pytest.raises(GraphRequestError, match=r"returned 403 \(Authorization_RequestDenied\)"):
        live.get_each(LOOKUPS[:2])

    missing = {"error": {"code": "ResourceNotFound"}}
    transport, _ = _lookup_batches(lambda inner, _: (404, {}, missing))
    live = LiveGraphClient(token_provider, transport=transport, sleep=Sleeps())
    with pytest.raises(LiveGraphRouteError):
        live.get_each(LOOKUPS[:2])

    one_short = httpx.MockTransport(
        lambda request: httpx.Response(
            200, json={"responses": [{"id": "1", "status": 200, "body": {"value": []}}]}
        )
    )
    live = LiveGraphClient(token_provider, transport=one_short, sleep=Sleeps())
    with pytest.raises(GraphRequestError, match="batchWithoutAnswer"):
        live.get_each(LOOKUPS[:2])


def test_get_each_reads_a_linked_next_page_to_its_end() -> None:
    next_link = f"{DEVICES}?$skiptoken=page-2"

    def answer(inner, _):
        return 200, {}, {"value": [{"id": "md-1"}], "@odata.nextLink": next_link}

    transport, _ = _lookup_batches(answer, alone=lambda request: {"value": [{"id": "md-2"}]})
    live = LiveGraphClient(token_provider, transport=transport, sleep=Sleeps())

    [answer] = live.get_each(LOOKUPS[:1])

    assert answer == {"value": [{"id": "md-1"}, {"id": "md-2"}]}
    assert [c.url for c in live.transcript] == [LOOKUPS[0], next_link]


def test_get_each_refuses_a_next_link_cycle_to_the_batched_lookup() -> None:
    first = LOOKUPS[0]
    second = f"{DEVICES}?$skiptoken=page-2"

    def answer(inner, _):
        return 200, {}, {"value": [{"id": "md-1"}], "@odata.nextLink": second}

    def alone(request):
        assert str(request.url) == second
        return {"value": [{"id": "md-2"}], "@odata.nextLink": first}

    transport, _ = _lookup_batches(answer, alone=alone)
    live = LiveGraphClient(token_provider, transport=transport, sleep=Sleeps())

    with pytest.raises(GraphRequestError, match="repeatedNextLink"):
        live.get_each([first])

    assert [c.url for c in live.transcript] == [first, second]


def test_get_each_refuses_what_one_graph_batch_cant_carry() -> None:
    live = LiveGraphClient(
        token_provider, transport=httpx.MockTransport(_unreachable), sleep=Sleeps()
    )

    assert live.get_each([]) == []
    with pytest.raises(GraphRequestError, match="notBatchable"):
        live.get_each([f"{sources.MDE_API}/api/machines/m-1"])  # Defender has no $batch
    with pytest.raises(GraphRequestError, match="notBatchable"):
        live.get_each([LOOKUPS[0], f"{sources.GRAPH}/beta/deviceManagement/managedDevices"])
    assert live.request_attempts == 0


def _unreachable(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"nothing should be sent: {request.method} {request.url}")
