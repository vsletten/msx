"""The Diagnose picker searches the tenant's users as someone types; no page load reads
them all (chassis.subjects.search_users).

Before, every page load read every user (and an update catalog no page used) before
anyone picked one: dozens of Microsoft requests per page view on a tenant of tens of
thousands of users."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import httpx
from fake_graph import token_provider
from fastapi.testclient import TestClient

from msx_agent.chassis.subjects import USER_SEARCH_SHOWN, search_users
from msx_agent.graph.live import LiveGraphClient
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore


def _portal(tmp_path) -> TestClient:
    return TestClient(create_app(PortalStore(data_dir=tmp_path / "portal")))


def test_a_search_finds_users_by_the_start_of_their_name_upn_or_email(tmp_path) -> None:
    portal = _portal(tmp_path)

    found = portal.get("/api/scenarios/users", params={"q": "User T"}).json()
    assert [user["name"] for user in found["users"]] == ["User Three", "User Two"]
    assert found["more"] is False

    by_upn = portal.get("/api/scenarios/users", params={"q": "USER4@"}).json()
    assert [user["upn"] for user in by_upn["users"]] == ["user4@contoso.example"]


def test_nothing_typed_reads_nothing_and_absurd_input_is_refused(tmp_path) -> None:
    portal = _portal(tmp_path)
    assert portal.get("/api/scenarios/users", params={"q": "  "}).json() == {
        "users": [],
        "more": False,
    }
    assert portal.get("/api/scenarios/users", params={"q": "x" * 257}).status_code == 422
    # The whole-tenant list is gone.
    assert portal.get("/api/scenarios").status_code == 404


def test_a_search_asks_graph_for_one_page_of_matches_and_never_the_next() -> None:
    requests: list[httpx.Request] = []
    users = [
        {
            "id": f"id-{n}",
            "displayName": f"Ada {n:02d}",
            "userPrincipalName": f"ada{n:02d}@contoso.example",
            "accountEnabled": n != 3,
        }
        for n in range(USER_SEARCH_SHOWN + 1)
    ]

    def answer(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "value": users,
                "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?$skiptoken=next",
            },
        )

    with LiveGraphClient(token_provider, transport=httpx.MockTransport(answer)) as client:
        found = search_users(client, "O'Ada")

    assert len(requests) == 1  # the nextLink is never followed
    query = parse_qs(urlsplit(str(requests[0].url)).query)
    assert query["$filter"] == [
        "startswith(displayName,'O''Ada') or startswith(userPrincipalName,'O''Ada')"
        " or startswith(mail,'O''Ada')"
    ]
    assert query["$select"] == ["id,displayName,userPrincipalName,accountEnabled"]
    assert query["$top"] == [str(USER_SEARCH_SHOWN + 1)]
    assert len(found.users) == USER_SEARCH_SHOWN
    assert found.more is True
    assert next(user for user in found.users if user.name == "Ada 03").hint == "account disabled"
