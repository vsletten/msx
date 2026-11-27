"""Leaver assurance on a live tenant: the picker lists the tenant's disabled
accounts, and a leaver without a leave date is still assessable.

The tenant is a small fake Graph behind ``httpx.MockTransport``; every user,
time and name below is synthetic. Field names and shapes follow the user
resource (https://learn.microsoft.com/graph/api/resources/user) and the
signIn list (https://learn.microsoft.com/graph/api/signin-list).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

import httpx
from fake_graph import TOKENS, token_provider, unbatch

from msx_agent.chassis.leaver import (
    assure_leaver,
    list_leavers,
    notifications_for,
)
from msx_agent.graph.live import GRAPH_AUDIENCE, LiveGraphClient

LEFT = "ada.left@leavers.example"  # leave date and session revocation
REVOKED = "ben.revoked@leavers.example"  # no leave date: anchored on revocation
BARE = "cy.bare@leavers.example"  # neither timestamp
UNREVOKED = "eve.unrevoked@leavers.example"  # leave date, never revoked
ACTIVE = "dee.active@leavers.example"  # enabled: never a leaver

# Each user as Graph returns it for the leaver $select. A key that is missing
# models a property the caller can't read; None models an unset one.
USERS: dict[str, dict[str, Any]] = {
    LEFT: {
        "id": "00000000-0000-0000-0000-00000000000a",
        "displayName": "Ada Left",
        "userPrincipalName": LEFT,
        "accountEnabled": False,
        "employeeLeaveDateTime": "2026-09-01T17:00:00Z",
        "signInSessionsValidFromDateTime": "2026-09-01T18:00:00Z",
    },
    REVOKED: {
        "id": "00000000-0000-0000-0000-00000000000b",
        "displayName": "Ben Revoked",
        "userPrincipalName": REVOKED,
        "accountEnabled": False,
        "signInSessionsValidFromDateTime": "2026-09-20T10:00:00Z",
    },
    BARE: {
        "id": "00000000-0000-0000-0000-00000000000c",
        "displayName": "Cy Bare",
        "userPrincipalName": BARE,
        "accountEnabled": False,
        "employeeLeaveDateTime": None,
        "signInSessionsValidFromDateTime": None,
    },
    UNREVOKED: {
        "id": "00000000-0000-0000-0000-00000000000e",
        "displayName": "Eve Unrevoked",
        "userPrincipalName": UNREVOKED,
        "accountEnabled": False,
        "employeeLeaveDateTime": "2026-08-15T17:00:00Z",
        "signInSessionsValidFromDateTime": None,
    },
    ACTIVE: {
        "id": "00000000-0000-0000-0000-00000000000d",
        "displayName": "Dee Active",
        "userPrincipalName": ACTIVE,
        "accountEnabled": True,
        "employeeLeaveDateTime": None,
        "signInSessionsValidFromDateTime": "2026-01-01T00:00:00Z",
    },
}
MEMBER_OF = {USERS[BARE]["id"]: [{"@odata.type": "#microsoft.graph.group", "id": "g-1"}]}
SIGNINS = {
    REVOKED: [
        {"createdDateTime": "2026-09-19T09:00:00Z", "status": {"errorCode": 0}},
        {"createdDateTime": "2026-09-21T09:00:00Z", "status": {"errorCode": 0}},
        {"createdDateTime": "2026-09-22T09:00:00Z", "status": {"errorCode": 50057}},
    ]
}
_USER_PATH = re.compile(r"/v1\.0/users/([^/]+)(?:/(memberOf|appRoleAssignments|licenseDetails))?")
_USER_FILTER = re.compile(
    r"\(createdDateTime ge (\S+) and createdDateTime lt (\S+)\) and userId eq '(.+)'"
)


class FakeTenant:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.headers.get("Authorization") != f"Bearer {TOKENS[GRAPH_AUDIENCE]}":
            return _error(401, "unauthenticated")
        if request.method != "GET":
            return _error(405, "methodNotAllowed")
        path, params = request.url.path, request.url.params
        if path == "/v1.0/users":
            enabled = {"accountEnabled eq false": False, "accountEnabled eq true": True}
            if params.get("$filter") not in enabled:
                return _error(400, "invalidRequest")
            wanted = enabled[params["$filter"]]
            return _ok([u for u in USERS.values() if u["accountEnabled"] is wanted])
        if match := _USER_PATH.fullmatch(path):
            key, relation = match.groups()
            ids = {u["id"]: u for u in USERS.values()}
            user = USERS.get(key) or ids.get(key)
            if user is None:
                return _error(404, "Request_ResourceNotFound")
            if relation is None:
                return httpx.Response(200, json=user)
            return _ok(MEMBER_OF.get(user["id"], []) if relation == "memberOf" else [])
        if path == "/beta/auditLogs/signIns":
            # Bounded the way List signIns needs: a time range, then the user's object id.
            match = _USER_FILTER.fullmatch(params.get("$filter", ""))
            if match is None:
                return _error(400, "invalidRequest")
            since, until, user_id = (
                *(datetime.fromisoformat(t) for t in match.groups()[:2]),
                match.group(3),
            )
            upn = next((upn for upn, u in USERS.items() if u["id"] == user_id), None)
            rows = SIGNINS.get(upn, [])
            return _ok(
                [s for s in rows if since <= datetime.fromisoformat(s["createdDateTime"]) < until]
            )
        if path == "/v1.0/deviceManagement/managedDevices":
            return _ok([])
        return _error(404, "itemNotFound")

    def paths(self) -> list[str]:
        return [request.url.path for request in self.requests]


def _ok(values: list[dict[str, Any]]) -> httpx.Response:
    return httpx.Response(200, json={"value": values})


def _error(status: int, code: str) -> httpx.Response:
    return httpx.Response(status, json={"error": {"code": code, "message": "fake tenant"}})


def _live() -> tuple[LiveGraphClient, FakeTenant]:
    tenant = FakeTenant()
    client = LiveGraphClient(token_provider, transport=httpx.MockTransport(unbatch(tenant.handle)))
    return client, tenant


def _at(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone(UTC)


def test_live_picker_lists_the_tenants_disabled_accounts() -> None:
    client, tenant = _live()

    items = list_leavers(client)

    # Most recently offboarded first; an account with no time at all goes last.
    assert [item.upn for item in items] == [REVOKED, LEFT, UNREVOKED, BARE]
    by_upn = {item.upn: item for item in items}
    assert by_upn[LEFT].name == "Ada Left"
    assert by_upn[LEFT].offboarded_at == _at("2026-09-01T17:00:00+00:00")
    assert by_upn[LEFT].hint == "account disabled, left 2026-09-01"
    assert by_upn[REVOKED].offboarded_at == _at("2026-09-20T10:00:00+00:00")
    assert by_upn[REVOKED].hint == "account disabled, no leave date"
    assert by_upn[BARE].offboarded_at is None
    # One listing, filtered by the tenant: no assurance run per user, no writes,
    # and no advanced-query header (`accountEnabled eq false` is a default query).
    assert tenant.paths() == ["/v1.0/users"]
    sent = tenant.requests[0]
    assert sent.url.params["$filter"] == "accountEnabled eq false"
    assert {"employeeLeaveDateTime", "signInSessionsValidFromDateTime"} <= set(
        sent.url.params["$select"].split(",")
    )
    assert "ConsistencyLevel" not in sent.headers
    assert client.write_calls == []


def test_live_picker_lists_every_disabled_account_however_many(monkeypatch) -> None:
    many = {
        f"leaver{n:03d}@leavers.example": {
            "id": f"00000000-0000-4000-8000-{n:012d}",
            "displayName": f"Leaver {n:03d}",
            "userPrincipalName": f"leaver{n:03d}@leavers.example",
            "accountEnabled": False,
            "employeeLeaveDateTime": None,
            "signInSessionsValidFromDateTime": None,
        }
        for n in range(150)
    }
    monkeypatch.setitem(globals(), "USERS", {**USERS, **many})
    client, _ = _live()

    items = list_leavers(client)

    assert len(items) == len([u for u in USERS.values() if not u["accountEnabled"]])
    assert {f"leaver{n:03d}@leavers.example" for n in range(150)} <= {i.upn for i in items}


def test_leaver_without_a_leave_date_is_anchored_on_session_revocation() -> None:
    client, _ = _live()

    report = assure_leaver(client, REVOKED)

    assert report.offboarded_at == _at("2026-09-20T10:00:00+00:00")
    assert report.status == "residual"
    assert report.residual_count == 1
    assert "session revocation time" in report.headline
    by_surface = {surface.surface: surface for surface in report.surfaces}
    assert len(by_surface) == 7
    sessions = by_surface["sessions"]
    assert sessions.status == "removed"
    assert sessions.receipt.evidence == {
        "employeeLeaveDateTime": None,
        "signInSessionsValidFromDateTime": "2026-09-20T10:00:00+00:00",
    }
    assert "no employeeLeaveDateTime" in sessions.receipt.claim
    # Only the successful sign-in after revocation counts.
    signins = by_surface["sign-ins"]
    assert signins.status == "residual"
    assert signins.receipt.claim == "Successful sign-ins after signInSessionsValidFromDateTime"
    assert [s["createdDateTime"] for s in signins.receipt.evidence] == ["2026-09-21T09:00:00Z"]
    assert client.write_calls == []


def test_leave_date_without_session_revocation_leaves_sessions_residual() -> None:
    client, _ = _live()

    report = assure_leaver(client, UNREVOKED)

    assert report.offboarded_at == _at("2026-08-15T17:00:00+00:00")
    sessions = next(s for s in report.surfaces if s.surface == "sessions")
    assert sessions.status == "residual"
    assert sessions.summary == "No session revocation time is recorded."
    assert report.status == "residual"


def test_leaver_with_neither_timestamp_is_incomplete_not_an_error() -> None:
    client, tenant = _live()

    report = assure_leaver(client, BARE)

    assert report.status == "incomplete"
    assert report.offboarded_at is None
    assert report.display_name == "Cy Bare"
    assert [surface.surface for surface in report.surfaces] == [
        "account",
        "group memberships",
        "app assignments",
        "licenses",
        "managed devices",
    ]
    assert report.residual_count == 1  # the remaining group membership
    assert "sessions and sign-ins weren't checked" in report.headline
    # Nothing to compare sign-ins against, so the audit log isn't read.
    assert "/beta/auditLogs/signIns" not in tenant.paths()
    assert client.write_calls == []
    per_event = notifications_for(report, "per_event")
    assert per_event[0].startswith(f"LEAVER INCOMPLETE {BARE}:")
    assert per_event[1].startswith(f"LEAVER RESIDUAL {BARE} · group memberships")
    assert "(incomplete)" in notifications_for(report, "digest")[0]
    assert "INCOMPLETE" in report.render()


def test_live_unknown_leaver_is_not_found() -> None:
    client, _ = _live()

    report = assure_leaver(client, "nobody@leavers.example")

    assert report.status == "not_found"
    assert report.surfaces == []
