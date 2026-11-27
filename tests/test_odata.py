"""Caller values keep their meaning inside tenant URLs (graph.odata)."""

from datetime import UTC, datetime
from urllib.parse import unquote, unquote_plus

import httpx
import pytest
from fake_graph import FakeGraph, token_provider
from fake_tenant.client import DATA_DIR, FakeTenantClient
from fastapi.testclient import TestClient

from msx_agent.chassis.diagnosis import diagnose_blocked_user
from msx_agent.graph import odata
from msx_agent.graph.live import LiveGraphClient
from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore

QUOTED = "o'brien@contoso.example"


def test_literals_double_quotes_and_segments_stay_one_segment() -> None:
    assert odata.literal("o'brien") == "o''brien"
    assert odata.literal("x' or startswith(userPrincipalName,'a") == (
        "x'' or startswith(userPrincipalName,''a"
    )
    for value in ("../groups", "a/b", "id?$select=x", "a#b", "50%"):
        encoded = odata.segment(value)
        assert not set(encoded) & set("/?#") and unquote(encoded) == value
    guid = "705c034c-034c-705c-4c03-5c704c035c70"
    assert odata.segment(guid) == guid
    assert odata.segment("user1@contoso.example") == "user1@contoso.example"


@pytest.mark.parametrize("value", ["x%27 or deviceName ne %27", "a&$top=999", "a#b", "a+b", "100%"])
def test_a_literal_reaches_the_server_as_itself(value) -> None:
    # Graph decodes the query once: %27 must not come out as a quote, & as a new
    # parameter, # as a fragment or + as a space.
    url = httpx.URL(
        f"https://graph.microsoft.com/v1.0/devices?$filter=id eq '{odata.literal(value)}'"
    )
    params = [unquote_plus(part) for part in url.query.decode().split("&")]
    assert url.fragment == ""
    assert params == [f"$filter=id eq '{value.replace(chr(39), chr(39) * 2)}'"]


@pytest.mark.parametrize("value", ["", ".", ".."])
def test_dot_segments_are_refused(value) -> None:
    with pytest.raises(ValueError, match="not a URL path segment"):
        odata.segment(value)


@pytest.mark.parametrize(
    "value",
    [
        "user1@contoso.example",
        QUOTED,
        "guest_contoso.com#EXT#@contoso.onmicrosoft.com",
        "first.last-2!^~@sub.contoso.example",
    ],
)
def test_entra_upns_are_accepted(value) -> None:
    assert odata.upn(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "user1",
        "user@",
        "../groups@x.example",
        "user1@contoso.example/../../groups",
        "user1@contoso.example?$select=id",
        "user one@contoso.example",
        "user1@contoso.example\n",
        "a@b@contoso.example",
        "x" * 300 + "@contoso.example",
    ],
)
def test_anything_else_is_refused(value) -> None:
    with pytest.raises(ValueError, match="not a user principal name"):
        odata.upn(value)


def test_an_apostrophe_upn_reaches_the_tenant_as_one_literal(tmp_path) -> None:
    class Tenant(FakeTenantClient):
        """The fake tenant, with o'brien as user1's account."""

        def get(self, url: str, purpose: str = "") -> dict:
            if unquote(url.partition("?")[0]).endswith(f"/users/{QUOTED}"):
                return {"id": "26be570a-ae82-4189-b4e2-a37c6808512d"}
            return super().get(url, purpose)

    fake = FakeGraph(Tenant(DATA_DIR, tmp_path / "tenant.json"))
    live = LiveGraphClient(token_provider, transport=fake.transport())
    now = datetime(2026, 10, 15, 18, tzinfo=UTC)
    diagnosis = diagnose_blocked_user(live, QUOTED, now=now)
    assert diagnosis.subject == QUOTED
    sent = [unquote(request.url.raw_path.decode()) for request in fake.requests]
    assert f"/v1.0/users/{QUOTED}?$select=id" in sent
    risky = (
        "/v1.0/identityProtection/riskyUsers"
        "?$filter=userPrincipalName eq 'o''brien@contoso.example'"
    )
    assert risky in sent
    assert f"/v1.0/users/{QUOTED}/licenseDetails" in sent
    assert b"/users/o%27brien@" in fake.requests[-1].url.raw_path  # one path segment


def test_the_fake_tenant_reads_encoded_requests_like_plain_ones(tmp_path) -> None:
    client = FakeTenantClient(DATA_DIR, tmp_path / "tenant.json")
    upn = "user1@contoso.example"
    plain = diagnose_blocked_user(client, upn)
    encoded = client.get(
        "https://graph.microsoft.com/v1.0/users/user1%40contoso.example/licenseDetails"
    )
    assert encoded == client.get(f"https://graph.microsoft.com/v1.0/users/{upn}/licenseDetails")
    assert plain.findings


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("post", "/api/diagnose", {"upn": "user1@contoso.example/../../groups"}),
        ("post", "/api/compliance-rescue/plans", {"upn": "user1"}),
        ("post", "/api/leaver-assurance/runs", {"upn": "x@y.example?$select=id"}),
    ],
)
def test_portal_refuses_a_malformed_upn_before_any_graph_call(tmp_path, method, path, body) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    portal = TestClient(create_app(store))
    response = getattr(portal, method)(path, json=body)
    assert response.status_code == 422, response.text
    assert "not a user principal name" in response.text


def test_guid_accepts_only_the_guid_form_and_lower_cases_it() -> None:
    assert odata.guid("0F3C9A1E-5B7D-4E2A-9C6F-1A2B3C4D5E6F") == (
        "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f"
    )
    for value in (
        "win32-app",
        "0f3c9a1e5b7d4e2a9c6f1a2b3c4d5e6f",
        "{0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f}",
        "0f3c9a1e-5b7d-4e2a-9c6f-1a2b3c4d5e6f' or '1'='1",
        "",
    ):
        with pytest.raises(ValueError, match="app_id must be a GUID"):
            odata.guid(value, "app_id")
