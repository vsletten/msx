"""Leaver assurance portal contract and operating loop."""

from fastapi.testclient import TestClient

from msx_agent.portal.app import create_app
from msx_agent.portal.store import PortalStore

RESIDUAL_UPN = "user3@contoso.example"
CLEAN_UPN = "user4@contoso.example"


def _client(tmp_path) -> TestClient:
    return TestClient(create_app(PortalStore(data_dir=tmp_path / "portal")))


def test_leaver_picker_and_get_report_contract(tmp_path) -> None:
    client = _client(tmp_path)

    users = client.get("/api/leaver-assurance/users")
    assert users.status_code == 200
    user_list = users.json()
    assert {user["upn"] for user in user_list} == {RESIDUAL_UPN, CLEAN_UPN}
    users_by_upn = {user["upn"]: user for user in user_list}
    for upn in (RESIDUAL_UPN, CLEAN_UPN):
        assert users_by_upn[upn]["hint"].startswith("account disabled, left ")

    response = client.get(f"/api/leaver-assurance/{RESIDUAL_UPN}")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "residual"
    assert body["residual_count"] == 2
    assert len(body["surfaces"]) == 7
    assert all(surface["receipt"]["call"]["method"] == "GET" for surface in body["surfaces"])


def test_leaver_run_records_per_event_and_digest_notifications(tmp_path) -> None:
    client = _client(tmp_path)
    assert client.get("/api/notifications/outbox").json() == []
    webhook = {"channels": ["webhook"], "webhook_url": "https://hooks.contoso.example/msx"}
    assert client.put("/api/notifications/config", json=webhook).status_code == 200

    per_event = client.post(
        "/api/leaver-assurance/runs",
        json={"upn": RESIDUAL_UPN, "notify": "per_event"},
    )
    assert per_event.status_code == 200
    body = per_event.json()
    assert body["notifications_recorded"] == 2
    assert body["notify_mode"] == "per_event"
    assert len(body["notifications"]) == 2
    assert len(client.get("/api/notifications/outbox").json()) == 2

    digest = client.post(
        "/api/leaver-assurance/runs",
        json={"upn": CLEAN_UPN, "notify": "digest"},
    ).json()
    assert digest["status"] == "clean"
    assert digest["notifications_recorded"] == 1
    assert len(digest["notifications"]) == 1
    outbox = client.get("/api/notifications/outbox").json()
    assert len(outbox) == 3
    assert {entry["status"] for entry in outbox} == {"delivered"}


def test_unknown_leaver_run_is_404(tmp_path) -> None:
    client = _client(tmp_path)
    assert client.get("/api/leaver-assurance/nobody@contoso.example").status_code == 404
    assert (
        client.post(
            "/api/leaver-assurance/runs",
            json={"upn": "nobody@contoso.example"},
        ).status_code
        == 404
    )
