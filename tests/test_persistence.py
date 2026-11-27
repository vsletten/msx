"""The file layout stays compatible while domain flows use the injected ports."""

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from live_harness import make_live
from portal_jobs import fleet_result

from msx_agent.m365.context import acting_connection
from msx_agent.monitor.notify import NotificationConfig
from msx_agent.persistence.file import FileBackend
from msx_agent.plan.policy import class_key
from msx_agent.portal.app import create_app
from msx_agent.schedule.model import ScheduleCreate
from msx_agent.store import TenantStore


@pytest.mark.parametrize("identifier", ["a%20b", "x@y"])
@pytest.mark.parametrize(
    "method,route",
    [
        ("GET", "/api/plans/{id}"),
        ("GET", "/api/gates/{id}"),
        ("GET", "/api/patch-exposure/runs/{id}"),
        *[
            ("POST", f"/api/plans/{{id}}/{action}")
            for action in (
                "approve",
                "reject",
                "execute",
                "verify",
                "deployment/poll",
                "steps/0/approve",
            )
        ],
    ],
)
def test_invalid_record_ids_are_missing_not_server_errors(tmp_path, identifier, method, route):
    portal = TestClient(create_app(TenantStore(data_dir=tmp_path)), raise_server_exceptions=False)
    body = {"reason": "test refusal"} if route.endswith("/reject") else {}
    kwargs = {"json": body} if method == "POST" else {}
    response = portal.request(method, route.format(id=identifier), **kwargs)
    assert response.status_code == 404, response.text


def test_portal_and_services_use_the_injected_backend(tmp_path, live_env) -> None:
    # Any surviving direct use of TenantStore's compatibility paths fails here.
    obstruction = tmp_path / "not-a-directory"
    obstruction.write_text("compatibility paths must not be opened")
    backend = FileBackend(tmp_path / "actual", tmp_path / "actual" / "state.json")
    store = TenantStore(
        data_dir=obstruction / "portal",
        state_path=obstruction / "state.json",
        backend=backend,
    )
    live = make_live(tmp_path, store=store)
    portal = live.signed_in()
    assert portal.post("/api/diagnose", json={"upn": "user1@contoso.example"}).status_code == 200
    with live.acting():
        assert store.load_latest_diagnosis().subject == "user1@contoso.example"
    fleet_result(portal, portal.post("/api/fleet/snapshot", json={}))
    with live.acting():
        assert store.load_fleet_snapshot() is not None

    created = portal.post(
        "/api/plans",
        json={"cve_id": "CVE-2026-0001", "days_until_forced_reboot": 1, "judgment": "rules"},
    )
    assert created.status_code == 200, created.text
    plan_id = created.json()["plan_id"]
    plan = store.load(plan_id)
    now = datetime.now(UTC)
    store.approvals().grant(
        class_key(plan), "test-approver", now=now, expires_at=now + timedelta(days=30)
    )
    assert store.approvals().find_active(class_key(plan), now=now) is not None
    assert plan.tenant_id is not None
    for action in ("approve", "execute", "verify"):
        result = portal.post(f"/api/plans/{plan_id}/{action}", json={})
        assert result.status_code == 200, result.text
    assert store.load(plan_id).status.value == "verified"
    assert backend.executions.read()["runs"]
    assert live.tenant._state["groups"]  # the tenant was written, not a local overlay

    store.notifier().save_config(
        NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/msx")
    )
    store.notifier().notify(["Persistence port exercised"])
    assert "Persistence port exercised" in [entry.event for entry in store.notifier().outbox()]
    schedule = store.schedules().add(
        ScheduleCreate(
            timezone="UTC", params={}, cadence="0 2 * * *", created_by="test", enabled=False
        ),
        now=now,
    )
    assert store.schedules().get(schedule.id).id == schedule.id
    assert obstruction.read_text() == "compatibility paths must not be opened"


@pytest.mark.file_backend
def test_file_backend_reads_the_existing_document_layout(tmp_path, monkeypatch) -> None:
    data = tmp_path / "portal"
    data.mkdir()
    state = tmp_path / "tenant_state.json"
    payloads = {
        "execution-runs.json": {"runs": {}, "legacy_schedule_reservations": []},
        "class_approvals.json": {"legacy": {"class_key": "legacy"}},
        "schedules.json": {"schedules": {}, "runs": {}},
    }
    for name, payload in payloads.items():
        (data / name).write_text(json.dumps(payload))
    (data / "notifications_outbox.jsonl").write_text('{"event":"old"}\n')
    state.write_text('{"groups":[]}')
    backend = FileBackend(data, state)
    assert backend.executions.read() == payloads["execution-runs.json"]
    assert backend.grants.read() == payloads["class_approvals.json"]
    assert backend.schedules.read() == payloads["schedules.json"]
    assert backend.outbox.list() == [{"event": "old"}]
    backend.docs.put("gate_drafts", "draft-old", {"status": "draft"})
    reference = backend.docs.reference("gate_drafts", "draft-old")
    assert backend.docs.key("gate_drafts", reference) == "draft-old"
    monkeypatch.chdir(Path(reference).parent)
    assert backend.docs.key("gate_drafts", Path(reference).name) == "draft-old"
    with pytest.raises(ValueError, match="outside its collection"):
        backend.docs.key("gate_drafts", str(data / "draft-old.json"))


@pytest.mark.file_backend
def test_file_mutex_nests_across_repository_instances(tmp_path) -> None:
    # Bound the proof in a subprocess: a non-reentrant flock would hang here.
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from pathlib import Path; from msx_agent.persistence.file import FileBackend; "
            f"p = Path({str(tmp_path)!r}); "
            "a = FileBackend(p, p / 'state.json'); b = FileBackend(p, p / 'state.json'); "
            "exec(\"with a.locks.mutex('execution'):\\n"
            "    with b.locks.mutex('execution'):\\n"
            "        b.grants.write({'nested': True})\"); "
            "assert a.grants.read() == {'nested': True}",
        ],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.file_backend
def test_concurrent_diagnoses_do_not_collide_during_atomic_replacement(
    tmp_path, monkeypatch, live_env
):
    import os
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    live = make_live(tmp_path)
    store = live.store
    portal = live.signed_in()
    connection = store.m365.connections.list()[0]
    rendezvous = Barrier(2, timeout=5)
    replace = os.replace

    def replace_together(source, target):
        if Path(target).name.startswith("access_diagnosis_"):
            rendezvous.wait()
        return replace(source, target)

    monkeypatch.setattr(os, "replace", replace_together)
    with ThreadPoolExecutor(max_workers=2) as workers:
        answers = list(
            workers.map(
                lambda upn: portal.post("/api/diagnose", json={"upn": upn}),
                ["user2@contoso.example", "user1@contoso.example"],
            )
        )
    assert [answer.status_code for answer in answers] == [200, 200]
    token = acting_connection.set(connection)
    try:
        latest = store.load_latest_diagnosis()
    finally:
        acting_connection.reset(token)
    assert latest.subject in {
        "user2@contoso.example",
        "user1@contoso.example",
    }
    assert not list(store.data_dir.glob("*.tmp"))
