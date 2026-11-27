"""Inventory sync: Intune's devices kept in msx (fleet.inventory).

docs/inventory-sync-design.md; each test names the rule (INV-n) it proves. The ask
(2026-10-27): a continuous Intune inventory export and sync.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import fake_defender
import httpx
import pytest
from fake_defender import FakeDefender
from fake_exports import LINK, REQUESTED, SIGNATURE, FakeExports, zipped
from fake_graph import token_provider
from live_harness import make_live

from msx_agent.fleet import inventory
from msx_agent.graph.live import GraphRequestError, LiveGraphClient
from msx_agent.hosting import IDLE_CEILING, POLL_SECONDS
from msx_agent.portal.store import PortalStore
from msx_agent.workflow import workflow_events

NOW = datetime(2026, 10, 27, 15, tzinfo=UTC)
HEADERS = list(inventory.DEVICE_COLUMNS.values())
# Defender's two datasets, which a pass keeps too (empty unless a test fills them).
DEFENDER = 2


def _device(device_id: str, name: str, **columns: str) -> dict[str, str]:
    """A row of the All devices export, as its headers name the columns."""
    row = {header: "" for header in HEADERS}
    row.update(
        {
            "Device ID": device_id,
            "Device name": name,
            "Microsoft Entra Device ID": f"aad-{device_id}",
            "OS": "Windows",
            "OS version": "10.0.26100.6899",
            "Last check-in": "2026-10-27 14:02:11.0000000",
            "Compliance": "Compliant",
            "Primary user UPN": f"{name.casefold()}@contoso.example",
        }
    )
    row.update(columns)
    return row


class Clock:
    """The pass's clock, and the worker's wait between looks at the job, which moves
    the clock on by ``step`` (none, unless a test needs time to pass)."""

    def __init__(self, now: datetime = NOW, step: timedelta = timedelta(0)) -> None:
        self.now = now
        self.step = step
        self.waits: list[float] = []

    def __call__(self) -> datetime:
        return self.now

    def wait(self, seconds: float) -> bool:
        # As threading.Event.wait: waiting 0 s only asks whether the worker is stopping.
        if seconds == 0:
            return False
        self.waits.append(seconds)
        self.now += self.step
        return False


@pytest.fixture
def defender() -> FakeDefender:
    """Defender's exports, empty unless a test fills them."""
    return FakeDefender(now=NOW)


@pytest.fixture
def syncing(live_env, tmp_path, defender):
    """A deployment on the fake tenant whose inventory ADMIN syncs, with Intune's export
    holding two devices."""
    exports = FakeExports(rows=[_device("d-1", "PC-ONE"), _device("d-2", "PC-TWO")])
    live = make_live(tmp_path, exports=exports, defender=defender)
    connection = live.connect()
    inventory.keep(
        live.store.backend, connection.tenant_id, str(connection.person_id), "Admin", NOW
    )
    return live, connection.tenant_id, exports


def _pass(live, clock: Clock | None = None) -> int:
    clock = clock or Clock()
    return inventory.sync_all(live.store, wait=clock.wait, clock=clock)


def _devices(live, tenant: str) -> dict[str, dict[str, Any]]:
    return live.store.backend.inventory.rows(tenant, inventory.DEVICES)


def _state(live, tenant: str) -> inventory.Dataset:
    current = inventory.sync(live.store.backend, tenant)
    assert current is not None
    return current.datasets[inventory.DEVICES]


# -- INV-2: what msx asks Intune for ------------------------------------------


def test_inv2_the_export_asks_for_devices_with_inventory_as_csv_with_the_chosen_columns(
    syncing,
) -> None:
    live, tenant, exports = syncing

    assert _pass(live) == 1 + DEFENDER

    assert exports.jobs == [
        {
            "reportName": "DevicesWithInventory",
            "format": "csv",
            "select": list(inventory.DEVICE_COLUMNS),
        }
    ]
    devices = _devices(live, tenant)
    assert sorted(devices) == ["d-1", "d-2"]
    assert devices["d-1"]["Device name"] == "PC-ONE"
    assert set(devices["d-1"]) == set(HEADERS)  # jsonb keeps no key order


def test_inv2_a_column_msx_did_not_ask_for_is_not_kept(syncing) -> None:
    live, tenant, exports = syncing
    exports.headers = [*HEADERS, "IMEI", "Wi-Fi MAC"]
    exports.rows = [{**_device("d-1", "PC-ONE"), "IMEI": "35-209900-176148-1", "Wi-Fi MAC": "x"}]

    _pass(live)

    assert set(_devices(live, tenant)["d-1"]) == set(HEADERS)


def test_inv2_a_header_missing_from_the_export_fails_the_read_naming_it(syncing) -> None:
    live, tenant, exports = syncing
    exports.headers = [header for header in HEADERS if header != "Serial number"]

    assert _pass(live) == DEFENDER

    state = _state(live, tenant)
    assert state.kept is None
    assert state.failed is not None
    assert state.failed.error == (
        "Intune's export of devices has no column Serial number; "
        "the columns it had that msx didn't ask for: none"
    )


def test_inv2_the_exports_former_header_for_the_entra_device_id_is_read_as_it(syncing) -> None:
    """the pilot tenant, 2026-10-28: the export said "Azure AD Device ID" where Learn's table
    says "Microsoft Entra Device ID" (ReferenceId). msx reads either, and keeps Learn's."""
    live, tenant, exports = syncing
    exports.headers = [
        "Azure AD Device ID" if header == "Microsoft Entra Device ID" else header
        for header in HEADERS
    ]
    exports.rows = [
        {
            ("Azure AD Device ID" if k == "Microsoft Entra Device ID" else k): v
            for k, v in row.items()
        }
        for row in exports.rows
    ]

    assert _pass(live) == 1 + DEFENDER

    devices = _devices(live, tenant)
    assert devices["d-1"]["Microsoft Entra Device ID"] == "aad-d-1"
    assert set(devices["d-1"]) == set(HEADERS)


def test_inv2_a_missing_header_names_the_columns_the_export_had_instead(syncing) -> None:
    """A header Learn names one way and the export another: the failure says what the
    export had in its place (how the pilot tenant's "Azure AD Device ID" was found)."""
    live, tenant, exports = syncing
    renamed = [
        "Renamed device ID" if header == "Microsoft Entra Device ID" else header
        for header in HEADERS
    ]
    exports.headers = renamed
    exports.rows = [
        {
            ("Renamed device ID" if k == "Microsoft Entra Device ID" else k): v
            for k, v in row.items()
        }
        for row in exports.rows
    ]

    _pass(live)

    assert _state(live, tenant).failed.error == (
        "Intune's export of devices has no column Microsoft Entra Device ID; "
        "the columns it had that msx didn't ask for: Renamed device ID"
    )


def test_inv2_an_export_of_more_than_one_file_fails_the_read(syncing) -> None:
    live, tenant, exports = syncing
    import io
    import zipfile

    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("a.csv", ",".join(HEADERS))
        archive.writestr("b.csv", ",".join(HEADERS))
    exports.file = data.getvalue()

    _pass(live)

    assert "held 2 files" in str(_state(live, tenant).failed)


# -- INV-8: waiting for the export --------------------------------------------


def test_inv8_msx_looks_at_the_job_every_poll_until_it_completes(syncing) -> None:
    live, tenant, exports = syncing
    exports.statuses = ["notStarted", "inProgress", "completed"]
    clock = Clock()

    _pass(live, clock)

    assert exports.looks == 3
    assert clock.waits == [POLL_SECONDS] * 3
    assert len(_devices(live, tenant)) == 2


def test_inv8_a_failed_job_keeps_the_previous_devices(syncing) -> None:
    live, tenant, exports = syncing
    _pass(live)
    first = _state(live, tenant).kept
    exports.statuses = ["inProgress", "failed"]

    assert _pass(live, Clock(NOW + inventory.CADENCE)) == DEFENDER

    state = _state(live, tenant)
    assert state.kept == first
    assert state.failed is not None
    assert state.failed.error == "Intune's export of devices failed"
    assert sorted(_devices(live, tenant)) == ["d-1", "d-2"]


def test_inv8_a_job_still_running_when_the_next_pass_is_due_is_given_up(syncing) -> None:
    live, tenant, exports = syncing
    _pass(live)
    exports.statuses = ["inProgress"]
    clock = Clock(NOW + inventory.CADENCE, step=timedelta(hours=1))

    _pass(live, clock)

    state = _state(live, tenant)
    assert state.failed is not None
    assert "still running when the next pass came due" in state.failed.error
    assert len(clock.waits) == 6  # an hour a look, given up 6 hours in
    assert sorted(_devices(live, tenant)) == ["d-1", "d-2"]


def test_inv8_a_completed_job_without_a_file_fails_the_read(syncing) -> None:
    live, tenant, exports = syncing
    exports.url = None

    _pass(live)

    assert _state(live, tenant).failed.error == (
        "Intune's export of devices completed without a file"
    )


def test_inv8_a_stopping_worker_ends_the_wait_keeping_nothing(syncing) -> None:
    live, tenant, exports = syncing

    count = inventory.sync_all(live.store, wait=lambda _seconds: True, clock=lambda: NOW)

    assert count == 0
    assert exports.downloads == []
    state = inventory.sync(live.store.backend, tenant)
    assert state is not None and state.paused is None
    assert state.datasets == {}  # no failure recorded: the next pass reads it


# -- INV-7: the export's file -------------------------------------------------


def test_inv7_the_download_carries_no_microsoft_token(syncing) -> None:
    live, _tenant, exports = syncing

    _pass(live)

    (download,) = exports.downloads
    assert str(download.url) == LINK
    assert "Authorization" not in download.headers


@pytest.mark.parametrize(
    "url",
    [
        "http://amsua0702repexpstorage.blob.core.windows.net/x/report.zip?sig=s",
        "https://exports.contoso.example/x/report.zip?sig=s",
        "https://amsua0702repexpstorage.blob.core.windows.net.contoso.example/report.zip",
        "https://someone@amsua0702repexpstorage.blob.core.windows.net/x/report.zip",
        "https://amsua0702repexpstorage.blob.core.windows.net:8443/x/report.zip",
        "https://graph.microsoft.com/v1.0/me",
    ],
)
def test_inv7_a_link_other_than_https_to_blob_storage_is_refused(syncing, url) -> None:
    live, tenant, exports = syncing
    exports.url = url

    _pass(live)

    assert exports.downloads == []
    assert _state(live, tenant).failed.error == (
        "refusing a download: not an HTTPS link to Azure blob storage"
    )
    assert _devices(live, tenant) == {}


def test_inv7_a_redirect_is_not_followed(syncing) -> None:
    live, tenant, exports = syncing
    exports.file_status = 302

    _pass(live)

    assert len(exports.downloads) == 1
    assert "302" in _state(live, tenant).failed.error


def test_inv7_the_links_query_never_reaches_a_log_line(syncing, caplog) -> None:
    live, _tenant, _exports = syncing
    caplog.set_level(logging.DEBUG)

    _pass(live)

    lines = [record.getMessage() for record in caplog.records]
    assert any("download GET" in line for line in lines)
    assert not [line for line in lines if "sig=" in line or SIGNATURE in line]


def test_inv7_a_file_over_the_cap_fails_the_read() -> None:
    def storage(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * 2048)

    client = LiveGraphClient(
        token_provider, transport=httpx.MockTransport(storage), max_response_bytes=1024
    )

    with pytest.raises(GraphRequestError) as raised:
        client.download(LINK)

    assert raised.value.code == "responseTooLarge"


# -- INV-1: who it acts as ----------------------------------------------------


def test_inv1_an_operator_turns_the_sync_on_from_the_fleet_page_and_stops_it(
    live_env, tmp_path
) -> None:
    live = make_live(tmp_path)
    operator = live.signed_in("operator@ops.example", roles=["MSX.Operator"])

    assert operator.get("/api/fleet/inventory").json()["keeping"] is False
    on = operator.put("/api/fleet/inventory", json={"keep": True})
    assert on.status_code == 200, on.text
    assert on.json()["keeping"] is True
    assert on.json()["syncer"]["name"]
    assert on.json()["syncer"]["paused"] is None

    off = operator.put("/api/fleet/inventory", json={"keep": False})
    assert off.status_code == 200, off.text
    assert off.json()["keeping"] is False


def test_inv1_viewers_cannot_turn_the_sync_on(live_env, tmp_path) -> None:
    live = make_live(tmp_path)
    viewer = live.signed_in(roles=["MSX.Viewer"])

    assert viewer.put("/api/fleet/inventory", json={"keep": True}).status_code == 403
    assert viewer.put("/api/fleet/inventory", json={"keep": False}).status_code == 403


def test_inv1_without_a_microsoft_sign_in_the_route_refuses(live_env, tmp_path) -> None:
    live = make_live(tmp_path)
    assert live.browser().get("/api/fleet/inventory").status_code == 409


def test_inv1_it_pauses_when_its_person_is_no_longer_signed_in(syncing) -> None:
    live, tenant, exports = syncing
    inventory.keep(
        live.store.backend, tenant, "00000000-0000-4000-8000-000000000001", "Gone Person", NOW
    )

    assert _pass(live) == 0

    assert exports.jobs == []
    paused = inventory.sync(live.store.backend, tenant).paused
    assert paused and "Gone Person is no longer signed in to Microsoft" in paused
    assert inventory.next_due(live.store.backend) is None


def test_inv1_it_pauses_when_its_person_loses_the_operator_role(live_env, tmp_path) -> None:
    exports = FakeExports(rows=[_device("d-1", "PC-ONE")])
    live = make_live(tmp_path, exports=exports)
    viewer = live.connect("viewer@ops.example", roles=["MSX.Viewer"])
    inventory.keep(live.store.backend, viewer.tenant_id, str(viewer.person_id), "Vee", NOW)

    assert _pass(live) == 0

    assert exports.jobs == []
    assert inventory.sync(live.store.backend, viewer.tenant_id).paused == (
        "Vee no longer has msx's Operator role, which the inventory sync needs."
    )


def test_inv1_it_pauses_when_microsoft_refuses_its_person(syncing) -> None:
    live, tenant, exports = syncing
    exports.refuse = 401

    assert _pass(live) == 0

    paused = inventory.sync(live.store.backend, tenant).paused
    assert paused and paused.startswith("Microsoft refused the inventory sync as Admin")
    assert inventory.next_due(live.store.backend) is None
    assert _devices(live, tenant) == {}


def test_inv1_a_dataset_microsoft_refuses_fails_that_read_not_the_sync(syncing, defender) -> None:
    """A 403 refuses one dataset (Defender can refuse a person Intune lets read, and a
    tenant can lose Defender and keep Intune): that read fails and is tried again, and
    the other datasets are kept."""
    live, tenant, exports = syncing
    defender.refuse[fake_defender.VULNERABILITIES] = 403

    assert _pass(live) == 2

    current = inventory.sync(live.store.backend, tenant)
    assert current.paused is None
    failed = current.datasets[inventory.VULNERABILITIES].failed
    assert failed is not None and "403" in failed.error
    assert sorted(_devices(live, tenant)) == ["d-1", "d-2"]
    assert inventory.next_due(live.store.backend) == NOW + inventory.RETRY_AFTER


def test_inv1_a_stop_during_a_pass_keeps_nothing(syncing) -> None:
    live, tenant, exports = syncing

    def stop_while_waiting(_seconds: float) -> bool:
        inventory.stop(live.store.backend, tenant)
        return False

    assert inventory.sync_all(live.store, wait=stop_while_waiting, clock=lambda: NOW) == 0

    assert len(exports.downloads) == 1  # it read the file, then kept none of it
    assert inventory.sync(live.store.backend, tenant) is None
    assert _devices(live, tenant) == {}
    assert live.store.backend.inventory.changes(tenant, NOW - timedelta(days=1)) == []


def test_inv1_a_pass_under_someone_who_turned_it_on_again_keeps_nothing(syncing) -> None:
    live, tenant, _exports = syncing
    other = live.connect("operator@ops.example", roles=["MSX.Operator"])

    def turned_on_again(_seconds: float) -> bool:
        inventory.keep(live.store.backend, tenant, str(other.person_id), "Otto", NOW)
        return False

    assert inventory.sync_all(live.store, wait=turned_on_again, clock=lambda: NOW) == 0

    current = inventory.sync(live.store.backend, tenant)
    assert current.name == "Otto"
    assert current.datasets == {}
    assert _devices(live, tenant) == {}


def test_inv1_no_tenant_no_read(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    inventory.keep(store.backend, "tenant-a", "person", "Someone", NOW)
    assert inventory.sync_all(store, wait=lambda _s: False, clock=lambda: NOW) == 0


def test_inv1_stopping_twice_still_stops(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    inventory.keep(store.backend, "tenant-a", "person", "Someone", NOW)
    inventory.stop(store.backend, "tenant-a")
    inventory.stop(store.backend, "tenant-a")
    assert inventory.sync(store.backend, "tenant-a") is None


# -- INV-5: the cadence -------------------------------------------------------


def test_inv5_the_next_pass_is_six_hours_after_the_last(syncing) -> None:
    live, _tenant, exports = syncing
    _pass(live)
    assert inventory.next_due(live.store.backend) == NOW + inventory.CADENCE

    assert _pass(live, Clock(NOW + timedelta(hours=5, minutes=59))) == 0
    assert len(exports.jobs) == 1

    assert _pass(live, Clock(NOW + inventory.CADENCE)) == 1 + DEFENDER
    assert len(exports.jobs) == 2


def test_inv5_a_failed_read_is_tried_again_an_hour_later(syncing) -> None:
    live, _tenant, exports = syncing
    exports.statuses = ["failed"]

    _pass(live)

    assert inventory.next_due(live.store.backend) == NOW + inventory.RETRY_AFTER


def test_inv5_each_pass_records_its_requests_rows_and_seconds(syncing) -> None:
    live, tenant, _exports = syncing

    _pass(live)

    kept = _state(live, tenant).kept
    assert kept is not None
    # The export request, two looks at the job, and the file.
    assert (kept.requests, kept.rows) == (4, 2)
    assert kept.seconds >= 0


def test_inv5_the_loop_waits_on_the_export_then_sleeps_until_the_next_pass(
    syncing, monkeypatch
) -> None:
    live, _tenant, _exports = syncing
    from msx_agent.m365 import runtime

    monkeypatch.setattr(runtime, "install_m365", lambda store: store.m365)
    monkeypatch.setattr(live.store.backend, "close", lambda: None)

    class OnePass:
        def __init__(self) -> None:
            self.waits: list[float] = []

        def is_set(self) -> bool:
            return IDLE_CEILING in self.waits

        def wait(self, seconds: float) -> bool:
            if seconds:  # waiting 0 s only asks whether the worker is stopping
                self.waits.append(seconds)
            return False

    stop = OnePass()
    inventory.run(lambda: live.store, stop)  # type: ignore[arg-type]

    # Two looks at the job, then the next pass is 6 hours off: the loop's ceiling.
    assert stop.waits == [POLL_SECONDS, POLL_SECONDS, IDLE_CEILING]


# -- INV-9 and INV-10: what's kept, and what changed --------------------------


def test_inv10_the_first_read_is_the_baseline(syncing) -> None:
    live, tenant, _exports = syncing

    _pass(live)

    assert _state(live, tenant).kept.changes == 0
    assert live.store.backend.inventory.changes(tenant, NOW - timedelta(days=1)) == []


def test_inv10_added_removed_and_changed_devices_are_kept_as_changes(syncing) -> None:
    live, tenant, exports = syncing
    _pass(live)
    exports.rows = [
        _device(
            "d-1",
            "PC-ONE",
            Compliance="Noncompliant",
            **{"Last check-in": "2026-10-27 20:40:00.0000000"},
        ),
        _device("d-3", "PC-THREE"),
    ]
    later = NOW + inventory.CADENCE

    _pass(live, Clock(later))

    changes = live.store.backend.inventory.changes(tenant, NOW)
    assert sorted((c["key"], c["change"]) for c in changes) == [
        ("d-1", "changed"),
        ("d-2", "removed"),
        ("d-3", "added"),
    ]
    (changed,) = [c for c in changes if c["change"] == "changed"]
    assert changed["doc"]["columns"] == ["Compliance"]
    assert changed["doc"]["before"] == {"Compliance": "Compliant"}
    assert all(c["dataset"] == inventory.DEVICES for c in changes)
    assert datetime.fromisoformat(changes[0]["at"]) == later
    assert _state(live, tenant).kept.changes == 3
    assert sorted(_devices(live, tenant)) == ["d-1", "d-3"]


def test_inv10_a_check_in_alone_is_not_a_change(syncing) -> None:
    live, tenant, exports = syncing
    _pass(live)
    exports.rows = [
        _device("d-1", "PC-ONE", **{"Last check-in": "2026-10-27 20:40:00.0000000"}),
        _device("d-2", "PC-TWO"),
    ]

    _pass(live, Clock(NOW + inventory.CADENCE))

    assert live.store.backend.inventory.changes(tenant, NOW) == []
    # The kept row still moves on: it's what Intune said last.
    assert _devices(live, tenant)["d-1"]["Last check-in"] == "2026-10-27 20:40:00.0000000"


def test_inv10_an_enrollment_date_given_to_another_precision_is_not_a_change(syncing) -> None:
    # the pilot tenant, 2026-10-28: the export gave one device's Enrollment date to the whole
    # second (.0000000) on one read and to 100 ns on the next, and back on the third.
    live, tenant, exports = syncing
    enrolled = "Enrollment date"
    exports.rows = [_device("d-1", "PC-ONE", **{enrolled: "2026-03-02 17:04:11.0000000"})]
    _pass(live)
    exports.rows = [_device("d-1", "PC-ONE", **{enrolled: "2026-03-02 17:04:11.4512345"})]

    _pass(live, Clock(NOW + inventory.CADENCE))

    assert live.store.backend.inventory.changes(tenant, NOW) == []
    assert _devices(live, tenant)["d-1"][enrolled] == "2026-03-02 17:04:11.4512345"

    # Another second is a change, and so is a column beside it.
    exports.rows = [
        _device(
            "d-1", "PC-ONE", Compliance="Noncompliant", **{enrolled: "2026-03-02 17:04:12.0000000"}
        )
    ]
    _pass(live, Clock(NOW + 2 * inventory.CADENCE))

    (changed,) = live.store.backend.inventory.changes(tenant, NOW)
    assert changed["doc"]["columns"] == ["Compliance", enrolled]
    assert changed["doc"]["before"] == {
        "Compliance": "Compliant",
        enrolled: "2026-03-02 17:04:11.4512345",
    }


def test_inv10_changes_older_than_30_days_are_pruned(syncing) -> None:
    live, tenant, exports = syncing
    _pass(live)
    exports.rows = [_device("d-1", "PC-ONE")]
    _pass(live, Clock(NOW + inventory.CADENCE))
    assert len(live.store.backend.inventory.changes(tenant, NOW)) == 1

    exports.rows = [_device("d-1", "PC-ONE"), _device("d-4", "PC-FOUR")]
    month_on = NOW + inventory.CADENCE + inventory.CHANGES_KEPT + timedelta(minutes=1)
    _pass(live, Clock(month_on))

    changes = live.store.backend.inventory.changes(tenant, NOW)
    assert [(c["key"], c["change"]) for c in changes] == [("d-4", "added")]


def test_inv9_a_read_that_fails_keeps_the_rows_and_their_time(syncing) -> None:
    live, tenant, exports = syncing
    _pass(live)
    before = (_devices(live, tenant), _state(live, tenant).kept)
    exports.file_status = 500

    _pass(live, Clock(NOW + inventory.CADENCE))

    assert (_devices(live, tenant), _state(live, tenant).kept) == before
    assert live.store.backend.inventory.changes(tenant, NOW) == []


# -- INV-11: how old it is ----------------------------------------------------


def test_inv11_the_status_says_when_intune_was_asked_and_when_msx_read_it(syncing) -> None:
    live, tenant, _exports = syncing
    _pass(live)

    devices = inventory.status(live.store.backend, tenant, NOW)["datasets"]["devices"]

    assert datetime.fromisoformat(devices["produced_at"]) == datetime.fromisoformat(REQUESTED)
    assert devices["produced"] == "requested"
    assert datetime.fromisoformat(devices["read_at"]) == NOW
    assert datetime.fromisoformat(devices["next_at"]) == NOW + inventory.CADENCE
    assert devices["rows"] == 2
    assert devices["error"] is None


def test_inv11_before_the_first_read_it_gives_the_time_the_worker_starts_by(tmp_path) -> None:
    store = PortalStore(data_dir=tmp_path / "portal")
    inventory.keep(store.backend, "tenant-a", "person", "Someone", NOW)

    status = inventory.status(store.backend, "tenant-a", NOW)

    assert status["keeping"] is True
    assert status["cadence_hours"] == 6
    assert status["changes_kept_days"] == 30
    devices = status["datasets"]["devices"]
    assert devices["rows"] is None
    assert datetime.fromisoformat(devices["next_at"]) == NOW + timedelta(seconds=IDLE_CEILING)


def test_inv11_a_failed_read_shows_its_error_until_a_read_finishes(syncing) -> None:
    live, tenant, exports = syncing
    exports.statuses = ["failed"]
    _pass(live)
    status = inventory.status(live.store.backend, tenant, NOW)["datasets"]["devices"]
    assert status["error"] == "Intune's export of devices failed"
    assert datetime.fromisoformat(status["next_at"]) == NOW + inventory.RETRY_AFTER

    exports.statuses = ["completed"]
    _pass(live, Clock(NOW + inventory.RETRY_AFTER))

    status = inventory.status(live.store.backend, tenant, NOW)["datasets"]["devices"]
    assert status["error"] is None
    assert status["rows"] == 2


def test_parse_devices_reads_the_zipped_csv() -> None:
    rows = [_device("d-1", "PC-ONE, the first")]
    devices = inventory.parse_devices(zipped(HEADERS, rows))
    assert devices["d-1"]["Device name"] == "PC-ONE, the first"


# -- review fixes -----------------------------------------------------------


def test_inv1_a_pass_another_worker_finished_first_keeps_nothing(syncing) -> None:
    """Two workers (a rollout's old and new pod) read the same due sync: the second
    commit is refused, so rows aren't replaced with its read nor changes doubled."""
    live, tenant, exports = syncing
    _pass(live)
    exports.rows = [_device("d-1", "PC-ONE"), _device("d-2", "PC-TWO"), _device("d-3", "PC-3")]
    later = NOW + inventory.CADENCE
    other: list[int] = []

    def the_other_worker_finishes(_seconds: float) -> bool:
        if not other:
            other.append(inventory.sync_all(live.store, wait=lambda _s: False, clock=lambda: later))
        return False

    assert inventory.sync_all(live.store, wait=the_other_worker_finishes, clock=lambda: later) == 0

    assert other == [1 + DEFENDER]
    assert len(exports.jobs) == 3  # each worker asked; one of them kept its read
    changes = live.store.backend.inventory.changes(tenant, NOW)
    assert [(c["key"], c["change"]) for c in changes] == [("d-3", "added")]
    assert _state(live, tenant).kept.read_at == later


def test_inv7_storage_refusing_the_link_fails_the_read_without_pausing(syncing) -> None:
    """A 403 from blob storage (an expired signature, say) is about the file, not the
    person: the read fails and is tried again, and the sync isn't paused."""
    live, tenant, exports = syncing
    exports.file_status = 403

    assert _pass(live) == DEFENDER

    current = inventory.sync(live.store.backend, tenant)
    assert current.paused is None
    assert current.datasets["devices"].failed.error.startswith("The export's file didn't download")
    assert inventory.next_due(live.store.backend) == NOW + inventory.RETRY_AFTER


def test_inv7_a_busy_storage_answer_is_asked_again_as_a_read_is() -> None:
    answers = [
        httpx.Response(503, headers={"Retry-After": "2"}),
        httpx.Response(200, content=b"zip"),
    ]
    sent: list[httpx.Request] = []

    def storage(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return answers.pop(0)

    slept: list[float] = []
    client = LiveGraphClient(
        token_provider, transport=httpx.MockTransport(storage), sleep=slept.append
    )

    assert client.download(LINK) == b"zip"
    assert slept == [2.0]
    assert len(sent) == 2
    assert all("Authorization" not in request.headers for request in sent)


def test_inv9_a_commit_that_fails_is_recorded_and_keeps_the_rows(syncing, monkeypatch) -> None:
    """A commit the database refuses is a failed read the page names, tried again an
    hour later: not an error that escapes the pass and asks Intune again at once."""
    live, tenant, exports = syncing
    _pass(live)
    before = _devices(live, tenant)

    def refuse(*_args, **_kwargs):
        raise RuntimeError("the database refused the rows")

    monkeypatch.setattr(live.store.backend.inventory, "replace", refuse)
    later = NOW + inventory.CADENCE

    assert _pass(live, Clock(later)) == 0

    state = _state(live, tenant)
    assert state.failed.error == "the database refused the rows"
    assert state.failed.requests == 4  # what the read cost, kept for INV-5
    assert _devices(live, tenant) == before
    assert inventory.next_due(live.store.backend) == later + inventory.RETRY_AFTER


def test_inv2_a_device_listed_twice_or_without_an_id_fails_the_read() -> None:
    twice = zipped(HEADERS, [_device("d-1", "PC-ONE"), _device("d-1", "PC-AGAIN")])
    with pytest.raises(inventory.InventoryReadFailed, match="lists a Device ID more than once"):
        inventory.parse_devices(twice)
    blank = zipped(HEADERS, [_device("", "PC-NONE")])
    with pytest.raises(inventory.InventoryReadFailed, match="a row without a Device ID"):
        inventory.parse_devices(blank)


def test_inv2_a_nul_in_a_column_is_dropped_so_postgres_can_keep_the_row() -> None:
    devices = inventory.parse_devices(zipped(HEADERS, [_device("d-1", "PC\x00ONE")]))
    assert devices["d-1"]["Device name"] == "PCONE"


def test_inv10_changes_are_pruned_while_the_sync_is_paused(syncing) -> None:
    live, tenant, exports = syncing
    _pass(live)
    exports.rows = [_device("d-1", "PC-ONE")]
    _pass(live, Clock(NOW + inventory.CADENCE))
    assert len(live.store.backend.inventory.changes(tenant, NOW)) == 1
    inventory.keep(
        live.store.backend, tenant, "00000000-0000-4000-8000-000000000001", "Gone Person", NOW
    )
    _pass(live)  # pauses: Gone Person isn't signed in

    month_on = NOW + inventory.CADENCE + inventory.CHANGES_KEPT + timedelta(minutes=1)
    _pass(live, Clock(month_on))

    assert inventory.sync(live.store.backend, tenant).paused
    assert live.store.backend.inventory.changes(tenant, NOW) == []


def _events(out: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in out.splitlines() if line.startswith('{"msx":"event"')]


def test_each_step_of_the_sync_is_a_workflow_event_without_the_person(syncing, capsys) -> None:
    live, tenant, exports = syncing
    capsys.readouterr()
    with workflow_events():
        _pass(live)
        exports.statuses = ["failed"]
        _pass(live, Clock(NOW + inventory.CADENCE))
        inventory.stop(live.store.backend, tenant)
    out = capsys.readouterr().out

    events = _events(out)
    assert [(e["name"], e["status"], e["attrs"].get("dataset")) for e in events] == [
        ("inventory.read", "ok", "devices"),
        ("inventory.read", "ok", "vulnerabilities"),
        ("inventory.read", "ok", "software"),
        ("inventory.read", "failed", "devices"),
        ("inventory.read", "ok", "vulnerabilities"),
        ("inventory.read", "ok", "software"),
        ("inventory.stopped", "ok", None),
    ]
    assert {e["entity"] for e in events} == {events[0]["entity"]}
    assert events[0]["entity"].startswith("inventory:")
    assert events[0]["related"] == [f"tenant:{tenant}"]
    assert events[0]["attrs"] == {"dataset": "devices", "rows": 2, "changes": 0}
    assert "Admin" not in out and "PC-ONE" not in out


def test_turning_the_sync_on_and_a_pause_are_workflow_events(live_env, tmp_path, capsys) -> None:
    live = make_live(tmp_path)
    operator = live.signed_in("operator@ops.example", roles=["MSX.Operator"])
    capsys.readouterr()

    assert operator.put("/api/fleet/inventory", json={"keep": True}).status_code == 200
    status = operator.get("/api/fleet/inventory").json()
    with workflow_events():
        current = inventory.sync(live.store.backend, live.connect().tenant_id)
        inventory._pause(live.store.backend, current, "paused for the test")

    names = [(e["name"], e["status"]) for e in _events(capsys.readouterr().out)]
    assert names == [("inventory.started", "ok"), ("inventory.paused", "failed")]
    assert status["keeping"] is True


def test_inv9_a_failure_naming_a_nul_is_still_recorded(syncing) -> None:
    """Postgres can't keep a NUL in jsonb text: the failure drops it rather than failing
    to be recorded."""
    live, tenant, exports = syncing
    exports.headers = [h for h in HEADERS if h != "Serial number"] + ["Odd\x00column"]

    _pass(live)

    assert _state(live, tenant).failed.error.endswith("didn't ask for: Oddcolumn")


def test_inv2_the_failure_names_at_most_ten_unexpected_columns_of_bounded_length() -> None:
    headers = [h for h in HEADERS if h != "Serial number"] + [f"x{i}" * 40 for i in range(50)]
    with pytest.raises(inventory.InventoryReadFailed) as raised:
        inventory.parse_devices(zipped(headers, []))
    named = str(raised.value).split("didn't ask for: ")[1].split(", ")
    assert len(named) == inventory.UNEXPECTED_HEADERS
    assert all(len(name) <= inventory.UNEXPECTED_HEADER_CHARS for name in named)


# -- INV-3, INV-4, INV-6: Defender's vulnerabilities and software --------------

V1 = fake_defender.vulnerability("m-1", "chrome", "130.0.1", "CVE-2026-0001")
V2 = fake_defender.vulnerability("m-1", "edge", "130.0.2", "CVE-2026-0002")
V3 = fake_defender.vulnerability("m-2", "chrome", "130.0.1", "CVE-2026-0001")
LATER = NOW + inventory.CADENCE


def _vkey(record: dict[str, Any]) -> str:
    """A vulnerability's key: Learn's unique combination, as a JSON list."""
    return json.dumps([record[column] for column in inventory.VULNERABILITY_KEY])


def _defender_requests(defender: FakeDefender, url: str) -> list[httpx.Request]:
    return [r for r in defender.requests if str(r.url).split("?")[0] == url]


def _vulnerabilities(live, tenant: str) -> dict[str, dict[str, Any]]:
    return live.store.backend.inventory.rows(tenant, inventory.VULNERABILITIES)


def _kept(live, tenant: str, dataset: str) -> inventory.Kept:
    kept = inventory.sync(live.store.backend, tenant).datasets[dataset].kept
    assert kept is not None
    return kept


def _staged_runs(live) -> int:
    """How many reads have rows staged and not yet kept or dropped."""
    backend = live.store.backend
    if hasattr(backend, "url"):
        import psycopg

        with psycopg.connect(backend.url) as conn:
            return conn.execute("SELECT count(DISTINCT run) FROM inventory_staging").fetchone()[0]
    return len(list((backend.inventory.directory / "staging").glob("*.json")))


def test_inv3_the_first_pass_reads_the_vulnerabilities_whole(syncing, defender) -> None:
    live, tenant, _exports = syncing
    defender.vulnerabilities = [V1, V2]

    _pass(live)

    rows = _vulnerabilities(live, tenant)
    assert sorted(rows) == sorted([_vkey(V1), _vkey(V2)])
    # Learn: "use only the documented columns"; osVersion isn't in its table.
    assert set(rows[_vkey(V1)]) == set(inventory.VULNERABILITY_COLUMNS)
    assert rows[_vkey(V1)]["cveId"] == "CVE-2026-0001"
    kept = _kept(live, tenant, inventory.VULNERABILITIES)
    assert (kept.rows, kept.changes, kept.produced) == (2, 0, "requested")
    assert kept.produced_at == kept.baseline_at == NOW
    assert _defender_requests(defender, fake_defender.CHANGES) == []
    assert _staged_runs(live) == 0


def test_inv3_the_next_pass_reads_the_changes_since_six_hours_before_the_last_was_asked(
    syncing, defender
) -> None:
    live, tenant, _exports = syncing
    defender.vulnerabilities = [V1, V2]
    _pass(live)
    fixed_at = "2026-10-27 18:13:34.8476880"
    defender.changes = [
        fake_defender.change(V3, "New", fixed_at),
        fake_defender.change(V1, "Fixed", fixed_at),
        fake_defender.change({**V2, "cvssScore": 9.8}, "Updated", fixed_at),
    ]
    defender.vulnerabilities = [{**V2, "cvssScore": 9.8}, V3]

    _pass(live, Clock(LATER))

    (asked,) = _defender_requests(defender, fake_defender.CHANGES)
    assert asked.url.params["sinceTime"] == "2026-10-27T09:00:00Z"  # NOW less 6 hours
    assert asked.url.params["pageSize"] == "10000"
    rows = _vulnerabilities(live, tenant)
    assert sorted(rows) == sorted([_vkey(V2), _vkey(V3)])
    assert rows[_vkey(V2)]["cvssScore"] == 9.8
    assert set(rows[_vkey(V3)]) == set(inventory.VULNERABILITY_COLUMNS)  # no status kept
    changes = live.store.backend.inventory.changes(tenant, NOW - timedelta(days=1))
    at = datetime(2026, 10, 27, 18, 13, 34, 847688, tzinfo=UTC).isoformat()
    assert sorted((c["key"], c["change"], c["at"]) for c in changes) == sorted(
        [(_vkey(V3), "new", at), (_vkey(V1), "fixed", at), (_vkey(V2), "updated", at)]
    )
    assert {c["doc"]["status"] for c in changes} == {"New", "Fixed", "Updated"}
    kept = _kept(live, tenant, inventory.VULNERABILITIES)
    assert (kept.rows, kept.changes) == (2, 3)
    assert (kept.produced_at, kept.baseline_at) == (LATER, LATER)  # read whole too
    assert len(_defender_requests(defender, fake_defender.VULNERABILITIES)) == 2
    assert _staged_runs(live) == 0


def test_inv3_a_change_repeated_by_overlapping_reads_is_kept_once(syncing, defender) -> None:
    """Each changes read returns the whole 6-hour period its sinceTime falls in and every
    one after (Learn), so the next read repeats what this one returned."""
    live, tenant, _exports = syncing
    _pass(live)
    new = fake_defender.change(V1, "New", "2026-10-27 18:13:34.8476880")
    defender.changes = [new, new]  # repeated within one read
    defender.vulnerabilities = [V1]

    _pass(live, Clock(LATER))
    assert _kept(live, tenant, inventory.VULNERABILITIES).changes == 1

    _pass(live, Clock(LATER + inventory.CADENCE))  # since 15:00 again: the same change

    assert len(live.store.backend.inventory.changes(tenant, NOW)) == 1
    assert _kept(live, tenant, inventory.VULNERABILITIES).changes == 0
    assert list(_vulnerabilities(live, tenant)) == [_vkey(V1)]


def test_inv3_a_fix_defenders_changes_dont_report_leaves_the_rows_at_the_next_pass(
    syncing, defender
) -> None:
    """the pilot tenant, 2026-10-29: a device's software was upgraded, Defender's live list
    stopped naming the old version's CVE, and three changes reads brought no Fixed for it.
    Every pass reads the vulnerabilities whole, so the rows are Defender's snapshot."""
    live, tenant, _exports = syncing
    defender.vulnerabilities = [V1, V2]
    _pass(live)

    defender.vulnerabilities = [V2]  # V1 fixed, and no change says so
    _pass(live, Clock(LATER))

    assert len(_defender_requests(defender, fake_defender.VULNERABILITIES)) == 2
    assert list(_vulnerabilities(live, tenant)) == [_vkey(V2)]
    kept = _kept(live, tenant, inventory.VULNERABILITIES)
    assert kept.baseline_at == kept.produced_at == LATER
    # A whole read records no changes of its own: the changes are Defender's (INV-10).
    assert kept.changes == 0


def test_inv3_a_pass_past_the_changes_exports_14_days_reads_whole(syncing, defender) -> None:
    live, tenant, _exports = syncing
    defender.vulnerabilities = [V1]
    _pass(live)

    fortnight_on = NOW + inventory.CHANGES_REACH + timedelta(hours=1)
    defender.now = fortnight_on
    defender.vulnerabilities = [V2]
    _pass(live, Clock(fortnight_on))

    assert _defender_requests(defender, fake_defender.CHANGES) == []
    assert len(_defender_requests(defender, fake_defender.VULNERABILITIES)) == 2
    assert list(_vulnerabilities(live, tenant)) == [_vkey(V2)]
    kept = _kept(live, tenant, inventory.VULNERABILITIES)
    assert kept.produced_at == kept.baseline_at == fortnight_on
    assert (
        inventory.sync(live.store.backend, tenant).datasets[inventory.VULNERABILITIES].failed
        is None
    )


def test_inv3_an_rbac_move_pair_leaves_one_row(syncing, defender) -> None:
    """Learn: a device that moves RBAC groups shows twice in one changes export, Fixed
    under its old group and New under its new one. Both are kept; the whole read lists
    the device once, under its new group."""
    live, tenant, _exports = syncing
    defender.vulnerabilities = [V1]
    _pass(live)
    at = "2026-10-27 18:13:34.8476880"
    defender.changes = [
        fake_defender.change({**V1, "rbacGroupName": "Workstations"}, "New", at),
        fake_defender.change(V1, "Fixed", at),
    ]
    defender.vulnerabilities = [{**V1, "rbacGroupName": "Workstations"}]

    _pass(live, Clock(LATER))

    rows = _vulnerabilities(live, tenant)
    assert list(rows) == [_vkey(V1)]
    assert rows[_vkey(V1)]["rbacGroupName"] == "Workstations"
    changes = live.store.backend.inventory.changes(tenant, NOW)
    assert sorted(c["change"] for c in changes) == ["fixed", "new"]  # kept as Defender gave


def test_inv3_a_status_msx_does_not_know_fails_the_read_naming_it(syncing, defender) -> None:
    live, tenant, _exports = syncing
    _pass(live)
    defender.changes = [fake_defender.change(V1, "Moved", "2026-10-27 18:13:34")]

    _pass(live, Clock(LATER))

    failed = inventory.sync(live.store.backend, tenant).datasets[inventory.VULNERABILITIES].failed
    assert failed.error == (
        "Defender's changes of vulnerabilities have a status msx doesn't know: Moved"
    )
    assert _staged_runs(live) == 0


def test_inv3_a_vulnerability_without_a_device_or_listed_twice_fails_the_read(
    syncing, defender, monkeypatch
) -> None:
    live, tenant, _exports = syncing
    defender.vulnerabilities = [V1, {**V2, "deviceId": None}]
    _pass(live)
    failed = inventory.sync(live.store.backend, tenant).datasets[inventory.VULNERABILITIES].failed
    assert failed.error == (
        "Defender's export of vulnerabilities has a record msx can't read: deviceId"
    )

    defender.vulnerabilities = [V1, V1]
    _pass(live, Clock(NOW + inventory.RETRY_AFTER))
    failed = inventory.sync(live.store.backend, tenant).datasets[inventory.VULNERABILITIES].failed
    assert failed.error == "Defender's export of vulnerabilities lists a record more than once"

    # Listed again on a later page: the first page was staged, and is dropped.
    monkeypatch.setattr(inventory, "PAGE_SIZE", 1)
    defender.vulnerabilities = [V1, V2, V1]
    _pass(live, Clock(NOW + 2 * inventory.RETRY_AFTER))
    failed = inventory.sync(live.store.backend, tenant).datasets[inventory.VULNERABILITIES].failed
    assert failed.error == "Defender's export of vulnerabilities lists a record more than once"
    assert _vulnerabilities(live, tenant) == {}
    assert _staged_runs(live) == 0


def test_inv4_a_pass_reads_the_software_inventory_whole(syncing, defender) -> None:
    live, tenant, _exports = syncing
    defender.software = [
        fake_defender.software("m-1", "chrome", "130.0.1", extra="not documented"),
        fake_defender.software("m-1", "chrome", "131.0.0"),
    ]

    _pass(live)

    rows = live.store.backend.inventory.rows(tenant, inventory.SOFTWARE)
    key = json.dumps(["m-1", "microsoft", "chrome", "130.0.1"])
    assert sorted(rows) == sorted([key, json.dumps(["m-1", "microsoft", "chrome", "131.0.0"])])
    assert set(rows[key]) == set(inventory.SOFTWARE_COLUMNS)
    (asked,) = _defender_requests(defender, fake_defender.SOFTWARE)
    assert asked.url.params["pageSize"] == "10000"


def test_inv10_software_added_removed_and_changed_are_recorded(syncing, defender) -> None:
    live, tenant, _exports = syncing
    chrome = fake_defender.software("m-1", "chrome", "130.0.1")
    edge = fake_defender.software("m-1", "edge", "130.0.2")
    defender.software = [chrome, edge]
    _pass(live)

    vlc = fake_defender.software("m-2", "vlc", "3.0.21")
    defender.software = [{**chrome, "numberOfWeaknesses": 4}, vlc]
    _pass(live, Clock(LATER))

    changes = live.store.backend.inventory.changes(tenant, NOW)
    found = {
        (c["dataset"], c["change"], c["doc"].get("softwareName") or c["doc"]["row"]["softwareName"])
        for c in changes
    }
    assert found == {
        ("software", "added", "vlc"),
        ("software", "removed", "edge"),
        ("software", "changed", "chrome"),
    }
    (changed,) = [c for c in changes if c["change"] == "changed"]
    assert changed["doc"]["columns"] == ["numberOfWeaknesses"]
    assert changed["doc"]["before"] == {"numberOfWeaknesses": 0}
    assert _kept(live, tenant, inventory.SOFTWARE).changes == 3


def test_inv6_defender_reads_follow_next_link_a_page_at_a_time(
    syncing, defender, monkeypatch
) -> None:
    live, tenant, _exports = syncing
    monkeypatch.setattr(inventory, "PAGE_SIZE", 2)
    defender.vulnerabilities = [
        fake_defender.vulnerability(f"m-{i}", "chrome", "130.0.1", "CVE-2026-0001")
        for i in range(5)
    ]
    staged: list[int] = []
    stage = live.store.backend.inventory.stage

    def counted(run, tenant_id, dataset, rows):
        if dataset == inventory.VULNERABILITIES:
            staged.append(len(rows))
        return stage(run, tenant_id, dataset, rows)

    monkeypatch.setattr(live.store.backend.inventory, "stage", counted)

    _pass(live)

    requests = _defender_requests(defender, fake_defender.VULNERABILITIES)
    assert len(requests) == 3
    assert all(r.url.params["pageSize"] == "2" for r in requests)
    assert "$skiptoken" in requests[1].url.params
    assert staged == [2, 2, 1]  # never more than a page held at once
    assert len(_vulnerabilities(live, tenant)) == 5
    assert _kept(live, tenant, inventory.VULNERABILITIES).requests == 3


def test_inv6_a_page_over_the_cap_fails_the_read_not_the_worker(
    syncing, defender, monkeypatch
) -> None:
    live, tenant, _exports = syncing
    defender.vulnerabilities = [V1, V2, V3]
    client = live.store.client

    def capped(**kwargs):
        made = client(**kwargs)
        made._max_response_bytes = 2_000  # a few records' worth
        return made

    monkeypatch.setattr(live.store, "client", capped)

    _pass(live)

    current = inventory.sync(live.store.backend, tenant)
    assert current.paused is None
    assert current.datasets[inventory.VULNERABILITIES].failed is not None
    assert current.datasets[inventory.SOFTWARE].kept is not None
    assert _staged_runs(live) == 0


def test_a_stop_between_defender_pages_keeps_nothing_and_drops_the_staging(
    syncing, defender, monkeypatch
) -> None:
    live, tenant, _exports = syncing
    monkeypatch.setattr(inventory, "PAGE_SIZE", 1)
    defender.vulnerabilities = [V1, V2]

    def stopping(seconds: float) -> bool:
        return seconds == 0  # the worker is stopping by the first page's end

    inventory.sync_all(live.store, wait=stopping, clock=lambda: NOW)

    # It stopped after the first page: no second page, and no read after it.
    assert len(_defender_requests(defender, fake_defender.VULNERABILITIES)) == 1
    assert _defender_requests(defender, fake_defender.SOFTWARE) == []
    assert _vulnerabilities(live, tenant) == {}
    assert (
        inventory.sync(live.store.backend, tenant).datasets.get(inventory.VULNERABILITIES) is None
    )
    assert _staged_runs(live) == 0


def test_a_pass_drops_staging_left_by_a_read_that_never_finished(syncing) -> None:
    live, tenant, _exports = syncing
    live.store.backend.inventory.stage("crashed", tenant, inventory.SOFTWARE, {"k": {"a": 1}})

    _pass(live, Clock(datetime.now(UTC) + inventory.STAGING_KEPT + timedelta(minutes=1)))

    assert _staged_runs(live) == 0


def test_inv3_a_full_read_after_a_gap_records_the_changes_in_it(syncing, defender) -> None:
    """Reads failed (found in review): the next pass that finishes still reads the changes
    since the last good read, so a fix in the gap is recorded."""
    live, tenant, _exports = syncing
    defender.vulnerabilities = [V1, V2]
    _pass(live)
    defender.refuse[fake_defender.CHANGES] = 500
    _pass(live, Clock(LATER))
    del defender.refuse[fake_defender.CHANGES]

    fixed_at = "2026-11-01 10:13:34.8476880"
    defender.changes = [fake_defender.change(V1, "Fixed", fixed_at)]
    defender.vulnerabilities = [V2]
    later = LATER + inventory.CADENCE
    defender.now = later
    _pass(live, Clock(later))

    (asked,) = _defender_requests(defender, fake_defender.CHANGES)[-1:]
    assert asked.url.params["sinceTime"] == "2026-10-27T09:00:00Z"  # the last good read's
    assert list(_vulnerabilities(live, tenant)) == [_vkey(V2)]
    changes = live.store.backend.inventory.changes(tenant, NOW)
    assert [(c["key"], c["change"]) for c in changes] == [(_vkey(V1), "fixed")]
    kept = _kept(live, tenant, inventory.VULNERABILITIES)
    assert (kept.changes, kept.baseline_at) == (1, later)


def test_inv3_two_vendors_products_sharing_defenders_id_are_two_rows(syncing, defender) -> None:
    """Defender's id names device, software, version and CVE but not the vendor; Learn's
    key has the vendor too."""
    live, tenant, _exports = syncing
    other = {**V1, "softwareVendor": "google"}
    assert other["id"] == V1["id"]
    defender.vulnerabilities = [V1, other]

    _pass(live)

    assert sorted(_vulnerabilities(live, tenant)) == sorted([_vkey(V1), _vkey(other)])


def test_inv10_a_column_absent_before_and_null_now_is_not_a_change(syncing) -> None:
    """Both backends compare as one: an absent column and a null are the same value."""
    live, tenant, _exports = syncing
    repo = live.store.backend.inventory
    fence = inventory.sync(live.store.backend, tenant).fence

    def kept(run: str, rows: dict[str, dict[str, Any]]) -> tuple[int, int] | None:
        repo.stage(run, tenant, inventory.SOFTWARE, rows)
        return repo.replace(
            tenant,
            fence,
            inventory.SOFTWARE,
            run,
            staged=len(rows),
            at=NOW,
            ignore=(),
            doc=lambda _rows, _changes: repo.sync(tenant),
            prune_before=NOW - inventory.CHANGES_KEPT,
        )

    assert kept("first", {"k": {"x": 1}}) == (1, 1)  # added
    assert kept("second", {"k": {"x": 1, "y": None}}) == (1, 0)


def test_inv6_a_defender_page_without_its_records_fails_the_read(syncing, defender) -> None:
    """Taken as empty, a full read would replace every kept row with nothing."""
    live, tenant, _exports = syncing
    defender.software = [fake_defender.software("m-1", "chrome", "130.0.1")]
    _pass(live)
    defender.without_records.add(fake_defender.SOFTWARE)

    _pass(live, Clock(LATER))

    state = inventory.sync(live.store.backend, tenant).datasets[inventory.SOFTWARE]
    assert state.failed.error == "Defender's export of software sent a page without its records"
    assert len(live.store.backend.inventory.rows(tenant, inventory.SOFTWARE)) == 1


def test_inv3_a_defender_record_msx_cannot_read_names_its_fields_not_their_values(
    syncing, defender, caplog
) -> None:
    live, tenant, _exports = syncing
    caplog.set_level(logging.ERROR)
    defender.vulnerabilities = [{**V1, "cvssScore": "high", "diskPaths": "C:\\secret.exe"}]

    _pass(live)

    error = inventory.sync(live.store.backend, tenant).datasets[inventory.VULNERABILITIES]
    assert error.failed.error == (
        "Defender's export of vulnerabilities has a record msx can't read: cvssScore, diskPaths"
    )
    assert "reading" in caplog.text and "secret.exe" not in caplog.text  # nor in the log
