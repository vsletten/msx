"""The kept inventory offered out of msx: the Inventory API, its CSV files and the MCP's
inventory tools (fleet.inventory_out).

docs/inventory-sync-design.md; each test names the rule (INV-n) it proves. The inventory
is kept by real passes of the sync over fake Intune and Defender exports, and read as a
signed-in person, whose role comes from the Entra roles claim, as in production.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import fake_defender
import pytest
from fake_defender import FakeDefender
from fake_exports import FakeExports
from fastapi.testclient import TestClient
from live_harness import HOST, Live, make_live
from mcp.server.auth.provider import AccessToken

from msx_agent.deadline import current_deadline, deadline
from msx_agent.fleet import inventory, inventory_out
from msx_agent.identity import person_id
from msx_agent.mcp.server import INVENTORY_ANSWER_CHARS, LocalOperatorVerifier, create_mcp_server
from msx_agent.portal.app import create_app

NOW = datetime(2026, 10, 27, 15, tzinfo=UTC)
LATER = NOW + inventory.CADENCE
HEADERS = list(inventory.DEVICE_COLUMNS.values())
OPERATOR = "operator@ops.example"
VIEWER = "viewer@ops.example"


def _device(device_id: str, name: str, **columns: str) -> dict[str, str]:
    row = {header: "" for header in HEADERS}
    row.update(
        {
            "Device ID": device_id,
            "Device name": name,
            "Microsoft Entra Device ID": f"aad-{device_id}",
            "OS": "Windows",
            "Compliance": "Compliant",
            "Primary user UPN": f"{name.casefold()}@contoso.example",
        }
    )
    row.update(columns)
    return row


class Clock:
    def __init__(self, now: datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def wait(self, seconds: float) -> bool:
        return False


class Kept:
    """A deployment whose inventory ADMIN syncs, after one pass of the sync."""

    def __init__(self, live: Live, tenant: str, exports: FakeExports, defender: FakeDefender):
        self.live = live
        self.tenant = tenant
        self.exports = exports
        self.defender = defender

    def read(self, now: datetime = NOW) -> None:
        inventory.sync_all(self.live.store, wait=Clock(now).wait, clock=Clock(now))

    def microsoft(self) -> int:
        """Every request msx has made of Microsoft so far."""
        exports = self.exports
        return (
            len(self.live.graph.requests)
            + len(self.defender.requests)
            + len(exports.jobs)
            + exports.looks
            + len(exports.downloads)
        )

    def browser(self, email: str = OPERATOR, roles: list[str] | None = None) -> TestClient:
        return self.live.signed_in(email, roles=["MSX.Operator"] if roles is None else roles)


def _kept(tmp_path, *, devices=None, vulnerabilities=None, software=None, read=True) -> Kept:
    exports = FakeExports(
        rows=devices
        if devices is not None
        else [_device("d-1", "PC-ONE"), _device("d-2", "PC-TWO")]
    )
    defender = FakeDefender(
        vulnerabilities=vulnerabilities
        if vulnerabilities is not None
        else [fake_defender.vulnerability("d-1", "edge", "1.0", "CVE-2025-21298")],
        software=software
        if software is not None
        else [fake_defender.software("d-1", "edge", "1.0")],
        now=NOW,
    )
    live = make_live(tmp_path, exports=exports, defender=defender)
    connection = live.connect()
    inventory.keep(
        live.store.backend, connection.tenant_id, str(connection.person_id), "Admin", NOW
    )
    kept = Kept(live, connection.tenant_id, exports, defender)
    if read:
        kept.read()
    return kept


@pytest.fixture
def kept(live_env, tmp_path) -> Kept:
    return _kept(tmp_path)


def _vulnerabilities(count: int) -> list[dict[str, Any]]:
    return [
        fake_defender.vulnerability(f"d-{n:04}", "edge", "1.0", f"CVE-2025-{n:05}")
        for n in range(count)
    ]


def _software(count: int) -> list[dict[str, Any]]:
    return [fake_defender.software(f"d-{n:04}", "edge", "1.0") for n in range(count)]


# -- INV-12: who reads it, and what every answer says ---------------------------------


@pytest.mark.parametrize("role", ["MSX.Operator", "MSX.Approver", "MSX.Admin"])
def test_inv12_an_operator_or_higher_reads_each_dataset_with_both_times(kept, role) -> None:
    browser = kept.browser(roles=[role])
    status = inventory.status(kept.live.store.backend, kept.tenant, NOW)["datasets"]

    for dataset, count in (("devices", 2), ("vulnerabilities", 1), ("software", 1)):
        answer = browser.get(f"/api/inventory/{dataset}")
        assert answer.status_code == 200, answer.text
        body = answer.json()
        assert len(body["rows"]) == count
        assert body["produced_at"] == status[dataset]["produced_at"]
        assert body["produced"] == "requested"
        assert body["read_at"] == status[dataset]["read_at"]
        assert body["error"] is None and body["paused"] is None and body["next"] is None
    devices = browser.get("/api/inventory/devices").json()["rows"]
    assert {row["Device name"] for row in devices} == {"PC-ONE", "PC-TWO"}
    vulnerability = browser.get("/api/inventory/vulnerabilities").json()["rows"][0]
    assert vulnerability["cveId"] == "CVE-2025-21298"


def test_inv12_a_viewer_and_a_caller_not_signed_in_are_refused(kept) -> None:
    viewer = kept.browser(VIEWER, roles=[])
    stranger = TestClient(kept.live.app, base_url=f"https://{HOST}")

    for path in (
        "/api/inventory/devices",
        "/api/inventory/devices.csv",
        "/api/inventory/changes",
        "/api/inventory/changes.csv?dataset=devices",
    ):
        assert viewer.get(path).status_code == 403, path
        assert stranger.get(path).status_code == 401, path


@pytest.mark.parametrize(
    ("roles_now", "status"), [(["MSX.Operator"], 200), ([], 403)], ids=["still", "demoted"]
)
def test_inv12_a_read_rests_on_roles_entra_confirmed_within_the_hour(
    kept, roles_now, status
) -> None:
    browser = kept.browser()
    connections = kept.live.store.m365.connections
    current = connections.get(person_id(OPERATOR))
    current.roles_checked_at = datetime.now(UTC) - timedelta(hours=2)
    kept.live.store.backend.connections.put(str(current.person_id), current.model_dump(mode="json"))
    kept.live.entra.refresh_roles = roles_now
    refreshes = len(kept.live.entra.refreshes)

    assert browser.get("/api/inventory/devices").status_code == status
    assert browser.get("/api/inventory/devices.csv").status_code == status
    assert len(kept.live.entra.refreshes) > refreshes


def test_inv12_with_the_sync_off_an_answer_is_409_saying_how_to_turn_it_on(live_env, tmp_path):
    kept = _kept(tmp_path, read=False)
    inventory.stop(kept.live.store.backend, kept.tenant)
    browser = kept.browser()

    for path in ("/api/inventory/devices", "/api/inventory/changes"):
        answer = browser.get(path)
        assert answer.status_code == 409, path
        assert "turns on Inventory sync on the Fleet page" in answer.json()["detail"]


def test_inv12_before_the_first_read_an_answer_is_409_naming_when_it_is_due(live_env, tmp_path):
    kept = _kept(tmp_path, read=False)

    answer = kept.browser().get("/api/inventory/software")

    assert answer.status_code == 409
    assert "hasn't kept the software yet" in answer.json()["detail"]
    assert "due at" in answer.json()["detail"]


def test_inv12_an_answer_carries_the_last_failed_read_and_the_pause(kept) -> None:
    kept.defender.refuse[fake_defender.VULNERABILITIES] = 500
    kept.defender.refuse[fake_defender.CHANGES] = 500
    kept.read(LATER)
    current = inventory.sync(kept.live.store.backend, kept.tenant)
    inventory._pause(kept.live.store.backend, current, "Admin's Microsoft sign-in ended")
    browser = kept.browser()

    body = browser.get("/api/inventory/vulnerabilities").json()

    assert len(body["rows"]) == 1  # the rows kept before the failure (INV-9)
    assert body["error"]
    assert body["paused"] == "Admin's Microsoft sign-in ended"
    changes = browser.get("/api/inventory/changes").json()
    assert changes["datasets"]["vulnerabilities"]["error"] == body["error"]
    assert changes["paused"] == body["paused"]


def test_inv12_no_answer_or_file_asks_microsoft(kept) -> None:
    browser = kept.browser()
    asked = kept.microsoft()

    for path in (
        "/api/inventory/devices",
        "/api/inventory/vulnerabilities.csv",
        "/api/inventory/changes",
        "/api/inventory/changes.csv?dataset=software",
    ):
        assert browser.get(path).status_code == 200, path

    assert kept.microsoft() == asked


# -- INV-15: filters and pages --------------------------------------------------------


def test_inv15_a_filter_matches_ignoring_case_and_every_filter_must_match(kept) -> None:
    browser = kept.browser()

    one = browser.get("/api/inventory/devices", params={"Device name": "pc-one"}).json()
    both = browser.get(
        "/api/inventory/devices", params={"Device name": "PC-ONE", "Compliance": "compliant"}
    ).json()
    neither = browser.get(
        "/api/inventory/devices", params={"Device name": "PC-ONE", "Compliance": "Noncompliant"}
    ).json()
    flag = browser.get(
        "/api/inventory/vulnerabilities", params={"securityUpdateAvailable": "TRUE"}
    ).json()

    assert [row["Device ID"] for row in one["rows"]] == ["d-1"]
    assert [row["Device ID"] for row in both["rows"]] == ["d-1"]
    assert neither["rows"] == [] and neither["read_at"]  # a filter that matches nothing
    assert len(flag["rows"]) == 1  # a JSON true is "true" as text


def test_inv15_an_unknown_or_list_column_is_refused_naming_the_columns(kept) -> None:
    browser = kept.browser()

    unknown = browser.get("/api/inventory/devices", params={"IMEI": "1"})
    listed = browser.get("/api/inventory/software", params={"diskPaths": "C:\\x"})
    twice = browser.get("/api/inventory/devices?Device%20name=a&Device%20name=b")
    no_such = browser.get("/api/inventory/apps")

    assert unknown.status_code == 400
    assert "IMEI" in unknown.json()["detail"] and "Primary user UPN" in unknown.json()["detail"]
    assert listed.status_code == 400
    assert "softwareName" in listed.json()["detail"]
    assert "diskPaths," not in listed.json()["detail"].split("Filter by one of:")[1]
    assert twice.status_code == 400
    assert no_such.status_code == 404
    offered = browser.get("/api/inventory/software").json()["filterable"]
    assert "softwareName" in offered and "diskPaths" not in offered
    assert browser.get("/api/inventory/changes").json()["filterable"] == []
    changes = browser.get("/api/inventory/changes", params={"dataset": "devices"}).json()
    assert changes["filterable"] == HEADERS


def test_inv15_rows_come_a_hundred_at_a_time_and_next_continues_to_the_last(
    live_env, tmp_path
) -> None:
    kept = _kept(tmp_path, vulnerabilities=_vulnerabilities(250))
    browser = kept.browser()

    first = browser.get("/api/inventory/vulnerabilities").json()
    seen, cursor, pages = list(first["rows"]), first["next"], 1
    while cursor:
        page = browser.get("/api/inventory/vulnerabilities", params={"cursor": cursor}).json()
        seen += page["rows"]
        cursor, pages = page["next"], pages + 1
    whole = browser.get("/api/inventory/vulnerabilities", params={"limit": 1000}).json()

    assert len(first["rows"]) == inventory_out.LIMIT == 100
    assert pages == 3
    assert seen == whole["rows"] and len(seen) == 250  # each once, in one order
    assert whole["next"] is None
    for limit in (0, 1001, "ten"):
        refused = browser.get("/api/inventory/vulnerabilities", params={"limit": limit})
        assert refused.status_code == 400, limit
    devices = browser.get("/api/inventory/devices").json()["rows"]
    assert [row["Device ID"] for row in devices] == ["d-1", "d-2"]  # key order


def test_inv15_a_cursor_from_before_a_pass_is_refused(live_env, tmp_path) -> None:
    kept = _kept(tmp_path, software=_software(150))
    browser = kept.browser()
    first = browser.get("/api/inventory/software").json()

    kept.read(LATER)
    refused = browser.get("/api/inventory/software", params={"cursor": first["next"]})
    forged = browser.get("/api/inventory/software", params={"cursor": "not-a-cursor"})
    other = browser.get("/api/inventory/devices", params={"cursor": first["next"]})

    assert refused.status_code == 409
    assert "Start again without the cursor" in refused.json()["detail"]
    assert forged.status_code == 400
    assert other.status_code == 400


def test_inv15_a_cursor_continues_only_the_question_it_answered(live_env, tmp_path) -> None:
    kept = _kept(tmp_path, software=_software(150))
    kept.exports.rows, kept.exports.headers = [], HEADERS
    kept.read(LATER)  # the two devices removed: changes to page through
    browser = kept.browser()
    asked = {"softwareName": "edge"}
    first = browser.get("/api/inventory/software", params=asked).json()
    changes = browser.get(
        "/api/inventory/changes", params={"dataset": "devices", "limit": 1}
    ).json()

    same = browser.get(
        "/api/inventory/software", params={"softwareName": "EDGE", "cursor": first["next"]}
    )
    other = browser.get(
        "/api/inventory/software", params={"softwareVersion": "1.0", "cursor": first["next"]}
    )
    unfiltered = browser.get("/api/inventory/software", params={"cursor": first["next"]})
    other_change = browser.get(
        "/api/inventory/changes",
        params={"dataset": "devices", "change": "removed", "cursor": changes["next"]},
    )

    assert same.status_code == 200 and len(same.json()["rows"]) == 50
    for refused in (other, unfiltered, other_change):
        assert refused.status_code == 400
        assert "continues another question" in refused.json()["detail"]


@pytest.mark.parametrize(
    "path, params",
    [("/api/inventory/devices", {}), ("/api/inventory/changes", {"dataset": "devices"})],
)
def test_inv15_a_pass_committed_while_a_page_is_read_changes_neither_rows_nor_times(
    live_env, tmp_path, monkeypatch, path, params
) -> None:
    from msx_agent.persistence.pg import PgInventory

    kept = _kept(tmp_path)
    if not isinstance(kept.live.store.backend.inventory, PgInventory):
        pytest.skip("the file backend reads its state once a page")
    browser = kept.browser()
    before = browser.get(path, params=params).json()
    kept.exports.rows = [_device("d-3", "PC-THREE")]  # the pass replaces both devices
    snapshot = PgInventory._snapshot
    passes: list[datetime] = []

    def then_a_pass(conn, tenant):
        sync = snapshot(conn, tenant)
        if not passes:
            passes.append(LATER)
            kept.read(LATER)  # commits on its own connections, before the rows are read
        return sync

    monkeypatch.setattr(PgInventory, "_snapshot", staticmethod(then_a_pass))
    during = browser.get(path, params=params).json()
    after = browser.get(path, params=params).json()

    assert passes
    assert during == before
    assert after != before


def test_inv15_changes_come_newest_first_filtered_with_each_datasets_times(kept) -> None:
    kept.exports.rows = [_device("d-1", "PC-ONE", Compliance="Noncompliant")]
    record = fake_defender.vulnerability("d-1", "edge", "1.0", "CVE-2025-21298")
    kept.defender.changes = [
        fake_defender.change(record, "Fixed", "2026-10-27 18:00:00"),
        fake_defender.change(
            fake_defender.vulnerability("d-2", "edge", "1.0", "CVE-2025-30000"),
            "New",
            "2026-10-27 19:00:00",
        ),
    ]
    kept.read(LATER)
    browser = kept.browser()

    every = browser.get("/api/inventory/changes").json()
    devices = browser.get("/api/inventory/changes", params={"dataset": "devices"}).json()
    removed = browser.get(
        "/api/inventory/changes", params={"dataset": "devices", "change": "removed"}
    ).json()
    by_row = browser.get(
        "/api/inventory/changes", params={"dataset": "devices", "Device name": "pc-one"}
    ).json()
    since = browser.get(
        "/api/inventory/changes", params={"since": "2026-10-27T18:30:00+00:00"}
    ).json()

    ats = [change["at"] for change in every["changes"]]
    assert ats == sorted(ats, reverse=True)
    assert {change["change"] for change in every["changes"]} == {
        "changed",
        "removed",
        "fixed",
        "new",
    }
    assert set(every["datasets"]) == set(inventory.DATASETS)
    assert devices["datasets"]["devices"]["read_at"] == LATER.isoformat()
    assert set(devices["datasets"]) == {"devices"}
    assert [c["row"]["Device ID"] for c in removed["changes"]] == ["d-2"]
    (changed,) = by_row["changes"]
    assert changed["change"] == "changed"
    assert changed["key"] == "d-1"
    assert [c["key"] for c in removed["changes"]] == ["d-2"]
    assert changed["columns"] == ["Compliance"]
    assert changed["before"] == {"Compliance": "Compliant"}
    assert changed["row"]["Compliance"] == "Noncompliant"
    assert all(change["at"] >= "2026-10-27T18:30" for change in since["changes"])
    assert {change["change"] for change in since["changes"]} >= {"new"}


def test_inv15_a_rows_columns_come_in_the_files_order_on_both_backends(kept) -> None:
    browser = kept.browser()
    for dataset in inventory.DATASETS:
        row, *_ = browser.get(f"/api/inventory/{dataset}").json()["rows"]
        assert list(row) == list(inventory_out.COLUMNS[dataset]), dataset

    kept.exports.rows = [_device("d-1", "PC-ONE", Compliance="Noncompliant")]
    record = fake_defender.vulnerability("d-1", "edge", "1.0", "CVE-2025-21298")
    kept.defender.changes = [fake_defender.change(record, "Fixed", "2026-10-27 18:00:00")]
    kept.read(LATER)
    every = browser.get("/api/inventory/changes").json()["changes"]
    changed = next(change for change in every if change["change"] == "changed")
    removed = next(change for change in every if change["change"] == "removed")
    fixed = next(change for change in every if change["change"] == "fixed")
    assert list(changed["row"]) == HEADERS
    assert list(removed["row"]) == HEADERS
    columns = list(inventory_out.COLUMNS["vulnerabilities"])
    assert list(fixed["row"])[: len(columns)] == columns  # the change's own columns follow


def test_inv15_changes_page_by_cursor_and_refuse_what_they_cannot_answer(
    live_env, tmp_path
) -> None:
    kept = _kept(tmp_path, devices=[_device(f"d-{n:03}", f"PC-{n:03}") for n in range(30)])
    kept.exports.rows, kept.exports.headers = [], HEADERS
    kept.read(LATER)  # 30 devices removed
    browser = kept.browser()

    first = browser.get("/api/inventory/changes", params={"limit": 12}).json()
    seen, cursor = list(first["changes"]), first["next"]
    while cursor:
        page = browser.get("/api/inventory/changes", params={"limit": 12, "cursor": cursor}).json()
        seen, cursor = seen + page["changes"], page["next"]

    assert len(seen) == 30
    assert len({change["row"]["Device ID"] for change in seen}) == 30

    def forged(**fields: str) -> str:
        """A cursor with every field msx gives, one of them changed."""
        cursor = {"at": first["changes"][0]["at"], "dataset": "devices", "key": "k"}
        cursor |= {"change": "removed", "question": "q", **fields}
        return base64.urlsafe_b64encode(json.dumps(cursor).encode()).decode()

    # Postgres text holds no NUL; JSON allows a lone surrogate, which UTF-8 can't encode.
    for cursor in (forged(dataset="devices\x00"), forged(key="\ud800")):
        refused = browser.get("/api/inventory/changes", params={"cursor": cursor})
        assert refused.status_code == 400
        assert "isn't one msx gave" in refused.json()["detail"]
    for params in (
        {"dataset": "devices", "Device name": "PC\x00"},  # Postgres text holds no NUL
        {"Device name": "PC-001"},  # a column needs its dataset
        {"dataset": "apps"},
        {"change": "deleted"},
        {"since": "2026-10-27"},  # no offset
        {"cursor": "nope"},
    ):
        assert browser.get("/api/inventory/changes", params=params).status_code == 400, params


# -- INV-16: files --------------------------------------------------------------------


def _file(answer) -> list[list[str]]:
    assert answer.status_code == 200, answer.text
    assert answer.headers["content-type"] == "text/csv; charset=utf-8"
    text = answer.content.decode("utf-8")
    assert text.startswith("\ufeff")
    unquoted = re.sub(r'"(?:[^"]|"")*"', "", text)  # a quoted field may hold a line break
    assert "\r\n" in unquoted and "\n" not in unquoted.replace("\r\n", "")
    return list(csv.reader(io.StringIO(text.removeprefix("\ufeff"), newline="")))


def test_inv16_a_file_is_the_jsons_columns_then_both_times_on_every_row(kept) -> None:
    browser = kept.browser()

    answer = browser.get("/api/inventory/vulnerabilities.csv")
    header, *rows = _file(answer)
    body = browser.get("/api/inventory/vulnerabilities").json()

    assert header == [*inventory_out.COLUMNS["vulnerabilities"], *inventory_out.TIMES]
    assert header[:3] == ["cveId", "cvssScore", "deviceId"]  # Defender's, alphabetically
    (row,) = rows
    as_file = dict(zip(header, row, strict=True))
    (kept_row,) = body["rows"]
    assert as_file["cveId"] == kept_row["cveId"]
    assert as_file["cvssScore"] == "7.5"
    assert as_file["securityUpdateAvailable"] == "true"
    assert json.loads(as_file["diskPaths"]) == kept_row["diskPaths"]
    assert as_file["read_at"] == body["read_at"]
    assert as_file["produced"] == "requested"
    stamp = datetime.fromisoformat(body["read_at"]).strftime("%Y%m%dT%H%MZ")
    assert answer.headers["content-disposition"] == (
        f'attachment; filename="msx-vulnerabilities-{stamp}.csv"'
    )
    devices_header = _file(browser.get("/api/inventory/devices.csv"))[0]
    assert devices_header[: len(HEADERS)] == HEADERS  # devices as INV-2 asks for them


def test_inv16_a_formula_leading_cell_gets_an_apostrophe_in_csv_only(live_env, tmp_path):
    names = ['=HYPERLINK("http://x")', "+1", "-2", "@SUM(A1)", "\tTAB", "\rCR", "\n=1+1"]
    names.append('PLAIN, "Q"')
    kept = _kept(tmp_path, devices=[_device(f"d-{n}", name) for n, name in enumerate(names)])
    browser = kept.browser()

    header, *rows = _file(browser.get("/api/inventory/devices.csv"))
    in_file = [dict(zip(header, row, strict=True))["Device name"] for row in rows]
    in_json = [row["Device name"] for row in browser.get("/api/inventory/devices").json()["rows"]]

    assert in_json == names
    assert in_file == [f"'{name}" for name in names[:-1]] + ['PLAIN, "Q"']


def test_inv16_a_changes_file_is_of_one_dataset(kept) -> None:
    kept.exports.rows = [_device("d-1", "PC-ONE", Compliance="Noncompliant")]
    kept.read(LATER)
    browser = kept.browser()

    refused = browser.get("/api/inventory/changes.csv")
    before = datetime.now(UTC)
    answer = browser.get("/api/inventory/changes.csv", params={"dataset": "devices"})
    after = datetime.now(UTC)
    header, *rows = _file(answer)

    assert refused.status_code == 400
    assert header == [
        *inventory_out.CHANGE_COLUMNS,
        *inventory_out.COLUMNS["devices"],
        *inventory_out.TIMES,
    ]
    as_dicts = [dict(zip(header, row, strict=True)) for row in rows]
    by_change = {row["change"]: row for row in as_dicts}
    assert header[0] == "dataset" and {row["dataset"] for row in as_dicts} == {"devices"}
    assert set(by_change) == {"changed", "removed"}
    assert json.loads(by_change["changed"]["columns"]) == ["Compliance"]
    assert json.loads(by_change["changed"]["before"]) == {"Compliance": "Compliant"}
    assert by_change["removed"]["Device ID"] == by_change["removed"]["key"] == "d-2"
    assert by_change["changed"]["read_at"] == LATER.isoformat()
    read = LATER.strftime("%Y%m%dT%H%MZ")
    assert answer.headers["content-disposition"] in {  # asked for, to the minute, then read
        f'attachment; filename="msx-devices-changes-{asked:%Y%m%dT%H%MZ}-read-{read}.csv"'
        for asked in (before, after)
    }


def _counting(monkeypatch, kept: Kept) -> list[tuple[int, Any]]:
    """Each page read the store answers: its limit, and the deadline it ran under."""
    repo = kept.live.store.backend.inventory
    page = repo.page
    calls: list[tuple[int, Any]] = []

    def counted(*args, **kwargs):
        calls.append((kwargs["limit"], current_deadline()))
        return page(*args, **kwargs)

    monkeypatch.setattr(repo, "page", counted)
    return calls


def test_inv16_a_file_is_read_a_thousand_rows_a_query_never_whole(
    live_env, tmp_path, monkeypatch
) -> None:
    kept = _kept(tmp_path, software=_software(2_500))
    calls = _counting(monkeypatch, kept)

    header, *rows = _file(kept.browser().get("/api/inventory/software.csv"))

    assert len(rows) == 2_500
    assert [limit for limit, _ in calls] == [1_001, 1_001, 1_001]


def test_inv16_a_pass_between_pages_ends_the_file_unfinished(live_env, tmp_path) -> None:
    kept = _kept(tmp_path, software=_software(2_500))
    name, text = inventory_out.rows_file(
        kept.live.store.backend, kept.tenant, "software", filters={}, now=NOW
    )
    header, first = next(text), next(text)

    kept.read(LATER)

    with pytest.raises(inventory_out.ReadAgain):
        next(text)
    assert header.startswith("\ufeff") and first.count("\r\n") == 1_000


def test_inv16_a_pass_between_pages_ends_a_changes_file_unfinished(live_env, tmp_path) -> None:
    kept = _kept(tmp_path, devices=[_device(f"d-{n:04}", f"PC-{n:04}") for n in range(1_200)])
    kept.exports.rows, kept.exports.headers = [], HEADERS
    kept.read(LATER)  # 1,200 devices removed
    name, text = inventory_out.changes_file(
        kept.live.store.backend, kept.tenant, "devices", filters={}, now=LATER
    )
    header, first = next(text), next(text)

    kept.read(LATER + inventory.CADENCE)

    with pytest.raises(inventory_out.ReadAgain):
        next(text)
    assert header.startswith("\ufeff") and first.count("\r\n") == 1_000


def test_inv16_a_page_read_after_the_requests_60_s_reads_under_its_own_bound(
    live_env, tmp_path, monkeypatch
) -> None:
    kept = _kept(tmp_path, software=_software(1_500))
    calls = _counting(monkeypatch, kept)

    with deadline(60, "the sign-in proxy") as request:
        _, text = inventory_out.rows_file(
            kept.live.store.backend, kept.tenant, "software", filters={}, now=NOW
        )
        assert len("".join(text).splitlines()) == 1 + 1_500

    assert [due for _, due in calls] == [request, None]


# -- INV-17: agents -------------------------------------------------------------------


class RolesBearer:
    """An Entra bearer for this deployment's tenant, carrying ``roles``."""

    def __init__(self, tenant: str, roles: list[str]) -> None:
        self.tenant = tenant
        self.roles = roles

    async def verify_token(self, token: str) -> AccessToken | None:
        return AccessToken(
            token=token,
            client_id="agent",
            scopes=["msx.read"],
            subject="oid-agent",
            claims={"tenant_id": self.tenant, "roles": self.roles, "auth_mode": "entra"},
        )


def _call(kept: Kept, roles: list[str], name: str, arguments: dict[str, Any]) -> dict:
    app = create_app(kept.live.store, mcp_token_verifier=RolesBearer(kept.tenant, roles))
    with TestClient(app, base_url=f"https://{HOST}") as client:
        response = client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Authorization": "Bearer test-only",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
        )
    assert response.status_code == 200, response.text
    return response.json()["result"]


@pytest.mark.parametrize("roles", [[], ["MSX.Viewer"]])
def test_inv17_a_bearer_without_the_operator_role_is_refused(kept, roles) -> None:
    for name, arguments in (
        ("msx_inventory", {"dataset": "devices"}),
        ("msx_inventory_changes", {}),
    ):
        result = _call(kept, roles, name, arguments)
        assert result["isError"] is True
        assert "no msx Operator role" in result["content"][0]["text"]


@pytest.mark.parametrize("role", ["MSX.Operator", "MSX.Approver", "MSX.Admin"])
def test_inv17_an_operator_reads_the_inventory_and_microsoft_is_never_asked(kept, role) -> None:
    asked = kept.microsoft()

    rows = _call(
        kept, [role], "msx_inventory", {"dataset": "devices", "filters": {"Device name": "pc-two"}}
    )
    changes = _call(kept, [role], "msx_inventory_changes", {"dataset": "devices"})

    assert rows["isError"] is False, rows
    assert [row["Device ID"] for row in rows["structuredContent"]["rows"]] == ["d-2"]
    assert rows["structuredContent"]["read_at"]
    assert changes["isError"] is False, changes
    assert "devices" in changes["structuredContent"]["datasets"]
    assert kept.microsoft() == asked


def test_inv17_the_tools_are_annotated_read_only_and_local_stdio_reads(kept) -> None:
    import asyncio

    server = create_mcp_server(
        kept.live.store,
        token_verifier=LocalOperatorVerifier(tenant_id=kept.tenant, operator="local-test"),
        transport="stdio",
    )
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}

    for name in ("msx_inventory", "msx_inventory_changes"):
        assert tools[name].annotations.readOnlyHint is True
        assert tools[name].annotations.destructiveHint is False
        description = tools[name].description
        assert "Filter rather than page through" in description
        assert "CSV on msx's Inventory page" in description
    _, answer = asyncio.run(server.call_tool("msx_inventory", {"dataset": "software"}))
    assert len(answer["rows"]) == 1


def test_inv17_a_local_process_bound_to_no_tenant_says_how_to_bind_one(kept) -> None:
    import asyncio

    server = create_mcp_server(
        kept.live.store,
        token_verifier=LocalOperatorVerifier(operator="local-test"),
        transport="stdio",
    )

    for name, arguments in (
        ("msx_inventory", {"dataset": "devices"}),
        ("msx_inventory_changes", {}),
    ):
        with pytest.raises(Exception, match="MSX_MCP_TENANT_ID"):
            asyncio.run(server.call_tool(name, arguments))


def test_inv17_an_answer_stays_under_15000_characters_and_next_continues_it(
    live_env, tmp_path
) -> None:
    kept = _kept(tmp_path, vulnerabilities=_vulnerabilities(250))

    seen: list[dict[str, Any]] = []
    cursor = None
    while True:
        arguments = {"dataset": "vulnerabilities", **({"cursor": cursor} if cursor else {})}
        result = _call(kept, ["MSX.Operator"], "msx_inventory", arguments)
        assert len(result["content"][0]["text"]) <= INVENTORY_ANSWER_CHARS
        page = result["structuredContent"]
        assert 0 < len(page["rows"]) < inventory_out.LIMIT
        seen += page["rows"]
        cursor = page["next"]
        if cursor is None:
            break

    assert len({json.dumps(row, sort_keys=True) for row in seen}) == len(seen) == 250


def test_inv17_a_row_longer_than_the_bound_is_never_withheld(live_env, tmp_path) -> None:
    long = fake_defender.software("d-1", "edge", "1.0", diskPaths=["C:\\" + "x" * 25_000])
    kept = _kept(tmp_path, software=[long, fake_defender.software("d-2", "edge", "1.0")])

    result = _call(kept, ["MSX.Operator"], "msx_inventory", {"dataset": "software"})

    page = result["structuredContent"]
    assert [row["deviceId"] for row in page["rows"]] == ["d-1"]
    assert len(result["content"][0]["text"]) > INVENTORY_ANSWER_CHARS
    assert page["next"]
