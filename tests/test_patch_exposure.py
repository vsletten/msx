"""Patch-exposure domain behavior."""

from pathlib import Path

from msx_agent import sources
from msx_agent.chassis import patch_exposure
from msx_agent.chassis.patch_exposure import UrgencyLevel
from msx_agent.fleet.posture import NotificationMode
from msx_agent.monitor.notify import NotificationConfig, Notifier
from msx_agent.store import TenantStore


def test_list_recommendations_returns_the_tenants_recommendations(client):
    recommendations = patch_exposure.list_recommendations(client)

    assert any(r.id == "va-_-contoso-_-telemetry-agent" for r in recommendations)
    # The CVE targets are the tenant's CVE list, a portal job: no Defender row per device
    # is read here.
    assert not any("machinesVulnerabilities" in call.url for call in client.transcript)


def test_cve_run_tracks_targeting_coverage_and_reports_deployment_state_unavailable(client):
    first = patch_exposure.run(
        client,
        "CVE-2026-0001",
        kind=patch_exposure.ExposureTargetKind.CVE,
        notify=NotificationMode.DIGEST,
    )

    assert first.target_id == "CVE-2026-0001"
    assert first.target_kind == patch_exposure.ExposureTargetKind.CVE
    assert first.urgency.level == UrgencyLevel.ACT_NOW
    assert [e.profile_id for e in first.expedites] == ["f17f8b0f-9e5a-4d3a-ae17-6f8a9c7de001"]
    assert first.cohorts.uncovered
    # Deployment state needs the Intune report export, which msx doesn't read yet: a
    # targeted device is "report unavailable", never assumed failed or stale.
    assert first.cohorts.report_unavailable
    assert not first.cohorts.failed
    assert not first.delta
    assert first.receipts
    assert client.write_calls == []

    second = patch_exposure.run(
        client,
        "CVE-2026-0001",
        kind=patch_exposure.ExposureTargetKind.CVE,
        notify=NotificationMode.PER_EVENT,
        previous=first,
    )

    assert second.delta is not None
    assert second.delta.prior_run_id == first.run_id
    assert not second.delta.newly_installed
    assert client.write_calls == []


def test_negative_control_path_is_planned_monitor(client, tmp_path):
    run = patch_exposure.run(
        client,
        "CVE-2026-0002",
        kind=patch_exposure.ExposureTargetKind.CVE,
        notify=NotificationMode.PER_EVENT,
    )

    assert run.urgency.level == UrgencyLevel.PLANNED_MONITOR
    assert not run.cohorts.failed
    assert "PLANNED/MONITOR" in run.urgency.summary
    assert run.notifications == []


def test_recommendation_mode_is_aggregate_only(client, tmp_path):
    run = patch_exposure.run(
        client,
        "va-_-contoso-_-telemetry-agent",
        kind=patch_exposure.ExposureTargetKind.RECOMMENDATION,
        notify=NotificationMode.PER_EVENT,
    )

    assert run.target_kind == patch_exposure.ExposureTargetKind.RECOMMENDATION
    assert run.urgency.level == UrgencyLevel.PLANNED_MONITOR
    assert not run.report_rows
    assert run.cohorts.exposed == []


def test_notifier_deduplicates_patch_exposure_scenario_lines(tmp_path: Path) -> None:
    notifier = Notifier(
        tmp_path,
        NotificationConfig(channels=["teams"]),
        backend=TenantStore(data_dir=tmp_path).backend,
    )
    first = notifier.notify(["alpha", "beta"], scenario="patch-exposure")
    second = notifier.notify(["beta", "gamma"], scenario="patch-exposure")

    assert len(first) == 2
    assert len(second) == 1
    outbox = notifier.outbox()
    assert len(outbox) == 3
    events = [entry.event for entry in outbox]
    assert events == ["alpha", "beta", "gamma"]


def test_client_survives_missing_intune_seed(tmp_path) -> None:
    """Missing seed file must yield the same keys the loaded branch returns."""
    from fake_tenant.client import FakeTenantClient

    empty_fixtures = tmp_path / "fixtures"
    empty_fixtures.mkdir()
    client = FakeTenantClient(empty_fixtures)
    assert client._intune_seed == {"profiles": [], "groups": [], "assignments": {}}


def test_outbox_dedup_is_scoped_per_scenario(tmp_path) -> None:
    """The same event from two scenarios records twice; a repeat within one records once."""
    from msx_agent.monitor.notify import NotificationConfig, Notifier

    notifier = Notifier(
        tmp_path,
        NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/msx"),
        backend=TenantStore(data_dir=tmp_path).backend,
    )
    first = notifier.notify(["Device failed: X"], scenario="deployment-tracking")
    repeat = notifier.notify(["Device failed: X"], scenario="deployment-tracking")
    other_scope = notifier.notify(["Device failed: X"], scenario="patch-intelligence")
    assert len(first) == 1 and len(other_scope) == 1
    assert repeat == []  # unchanged event under the same scenario is not re-recorded


def test_a_run_names_its_devices_as_defender_does(client):
    # Cohorts list Entra device ids; the portal shows Defender's computer name for each.
    run = patch_exposure.run(
        client,
        "CVE-2026-0001",
        kind=patch_exposure.ExposureTargetKind.CVE,
        notify=NotificationMode.DIGEST,
    )

    assert run.device_names
    cohort_ids = {device for ids in run.cohorts.model_dump().values() for device in ids}
    assert cohort_ids & set(run.device_names)
    assert all(name and name != device for device, name in run.device_names.items())


class _DefenderSays:
    """The fake tenant, with Defender's answer to each URL whose path ends in a given suffix
    replaced."""

    def __init__(self, client, answers: dict[str, dict]) -> None:
        self._client = client
        self._answers = answers

    def __getattr__(self, name):
        return getattr(self._client, name)

    def get(self, url: str, purpose: str = ""):
        for suffix, answer in self._answers.items():
            if url.split("?")[0].endswith(suffix):
                return answer
        return self._client.get(url, purpose)


VULNERABILITY = f"{sources.MDE_API}/api/vulnerabilities/CVE-2026-0001"
REFERENCES = f"{VULNERABILITY}/machineReferences"
MACHINES = f"{sources.MDE_API}/api/machines"


def test_a_cve_no_device_is_exposed_to_is_nothing_to_act_on(client):
    # CVE-2026-0001 is high severity. Once its devices are patched, Defender lists none
    # exposed and counts none: a brief run then, from the CVE list read before, has nothing
    # to act on, and nothing left to cover.
    defender = _DefenderSays(
        client,
        {
            "/machineReferences": {"value": []},
            "/vulnerabilities/CVE-2026-0001": client.get(VULNERABILITY) | {"exposedMachines": 0},
        },
    )
    run = patch_exposure.run(
        defender,
        "CVE-2026-0001",
        kind=patch_exposure.ExposureTargetKind.CVE,
        notify=NotificationMode.DIGEST,
    )

    assert run.urgency.level == UrgencyLevel.PLANNED_MONITOR
    assert run.urgency.rationale == "Defender lists no exposed device: there is nothing to act on."
    assert run.urgency.coverage_complete is True


def test_exposure_defender_counts_but_lists_no_device_for_is_not_downgraded(client):
    # Defender's count says devices are exposed, but it lists none of them to this person:
    # msx can't name or cover them, so a high-severity CVE still needs action.
    exposed = client.get(VULNERABILITY)["exposedMachines"]
    assert exposed > 0
    run = patch_exposure.run(
        _DefenderSays(client, {"/machineReferences": {"value": []}}),
        "CVE-2026-0001",
        kind=patch_exposure.ExposureTargetKind.CVE,
        notify=NotificationMode.DIGEST,
    )

    assert run.urgency.level == UrgencyLevel.ACT_NOW
    assert run.urgency.rationale == (
        f"Immediate action is needed: Defender counts {exposed} exposed "
        f"device{'s' if exposed != 1 else ''} but lists none of them to msx."
    )
    assert run.urgency.coverage_complete is False
    assert f"unlisted={exposed}" in run.urgency.summary


def test_a_cve_on_devices_msx_cant_match_to_intune_names_them(client):
    # Defender lists the exposed devices but not in its machine list (not Entra joined, or
    # outside the signed-in person's device groups), so no exposed device has an Entra id.
    run = patch_exposure.run(
        _DefenderSays(client, {"/api/machines": {"value": []}}),
        "CVE-2026-0001",
        kind=patch_exposure.ExposureTargetKind.CVE,
        notify=NotificationMode.PER_EVENT,
    )

    assert run.cohorts.unmatched and not run.cohorts.exposed
    # PX-6, PX-7: each keyed by the machine id Defender references, and named as it names it.
    references = client.get(REFERENCES)["value"]
    assert run.cohorts.unmatched == sorted(ref["id"] for ref in references)
    assert run.device_names == {ref["id"]: ref["computerDnsName"] for ref in references}
    assert run.urgency.level == UrgencyLevel.ACT_NOW
    count = len(run.cohorts.unmatched)
    devices = f"{count} device{'s' if count != 1 else ''}"
    assert run.urgency.rationale == (
        f"Immediate action is needed: {devices} msx can't match to Intune "
        f"{'remains' if count == 1 else 'remain'} exposed."
    )
    assert run.urgency.coverage_complete is False
    assert f"unmatched={count}" in run.urgency.summary
    assert f"CVE-2026-0001: {devices.replace('device', 'exposed device')}" in run.notifications


def test_two_machines_outside_entra_with_one_name_are_two_devices(client):
    # PX-6: Defender lists two exposed machines without Entra ids under one computer name
    # (a kiosk reimaged and onboarded again, say). Each is a device of its own.
    machines = client.get(MACHINES)["value"]
    first, second = machines[0]["id"], machines[1]["id"]
    kiosk = "kiosk.contoso.example"
    outside_entra = [
        m | {"aadDeviceId": None, "computerDnsName": kiosk} if m["id"] in (first, second) else m
        for m in machines
    ]
    run = patch_exposure.run(
        _DefenderSays(client, {"/api/machines": {"value": outside_entra}}),
        "CVE-2026-0001",
        kind=patch_exposure.ExposureTargetKind.CVE,
        notify=NotificationMode.PER_EVENT,
    )

    assert run.cohorts.unmatched == sorted([first, second])
    assert {first, second} <= set(run.cohorts.stale)
    assert run.device_names[first] == run.device_names[second] == kiosk  # PX-7
    assert run.urgency.level == UrgencyLevel.ACT_NOW
    assert "2 devices msx can't match to Intune" in run.urgency.rationale
    assert "unmatched=2" in run.urgency.summary
    assert f"CVE-2026-0001: {len(machines)} exposed devices" in run.notifications


def test_a_device_intune_doesnt_hold_keeps_its_entra_id_and_counts_once(client):
    # PX-6: Defender maps each exposed machine to Entra, but Intune holds none of them. Each
    # is unmatched under the Entra id it's exposed under, so it counts once, not twice.
    run = patch_exposure.run(
        _DefenderSays(client, {"/deviceManagement/managedDevices": {"value": []}}),
        "CVE-2026-0001",
        kind=patch_exposure.ExposureTargetKind.CVE,
        notify=NotificationMode.PER_EVENT,
    )

    assert run.cohorts.exposed and run.cohorts.unmatched == run.cohorts.exposed
    count = len(run.cohorts.exposed)
    assert f"unmatched={count}" in run.urgency.summary
    assert f"{count} devices msx can't match to Intune" in run.urgency.rationale
    assert f"CVE-2026-0001: {count} exposed devices" in run.notifications


def _brief(tenant, previous=None):
    return patch_exposure.run(
        tenant,
        "CVE-2026-0001",
        kind=patch_exposure.ExposureTargetKind.CVE,
        notify=NotificationMode.PER_EVENT,
        previous=previous,
    )


def _with_outside_entra(client, machines: dict[str, str]):
    """The fake tenant, with Defender also listing these machines (id → computer name)
    exposed, none joined to Entra."""
    return _DefenderSays(
        client,
        {
            "/machineReferences": {
                "value": [
                    *client.get(REFERENCES)["value"],
                    *({"id": m, "computerDnsName": name} for m, name in machines.items()),
                ]
            },
            "/api/machines": {
                "value": [
                    *client.get(MACHINES)["value"],
                    *(
                        {"id": m, "computerDnsName": name, "aadDeviceId": None}
                        for m, name in machines.items()
                    ),
                ]
            },
        },
    )


def test_a_device_msx_cant_match_arriving_and_leaving_is_reported(client):
    # PX-8: the delta compares every device Defender lists exposed, matched to Intune or not,
    # so per-event notifications report an unmatched device arriving and leaving. PX-9: by
    # Defender's computer name, from the run before once Defender no longer lists it.
    kiosk_id, kiosk = "f" * 40, "kiosk-01.contoso.example"

    before = _brief(client)
    arrived = _brief(_with_outside_entra(client, {kiosk_id: kiosk}), before)
    left = _brief(client, arrived)

    assert arrived.cohorts.unmatched == [kiosk_id]
    assert arrived.device_names[kiosk_id] == kiosk
    assert arrived.delta.newly_exposed == [kiosk_id]
    assert f"newly exposed: {kiosk}" in arrived.notifications
    assert left.delta.no_longer_exposed == [kiosk_id]
    assert not left.delta.newly_exposed
    assert kiosk_id not in left.device_names
    assert f"no longer exposed: {kiosk}" in left.notifications
    assert f"  No longer exposed: {kiosk}" in left.render().splitlines()


def test_the_delta_names_devices_matched_to_entra(client):
    # PX-9: Defender lists no device exposed, then the fake tenant's three: each arrives
    # under Defender's computer name, not its Entra id.
    before = _brief(_DefenderSays(client, {"/machineReferences": {"value": []}}))
    after = _brief(client, before)

    names = [after.device_names[key] for key in after.delta.newly_exposed]
    assert sorted(names) == sorted(m["computerDnsName"] for m in client.get(MACHINES)["value"])
    assert f"newly exposed: {', '.join(names)}" in after.notifications


def test_devices_sharing_a_computer_name_show_their_ids(client):
    # PX-9: a kiosk reimaged and onboarded again is a new Defender machine under the old
    # name. The old one leaves as the new one arrives: both read "kiosk", so each shows
    # its machine id too, and neither line reads like another device's.
    old, new, kiosk = "a" * 40, "b" * 40, "kiosk-01.contoso.example"

    before = _brief(_with_outside_entra(client, {old: kiosk}))
    reimaged = _brief(_with_outside_entra(client, {new: kiosk}), before)

    assert reimaged.delta.newly_exposed == [new]
    assert reimaged.delta.no_longer_exposed == [old]
    assert f"newly exposed: {kiosk} ({new})" in reimaged.notifications
    assert f"no longer exposed: {kiosk} ({old})" in reimaged.notifications

    # Two arrive at once under one name.
    twins = _brief(_with_outside_entra(client, {old: kiosk, new: kiosk}), _brief(client))
    assert f"newly exposed: {kiosk} ({old}), {kiosk} ({new})" in twins.notifications

    # A device renamed since the run before still counts under its old name: a new device
    # arriving under that name shows its id.
    renamed = _brief(
        _with_outside_entra(client, {old: "kiosk-02.contoso.example", new: kiosk}), before
    )
    assert renamed.delta.newly_exposed == [new]
    assert f"newly exposed: {kiosk} ({new})" in renamed.notifications
