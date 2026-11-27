"""Monitoring pillar: notifications fire once and never send, and RCA isolates
the cross-silo cause of a failed update report row with receipts."""

from datetime import UTC, datetime

import pytest

from msx_agent.chassis.receipts import ApiCall
from msx_agent.monitor.notify import NotificationConfig, Notifier
from msx_agent.monitor.rca import diagnose_update_failure
from msx_agent.monitor.rollout import DeviceRow

# A fake-tenant device whose Intune and Defender channels checked in recently.
FAILED_AAD_DEVICE = "9c3f1064-99e3-4c77-b080-2f6053e52d03"
NOW = datetime(2026, 7, 10, 12, 0, tzinfo=UTC)
PORTAL = ApiCall(method="POST", url="/api/rca/update-failure")


def _failed_row() -> DeviceRow:
    return DeviceRow(
        device_name="DEVICE-03",
        aad_device_id=FAILED_AAD_DEVICE,
        client_state="failed",
        client_substate="downloadFailed",
        hex_error_code="0x80072EE2",
        last_check_in=NOW,
    )


def test_rca_isolates_selective_egress_with_cross_silo_receipts(client) -> None:
    diagnosis = diagnose_update_failure(client, _failed_row(), received=PORTAL, clock=lambda: NOW)
    assert "selective proxy/firewall filtering" in diagnosis.verdict
    assert "0x80072EE2" in diagnosis.verdict

    kinds = [f.kind for f in diagnosis.findings]
    assert kinds.count("cause") == 1
    assert kinds.count("exonerated") == 2  # Intune channel + Defender channel

    sources_seen = {r.source for f in diagnosis.findings for r in f.receipts}
    # cross-silo: report columns + WU error KB + Intune device + MDE machine
    assert any("windows-autopatch" in s for s in sources_seen)
    assert any("common-windows-update-errors" in s for s in sources_seen)
    assert any("manageddevice" in s for s in sources_seen)
    assert any("defender-endpoint" in s for s in sources_seen)
    assert diagnosis.remediation and "windowsupdate" in diagnosis.remediation.lower()


def test_rca_cites_how_the_failing_row_reached_it_not_a_call_msx_never_made(client) -> None:
    # msx doesn't read Intune's report export yet: the failing row comes from the caller,
    # so the cause's receipt names the request that brought it.
    received = ApiCall(method="POST", url="/api/rca/update-failure")
    diagnosis = diagnose_update_failure(client, _failed_row(), received=received, clock=lambda: NOW)
    calls = [r.call for f in diagnosis.findings for r in f.receipts]
    assert not any("exportJobs" in call.url for call in calls)
    (cause,) = [f for f in diagnosis.findings if f.kind == "cause"]
    assert cause.receipts[0].call == received
    assert not any("exportJobs" in call.url for call in client.transcript)


def test_rca_is_read_only(client) -> None:
    before = len(client.write_calls)
    diagnose_update_failure(client, _failed_row(), received=PORTAL, clock=lambda: NOW)
    assert len(client.write_calls) == before


@pytest.mark.file_backend
def test_notifier_records_the_scenario_and_tolerates_unlabeled_history(tmp_path) -> None:
    notifier = Notifier(
        tmp_path,
        NotificationConfig(channels=["webhook"], webhook_url="https://hooks.contoso.example/msx"),
    )
    entries = notifier.notify(["Device failed: X"], scenario="deployment-tracking")
    assert all(e.scenario == "deployment-tracking" for e in entries)

    # pre-label outbox lines (no scenario key) must still load
    with notifier.outbox_path.open("a") as fh:
        line = entries[0].model_dump_json(exclude={"scenario"})
        fh.write(line + "\n")
    loaded = notifier.outbox()
    assert loaded[-1].scenario == ""
