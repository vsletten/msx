"""Leaver assurance: seven receipt-backed checks, read-only runs, and a mock cleanup loop."""

from msx_agent.chassis.leaver import assure_leaver

RESIDUAL_UPN = "user3@contoso.example"
CLEAN_UPN = "user4@contoso.example"


def test_residual_leaver_names_each_surface_and_receipts(client) -> None:
    report = assure_leaver(client, RESIDUAL_UPN)

    assert report.status == "residual"
    assert report.residual_count == 2
    assert {surface.surface for surface in report.surfaces} == {
        "account",
        "sessions",
        "sign-ins",
        "group memberships",
        "app assignments",
        "licenses",
        "managed devices",
    }
    by_surface = {surface.surface: surface for surface in report.surfaces}
    assert by_surface["app assignments"].status == "residual"
    assert "Contoso Expense Portal" in by_surface["app assignments"].summary
    assert by_surface["managed devices"].status == "residual"
    assert "DEVICE-04" in by_surface["managed devices"].summary
    assert all(
        surface.receipt.source.startswith("https://learn.microsoft.com")
        for surface in report.surfaces
    )


def test_clean_control_is_fully_removed(client) -> None:
    report = assure_leaver(client, CLEAN_UPN)

    assert report.status == "clean"
    assert report.residual_count == 0
    assert all(surface.status == "removed" for surface in report.surfaces)


def test_leaver_assurance_is_graph_read_only(client) -> None:
    assure_leaver(client, RESIDUAL_UPN)

    assert client.write_calls == []
    assert len(client.transcript) == 6  # user packet proves account + session state
    assert all(call.method == "GET" for call in client.transcript)


def test_unknown_leaver_is_explicit(client) -> None:
    report = assure_leaver(client, "nobody@contoso.example")

    assert report.status == "not_found"
    assert report.surfaces == []
    assert "No offboarded user" in report.headline
    assert client.write_calls == []
