"""The domain depends on the narrow GraphPort contract, not the fixture client."""

from pathlib import Path

from fake_tenant.client import FakeTenantClient

from msx_agent.graph.port import GraphPort


def test_fixture_graph_client_satisfies_graph_port(tmp_path) -> None:
    client = FakeTenantClient(tmp_path)
    assert isinstance(client, GraphPort)


def test_graph_port_excludes_fixture_only_simulation_hooks() -> None:
    mock_only = {
        "simulate_out_of_band_member_removal",
        "simulate_persistent_noncompliance",
    }
    assert all(not hasattr(GraphPort, name) for name in mock_only)


def test_domain_modules_type_against_graph_port() -> None:
    source_root = Path(__file__).parents[1] / "src" / "msx_agent"
    allowed = {Path("store.py")}
    offenders = [
        str(path.relative_to(source_root))
        for path in source_root.rglob("*.py")
        if path.relative_to(source_root) not in allowed
        and path.relative_to(source_root).parts[0] not in {"graph", "portal"}
        and any(
            marker in path.read_text()
            for marker in ("FakeTenantClient", "FakeRouteError", "._fixture(")
        )
    ]
    assert offenders == []
