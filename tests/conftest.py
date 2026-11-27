from pathlib import Path

import pytest
from fake_graph import FakeGraph, token_provider
from fake_tenant.client import DATA_DIR, FakeTenantClient

from msx_agent.graph.live import LiveGraphClient


@pytest.fixture
def client(tmp_path) -> FakeTenantClient:
    """The fake tenant, in process, with per-test tenant state."""
    return FakeTenantClient(DATA_DIR, tmp_path / "graph" / "tenant_state.json")


@pytest.fixture
def fake_tenant_dir() -> Path:
    return DATA_DIR


@pytest.fixture(autouse=True)
def acts_on_fake_tenant(request, monkeypatch):
    """Store-level and laptop-portal tests act on the fake tenant, in process.

    Production has exactly one tenant source: the deployment's M365 runtime and
    the person's live connection (``TenantStore.client``). Tests that install a
    runtime (the ``live`` harness) take that real path untouched; every other
    test gets the fake tenant behind the same seam, with per-store state, so
    playbook, plan and schedule logic is exercised against tenant-shaped data.
    Sign-in, roles and refusals are proven through the ``live`` harness, and
    ``@pytest.mark.no_tenant`` runs a test with no tenant at all.
    """
    if request.node.get_closest_marker("no_tenant"):
        yield
        return
    from fake_entra import TENANT

    from msx_agent.store import TenantStore

    real_client = TenantStore.client
    real_tenant = TenantStore.acting_tenant
    real_live = TenantStore.tenant_live

    def client(self, *, writes: bool = False):
        if self.m365 is not None:
            return real_client(self, writes=writes)
        return FakeTenantClient(DATA_DIR, self.data_dir / "fake_tenant_state.json")

    def acting_tenant(self):
        return real_tenant(self) if self.m365 is not None else TENANT

    def tenant_live(self, connection):
        return real_live(self, connection) if self.m365 is not None else True

    monkeypatch.setattr(TenantStore, "client", client)
    monkeypatch.setattr(TenantStore, "acting_tenant", acting_tenant)
    monkeypatch.setattr(TenantStore, "tenant_live", tenant_live)
    yield


# A global unicast address for webhook hosts in tests; nothing ever connects to it.
PUBLIC_ADDRESS = "20.190.128.10"


@pytest.fixture(autouse=True)
def tenant_clock_and_in_process_webhooks(monkeypatch):
    """Every test's tenant keeps UTC, and a notification webhook answers 202 in process.

    A test of an unset zone deletes MSX_TENANT_TIMEZONE; a delivery test gives
    the store its own ``notify_transport``. Nothing ever leaves the machine."""
    import httpx

    from msx_agent.monitor import notify

    monkeypatch.setenv("MSX_TENANT_TIMEZONE", "UTC")
    monkeypatch.setattr(
        notify, "_default_transport", lambda: httpx.MockTransport(lambda _: httpx.Response(202))
    )
    # Every webhook host resolves to a public address (never contacted: the
    # transport above answers in process). A test of the address check gives
    # the notifier its own resolver.
    monkeypatch.setattr(notify, "_resolve", lambda host, port: [PUBLIC_ADDRESS])


# The PG run executes the same suite; genuine file-format tests keep their file backend.
from pg_support import pg_backend_factory, postgres_url  # noqa: E402, F401


@pytest.fixture(autouse=True)
def selected_test_backend(request, monkeypatch):
    import os

    from msx_agent import persistence
    from msx_agent.state_paths import default_state_path

    if os.environ.get("MSX_TEST_BACKEND") != "pg":
        yield
        return
    if request.node.get_closest_marker("file_backend"):
        monkeypatch.delenv("DATABASE_URL", raising=False)
        yield
        return
    factory = request.getfixturevalue("pg_backend_factory")
    monkeypatch.setattr(
        persistence,
        "select_backend",
        lambda data_dir, state_path, **kwargs: factory(Path(state_path).resolve()),
    )
    monkeypatch.setenv("DATABASE_URL", factory(default_state_path()).url)
    yield


@pytest.fixture(params=["in_process", "live"])
def graph_client(request, tmp_path):
    """The fake tenant in process, and behind HTTP.

    ``live`` is ``LiveGraphClient`` (writes enabled, as production builds it)
    talking HTTP to the fake-Graph harness, which answers through a
    ``FakeTenantClient`` and pages every collection one item at a time. A
    module opts in by overriding ``client`` with it.
    """
    tenant = FakeTenantClient(DATA_DIR, tmp_path / "graph" / "tenant_state.json")
    if request.param == "in_process":
        yield tenant
        return
    fake = FakeGraph(tenant, page_size=1)
    transport = fake.transport()
    with LiveGraphClient(token_provider, allow_writes=True, transport=transport) as http_client:
        yield http_client


from live_harness import live, live_env  # noqa: E402, F401
