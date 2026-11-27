"""The deployment as production runs it, over the fake tenant.

``FakeEntra`` stands in for Microsoft sign-in and ``FakeGraph`` answers Graph and
Defender through a ``FakeTenantClient``. A portal test signs a person in to
Microsoft and then reads and writes the fake tenant as them; their portal role
comes from the Entra roles claim, as in production.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import pytest
from fake_defender import FakeDefender
from fake_entra import CLIENT, TENANT, EntraAccount, FakeCache, FakeEntra
from fake_exports import FakeExports
from fake_graph import FakeGraph, unbatch
from fake_tenant.client import DATA_DIR, FakeTenantClient
from fastapi.testclient import TestClient

from msx_agent.identity import person_id
from msx_agent.m365.connections import M365Connection
from msx_agent.m365.context import acting_connection
from msx_agent.m365.mode import readiness
from msx_agent.m365.runtime import Connected, M365Runtime
from msx_agent.portal.auth import Actor, Role
from msx_agent.store import TenantStore

KEY = base64.b64encode(bytes(range(32))).decode()
LIVE_ENV = {
    "MSX_AUTH_PROVIDER": "proxy",
    "MSX_ENTRA_TENANT_ID": TENANT,
    "MSX_ENTRA_CLIENT_ID": CLIENT,
    "MSX_ENTRA_CLIENT_SECRET": "test-only-not-a-secret",
    "MSX_TOKEN_ENC_KEY": KEY,
}
ADMIN = "admin@ops.example"
HOST = "msx.test"


def set_env(monkeypatch, env: dict[str, str | None]) -> None:
    for name in ("MSX_PROXY_EMAIL_HEADER", "MSX_PROXY_NAME_HEADER", *LIVE_ENV):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        if value is not None:
            monkeypatch.setenv(name, value)


@dataclass
class Live:
    store: TenantStore
    entra: FakeEntra
    tenant: FakeTenantClient  # the tenant itself, behind FakeGraph
    graph: FakeGraph
    _app: object | None = field(default=None, repr=False)

    @property
    def app(self):
        if self._app is None:
            from msx_agent.portal.app import create_app

            self._app = create_app(self.store)
        return self._app

    def settle(self) -> None:
        """Wait for the run-now work the app hands off (its requests answer at once)."""
        self.app.state.schedule_timer.drain()

    def browser(self, email: str = ADMIN) -> TestClient:
        client = TestClient(self.app, base_url=f"https://{HOST}")
        client.headers.update(
            {"x-forwarded-email": email, "x-forwarded-preferred-username": email.split("@")[0]}
        )
        return client

    def sign_in(self, browser: TestClient, *, roles: list[str] | None = None, next_path="/"):
        """Sign the browser's person in to Microsoft through the app's own routes."""
        email = browser.headers["x-forwarded-email"]
        self.entra.account = EntraAccount(
            upn=email.replace("@ops.example", "@contoso.example"),
            roles=list(["MSX.Admin"] if roles is None else roles),
        )
        start = browser.get("/auth/m365/start", params={"next": next_path}, follow_redirects=False)
        assert start.status_code == 303, start.text
        location = start.headers["location"]
        for _ in range(2):  # a silent attempt may hand over to an interactive one
            done = browser.get(
                "/auth/m365/callback", params=self.entra.answer(location), follow_redirects=False
            )
            location = done.headers.get("location", "")
            if not location.startswith("https://login.invalid/"):
                return done
        raise AssertionError("sign-in never finished")

    def signed_in(self, email: str = ADMIN, *, roles: list[str] | None = None) -> TestClient:
        browser = self.browser(email)
        self.sign_in(browser, roles=roles)
        return browser

    def connect(self, email: str = ADMIN, *, roles: list[str] | None = None) -> M365Connection:
        """Sign a person in without HTTP (workers, schedules, store-level tests)."""
        runtime = self.store.m365
        assert runtime is not None
        actor = Actor(id=person_id(email), email=email, name=email, role=Role.viewer)
        self.entra.account = EntraAccount(
            upn=email.replace("@ops.example", "@contoso.example"),
            roles=list(["MSX.Admin"] if roles is None else roles),
        )
        redirect = runtime.start(actor, host=HOST)
        outcome = runtime.finish(
            actor, cookie=redirect.cookie, params=self.entra.answer(redirect.url), host=HOST
        )
        if not isinstance(outcome, Connected):  # silent sign-in handed over
            outcome = runtime.finish(
                actor, cookie=outcome.cookie, params=self.entra.answer(outcome.url), host=HOST
            )
        assert isinstance(outcome, Connected)
        return outcome.connection

    @contextmanager
    def acting(self, email: str = ADMIN, *, roles: list[str] | None = None):
        """Run store-level code as this person's live Microsoft connection."""
        connection = self.connect(email, roles=roles)
        token = acting_connection.set(connection)
        try:
            yield connection
        finally:
            acting_connection.reset(token)


def make_live(
    tmp_path: Path,
    *,
    entra: FakeEntra | None = None,
    page_size: int | None = None,
    store: TenantStore | None = None,
    exports: FakeExports | None = None,
    defender: FakeDefender | None = None,
) -> Live:
    """A store with the deployment's live wiring over a fresh fake tenant, and, given
    ``exports`` or ``defender``, Intune's report exports or Defender's in front of it.

    The process environment must hold ``LIVE_ENV`` when the portal app is built."""
    store = store or TenantStore(data_dir=tmp_path / "portal")
    tenant = FakeTenantClient(DATA_DIR, tmp_path / "fake_tenant_state.json")
    graph = FakeGraph(tenant, page_size=page_size)
    handle = graph.handle
    if exports is not None:
        handle = exports.wrap(handle)
    if defender is not None:
        handle = defender.wrap(handle)
    transport = (
        graph.transport()
        if exports is None and defender is None
        else httpx.MockTransport(unbatch(handle))
    )
    entra = entra or FakeEntra(EntraAccount(upn="admin@contoso.example", roles=["MSX.Admin"]))
    store.m365 = M365Runtime(
        readiness(LIVE_ENV),
        store.backend,
        app_factory=entra.factory,
        cache_factory=FakeCache,
        transport=transport,
    )
    return Live(store, entra, tenant, graph)


@pytest.fixture
def live_env(monkeypatch):
    set_env(monkeypatch, LIVE_ENV)


@pytest.fixture
def live(live_env, tmp_path) -> Live:
    return make_live(tmp_path)
