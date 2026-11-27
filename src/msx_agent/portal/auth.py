"""HOST-2/3: identity from a trusted sign-in proxy, authority from the Entra roles claim."""

import getpass
import os
import re
from collections.abc import Mapping
from contextvars import ContextVar
from enum import IntEnum
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Request
from pydantic import BaseModel

from msx_agent.identity import person_id


class Role(IntEnum):
    viewer = 0
    operator = 1
    approver = 2
    admin = 3


class Actor(BaseModel):
    id: UUID
    email: str
    name: str
    role: Role


_actor: ContextVar[Actor] = ContextVar("msx_actor")
portal_origin: ContextVar[str | None] = ContextVar("msx_portal_origin", default=None)


def current_actor() -> Actor:
    return _actor.get()


# Hosted mode: msx runs behind a sign-in reverse proxy (e.g. oauth2-proxy) that
# authenticates each person and passes their identity in request headers. The proxy
# must strip any client-supplied copies of those headers; msx trusts them only when
# MSX_AUTH_PROVIDER is set, and acts on the tenant only when it is "proxy".
AUTH_PROVIDER_ENV = "MSX_AUTH_PROVIDER"
PROXY = "proxy"
EMAIL_HEADER_ENV = "MSX_PROXY_EMAIL_HEADER"
NAME_HEADER_ENV = "MSX_PROXY_NAME_HEADER"
# Where the proxy signs a person out (oauth2-proxy: /oauth2/sign_out). Unset: no
# sign-out control, since only the proxy can end its own session.
SIGN_OUT_URL_ENV = "MSX_PROXY_SIGN_OUT_URL"
DEFAULT_EMAIL_HEADER = "x-forwarded-email"
DEFAULT_NAME_HEADER = "x-forwarded-preferred-username"


def hosted() -> bool:
    return bool(os.environ.get(AUTH_PROVIDER_ENV))


def edge_blockers(env: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Why this process is not production behind a sign-in proxy (D7).

    Any other MSX_AUTH_PROVIDER value still requires identity headers but never
    reads as production, so a misspelled setting fails safe."""
    source = os.environ if env is None else env
    return () if source.get(AUTH_PROVIDER_ENV) == PROXY else ("no_edge",)


def production_edge(env: Mapping[str, str] | None = None) -> bool:
    return not edge_blockers(env)


def sign_out_url(env: Mapping[str, str] | None = None) -> str | None:
    source = os.environ if env is None else env
    if not production_edge(source):
        return None
    return source.get(SIGN_OUT_URL_ENV, "").strip() or None


def identity_headers(env: Mapping[str, str] | None = None) -> tuple[str, str]:
    """The (email, display name) headers the sign-in proxy sets."""
    source = os.environ if env is None else env
    email = source.get(EMAIL_HEADER_ENV, "").strip() or DEFAULT_EMAIL_HEADER
    name = source.get(NAME_HEADER_ENV, "").strip() or DEFAULT_NAME_HEADER
    return email.lower(), name.lower()


def resolve_actor(request: Request) -> Actor | None:
    # A laptop is operated by the OS user. Never trust a client's identity
    # headers there: only a hosted sign-in proxy strips and replaces those headers.
    if not hosted():
        user = getpass.getuser()
        return Actor(id=person_id(user), email=user, name=user, role=Role.admin)
    email_header, name_header = identity_headers()
    email = (request.headers.get(email_header) or "").strip().lower()
    if not email:
        return None
    name = request.headers.get(name_header, "").strip() or email

    # Authority comes only from the validated Entra roles claim, never from email:
    # without a live Microsoft connection a person is a viewer.
    return Actor(id=person_id(email), email=email, name=name, role=Role.viewer)


def required_role(path: str, method: str) -> Role:
    if path == "/api/notifications/config" and method != "GET":
        return Role.admin
    if method not in {"GET", "HEAD", "OPTIONS"} and (
        re.fullmatch(
            r"/api/(?:vra/)?plans/[^/]+/(?:approve|reject|execute|verify|steps/[^/]+/approve)", path
        )
        or re.fullmatch(r"/api/schedules/[^/]+/runs/[^/]+/cancel", path)
        or (method == "DELETE" and re.fullmatch(r"/api/schedules/[^/]+", path))
        or path == "/api/gates/sign"
    ):
        return Role.approver
    if path.startswith("/api/inventory/"):
        # INV-12: the whole fleet in bulk is for the role that turns the inventory sync
        # on; a viewer reads what a page shows.
        return Role.operator
    if path == "/api/scenarios/cves/jobs":
        # Starts a read of the tenant's CVEs that changes nothing: a viewer reads the
        # tenant's subjects (GET /api/scenarios/users), and this is one of them.
        return Role.viewer
    return Role.viewer if method in {"GET", "HEAD", "OPTIONS"} else Role.operator


TENANT_WIDE_REFUSAL = (
    "This acts on the Microsoft tenant this deployment is connected to. Sign in to "
    "Microsoft with an MSX app role first."
)


def tenant_refusal_first(path: str, method: str, live: bool) -> bool:
    """AUTH-TENANT-FIRST: without a live connection, a change is refused for the tenant.

    msx works only on its Microsoft tenant, so a person with no live connection
    hears "sign in to Microsoft" (409, TenantUnavailable or MicrosoftNotConnected)
    before any role check (403) could tell them they lack an app role."""
    return not live and path.startswith("/api/") and method not in {"GET", "HEAD", "OPTIONS"}


def own_origin(request: Request) -> bool:
    origin = request.headers.get("origin")
    if origin:
        try:
            parsed = urlsplit(origin)
        except ValueError:
            return False
        return parsed.scheme in {"http", "https"} and parsed.netloc == request.headers.get(
            "host", ""
        )
    return request.headers.get("sec-fetch-site") in {None, "same-origin", "none"}
