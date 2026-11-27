"""D7: when msx may touch the real tenant.

Live only when *all* hold: production behind a sign-in proxy
(``MSX_AUTH_PROVIDER=proxy``), valid Entra configuration, and a stored Microsoft
connection for the identity whose token would be used, whose sign-in hasn't
lapsed. A deployment that can't reach its tenant is "unavailable"; a person
without a live Microsoft sign-in is "signed_out". Neither reads or writes any
tenant data.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from msx_agent.m365.settings import EntraConfigError, EntraSettings, entra_settings
from msx_agent.portal.auth import edge_blockers

if TYPE_CHECKING:
    from msx_agent.m365.connections import M365Connection


class Blocker(StrEnum):
    NO_EDGE = "no_edge"
    NO_TENANT_CONFIG = "no_tenant_config"
    INVALID_TENANT_CONFIG = "invalid_tenant_config"
    NO_MICROSOFT_ACCOUNT = "no_microsoft_account"
    SIGN_IN_LAPSED = "sign_in_lapsed"


BLOCKER_TEXT = {
    Blocker.NO_EDGE: "not behind a sign-in proxy",
    Blocker.NO_TENANT_CONFIG: "no Entra app registration is configured",
    Blocker.INVALID_TENANT_CONFIG: "the Entra configuration is incomplete or invalid",
    Blocker.NO_MICROSOFT_ACCOUNT: "you haven't signed in to Microsoft yet",
    Blocker.SIGN_IN_LAPSED: "your Microsoft sign-in has lapsed",
}


@dataclass(frozen=True)
class Readiness:
    """The deployment half of D7, fixed for the process."""

    settings: EntraSettings | None
    blockers: tuple[Blocker, ...]
    config_error: str | None = None

    @property
    def live_capable(self) -> bool:
        return self.settings is not None and not self.blockers


def readiness(env: Mapping[str, str] | None = None) -> Readiness:
    source = os.environ if env is None else env
    blockers = [Blocker(reason) for reason in edge_blockers(source)]
    settings: EntraSettings | None = None
    error: str | None = None
    try:
        settings = entra_settings(source)
    except EntraConfigError as exc:
        error = str(exc)
        blockers.append(Blocker.INVALID_TENANT_CONFIG)
    else:
        if settings is None:
            blockers.append(Blocker.NO_TENANT_CONFIG)
    return Readiness(settings if not blockers else None, tuple(blockers), error)


def mode_for(
    ready: Readiness, connection: M365Connection | None
) -> tuple[str, tuple[Blocker, ...]]:
    """``("live", ())`` only when the deployment and this connection both allow it.

    Otherwise ``"unavailable"`` when the deployment can't reach its tenant, or
    ``"signed_out"`` when this person has no live Microsoft sign-in."""

    blockers = ready.blockers
    if connection is None or connection.revoked_at is not None:
        blockers = (*blockers, Blocker.NO_MICROSOFT_ACCOUNT)
    elif ready.settings is not None and connection.tenant_id != ready.settings.tenant_id:
        blockers = (*blockers, Blocker.NO_MICROSOFT_ACCOUNT)
    elif connection.lapsed:
        blockers = (*blockers, Blocker.SIGN_IN_LAPSED)
    if ready.blockers:
        return "unavailable", blockers
    return ("signed_out" if blockers else "live"), blockers
