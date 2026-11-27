"""Entra app-registration settings for delegated Microsoft sign-in (D6).

They come from the deployment's secrets. Values are never logged, echoed or put in
an error message: errors name the variable only.
"""

from __future__ import annotations

import base64
import binascii
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from uuid import UUID

LOGIN = "https://login.microsoftonline.com"
ENV = (
    "MSX_ENTRA_TENANT_ID",
    "MSX_ENTRA_CLIENT_ID",
    "MSX_ENTRA_CLIENT_SECRET",
    "MSX_TOKEN_ENC_KEY",
)


class EntraConfigError(ValueError):
    """The Entra secrets are present but unusable; the message names variables only."""


@dataclass(frozen=True)
class EntraSettings:
    tenant_id: str
    client_id: str
    client_secret: str = field(repr=False)
    token_key: bytes = field(repr=False)

    @property
    def authority(self) -> str:
        return f"{LOGIN}/{self.tenant_id}"


def entra_settings(env: Mapping[str, str] | None = None) -> EntraSettings | None:
    """None when no Entra secret is set; ``EntraConfigError`` when they're incomplete."""

    source = os.environ if env is None else env
    values = {name: (source.get(name) or "").strip() for name in ENV}
    if not any(values.values()):
        return None
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise EntraConfigError("set " + ", ".join(missing))
    ids = {}
    for name in ("MSX_ENTRA_TENANT_ID", "MSX_ENTRA_CLIENT_ID"):
        try:
            ids[name] = str(UUID(values[name]))
        except ValueError:
            raise EntraConfigError(f"{name} must be a GUID") from None
    try:
        key = base64.b64decode(values["MSX_TOKEN_ENC_KEY"], validate=True)
    except (binascii.Error, ValueError):
        key = b""
    if len(key) != 32:
        raise EntraConfigError(
            "MSX_TOKEN_ENC_KEY must be 32 bytes, base64 (e.g. openssl rand -base64 32)"
        )
    return EntraSettings(
        tenant_id=ids["MSX_ENTRA_TENANT_ID"],
        client_id=ids["MSX_ENTRA_CLIENT_ID"],
        client_secret=values["MSX_ENTRA_CLIENT_SECRET"],
        token_key=key,
    )
