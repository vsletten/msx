"""Stored delegated Microsoft connections: who signed in to the tenant, as whom.

One connection per signed-in person. It records both identities (D6): the
person signed in to msx, and the Entra ``oid``/UPN the writes run as. They need not
match. The MSAL token cache is sealed with AES-GCM under ``MSX_TOKEN_ENC_KEY``
and bound to this exact connection, so it can't be replayed as someone else.
Re-signing in as the same Entra account keeps the ``connection_id``, so
standing grants that recorded it keep working; another account gets a new id.
"""

from __future__ import annotations

import base64
import uuid
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field, ValidationError

from msx_agent.m365.vault import seal, unseal
from msx_agent.persistence.protocols import ConnectionRepo, Locks

# roles_checked_at when Entra last refused to confirm the roles claim.
ROLES_UNCONFIRMED = datetime(1970, 1, 1, tzinfo=UTC)


class M365Connection(BaseModel):
    connection_id: UUID = Field(default_factory=uuid.uuid4)
    person_id: UUID
    person_email: str
    tenant_id: str
    oid: UUID
    upn: str
    display_name: str = ""
    roles: list[str] = Field(default_factory=list)
    cache: str = Field(default="", repr=False)
    connected_at: datetime
    roles_checked_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None

    def public(self) -> dict[str, Any]:
        """Everything but the sealed cache, for the UI and audit views."""
        return self.model_dump(mode="json", exclude={"cache"}) | {"lapsed": self.lapsed}

    @property
    def lapsed(self) -> bool:
        """Entra refused a refresh: nothing runs as this connection until a new sign-in."""
        return self.roles_checked_at == ROLES_UNCONFIRMED

    def cache_context(self) -> str:
        return f"msx:m365-cache:{self.connection_id}:{self.person_id}:{self.tenant_id}:{self.oid}"


class ConnectionStore:
    def __init__(self, repo: ConnectionRepo, locks: Locks, key: bytes) -> None:
        self._repo = repo
        self._locks = locks
        self._key = key

    def get(self, person_id: UUID) -> M365Connection | None:
        return _load(self._repo.get(str(person_id)))

    def by_id(self, connection_id: UUID | str) -> M365Connection | None:
        wanted = str(connection_id)
        return next((c for c in self.list() if str(c.connection_id) == wanted), None)

    def list(self) -> list[M365Connection]:
        found = (_load(doc) for doc in self._repo.list())
        return sorted((c for c in found if c is not None), key=lambda c: c.person_email)

    def connect(
        self,
        *,
        person_id: UUID,
        person_email: str,
        tenant_id: str,
        oid: UUID,
        upn: str,
        display_name: str,
        roles: list[str],
        cache: str,
        now: datetime | None = None,
    ) -> M365Connection:
        at = now or datetime.now(UTC)
        with self._locks.mutex("m365"):
            prior = self.get(person_id)
            same_account = prior is not None and prior.oid == oid and prior.tenant_id == tenant_id
            connection = M365Connection(
                connection_id=prior.connection_id if same_account and prior else uuid.uuid4(),
                person_id=person_id,
                person_email=person_email,
                tenant_id=tenant_id,
                oid=oid,
                upn=upn,
                display_name=display_name,
                roles=sorted(set(roles)),
                connected_at=prior.connected_at if same_account and prior else at,
                roles_checked_at=at,
                last_used_at=prior.last_used_at if same_account and prior else None,
            )
            connection.cache = self._sealed(connection, cache)
            self._repo.put(str(person_id), connection.model_dump(mode="json"))
            return connection

    def open_cache(self, connection: M365Connection) -> str:
        if not connection.cache:
            return ""
        blob = base64.b64decode(connection.cache)
        return unseal(self._key, blob, context=connection.cache_context()).decode()

    def store_cache(
        self,
        connection: M365Connection,
        cache: str,
        *,
        roles: list[str] | None = None,
        now: datetime | None = None,
    ) -> M365Connection:
        """Persist a refreshed cache (and roles, when a fresh ID token carried them)."""

        at = now or datetime.now(UTC)
        with self._locks.mutex("m365"):
            current = self.get(connection.person_id)
            if current is None or current.connection_id != connection.connection_id:
                return connection  # replaced by a newer sign-in: keep that one
            current.cache = self._sealed(current, cache)
            current.last_used_at = at
            if roles is not None:
                current.roles = sorted(set(roles))
                current.roles_checked_at = at
            self._repo.put(str(current.person_id), current.model_dump(mode="json"))
            return current

    def unconfirm_roles(self, connection: M365Connection) -> M365Connection:
        """Mark the roles claim unconfirmed after a lapsed refresh (D2: no stale authority)."""

        with self._locks.mutex("m365"):
            current = self.get(connection.person_id)
            if (
                current is None
                or current.connection_id != connection.connection_id
                or current.roles_checked_at != connection.roles_checked_at
            ):
                return current or connection  # a newer sign-in or refresh confirmed them
            current.roles_checked_at = ROLES_UNCONFIRMED
            self._repo.put(str(current.person_id), current.model_dump(mode="json"))
            return current

    def _sealed(self, connection: M365Connection, cache: str) -> str:
        blob = seal(self._key, cache.encode(), context=connection.cache_context())
        return base64.b64encode(blob).decode()


def _load(doc: dict[str, Any] | None) -> M365Connection | None:
    # A masked row ('{}') or a foreign record is no connection at all.
    if not doc:
        return None
    try:
        return M365Connection.model_validate(doc)
    except ValidationError:
        return None
