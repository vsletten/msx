"""m365_connections on Postgres: the sealed cache stays in its own column."""

from datetime import UTC, datetime
from uuid import UUID

import psycopg
import pytest

from msx_agent.identity import person_id
from msx_agent.m365.connections import ConnectionStore

KEY = bytes(range(32))
TENANT = "11111111-2222-3333-4444-555555555555"
EMAIL = "alex@ops.example"


@pytest.fixture
def pg(pg_backend_factory):
    return pg_backend_factory("m365")


def _connect(store: ConnectionStore, email: str = EMAIL):
    return store.connect(
        person_id=person_id(email),
        person_email=email,
        tenant_id=TENANT,
        oid=UUID("00000000-0000-0000-0000-00000000a11c"),
        upn="admin@contoso.example",
        display_name="Admin",
        roles=["MSX.Admin"],
        cache='{"refresh_token": "fake-refresh-token"}',
    )


def test_the_sealed_cache_never_enters_the_json_document(pg) -> None:
    store = ConnectionStore(pg.connections, pg.locks, KEY)
    connection = _connect(store)
    with psycopg.connect(pg.url) as conn:
        doc, cache, promoted = conn.execute(
            "SELECT doc, cache, connection_id FROM m365_connections WHERE person_id = %s",
            (str(connection.person_id),),
        ).fetchone()
    assert "cache" not in doc and b"fake-refresh-token" not in bytes(cache)
    assert promoted == connection.connection_id
    assert store.open_cache(store.get(connection.person_id)) == (
        '{"refresh_token": "fake-refresh-token"}'
    )
    used = store.store_cache(connection, "{}", now=datetime.now(UTC))
    assert store.by_id(connection.connection_id).last_used_at == used.last_used_at


@pytest.mark.parametrize(
    "masking",
    ["UPDATE m365_connections SET doc = '{}'", "UPDATE m365_connections SET cache = ''::bytea"],
    ids=["masked-doc", "blanked-cache"],
)
def test_a_masked_or_blanked_row_is_no_connection(pg, masking) -> None:
    store = ConnectionStore(pg.connections, pg.locks, KEY)
    connection = _connect(store)
    _connect(store, "dana@ops.example")
    with psycopg.connect(pg.url, autocommit=True) as conn:
        conn.execute(f"{masking} WHERE person_id = %s", (str(connection.person_id),))
    assert store.get(connection.person_id) is None
    assert [c.person_email for c in store.list()] == ["dana@ops.example"]
    if masking.endswith("doc = '{}'"):
        assert pg.masked_count == 1


def test_one_connection_id_belongs_to_one_person(pg) -> None:
    store = ConnectionStore(pg.connections, pg.locks, KEY)
    alex = pg.connections.get(str(_connect(store).person_id))
    dana = str(person_id("dana@ops.example"))
    with pytest.raises(psycopg.errors.UniqueViolation):
        pg.connections.put(dana, alex | {"person_id": dana})
