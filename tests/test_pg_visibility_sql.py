"""Identifier quoting and bound-value regressions for visibility lookups."""

from contextlib import contextmanager
from types import SimpleNamespace

import psycopg
import pytest
from psycopg import sql
from psycopg.types.json import Jsonb

from msx_agent.persistence.pg import MaskedDocument, PgBackend


@pytest.mark.parametrize("document", [None, {"visible": True}, {}])
def test_check_visible_quotes_identifiers_and_binds_key(document):
    table = 'records"; DROP TABLE plans; --'
    column = 'key" OR TRUE --'
    key = "' OR TRUE; DROP TABLE plans; --"
    calls = []

    def execute(query, params):
        calls.append((query, params))
        return SimpleNamespace(fetchone=lambda: None if document is None else (document,))

    @contextmanager
    def connection():
        yield SimpleNamespace(execute=execute)

    backend = PgBackend.__new__(PgBackend)
    backend.connection = connection
    if document == {}:
        with pytest.raises(MaskedDocument):
            backend.check_visible(table, column, key)
    else:
        backend.check_visible(table, column, key)
    query, params = calls[0]
    assert isinstance(query, sql.Composed)
    assert query.as_string() == (
        'SELECT doc FROM "records""; DROP TABLE plans; --" WHERE "key"" OR TRUE --" = %s'
    )
    assert params == (key,)
    assert key not in query.as_string()


def test_check_visible_real_postgres_quoted_identifiers_and_injection_key(pg_backend_factory):
    backend = pg_backend_factory("visibility_sql")
    table = 'visibility"; DROP TABLE plans; --'
    column = 'key" OR TRUE --'
    key = "' OR TRUE; DROP TABLE plans; --"
    with psycopg.connect(backend.url, autocommit=True) as conn:
        conn.execute(
            sql.SQL("CREATE TABLE {} ({} text PRIMARY KEY, doc jsonb NOT NULL)").format(
                sql.Identifier(table), sql.Identifier(column)
            )
        )
        conn.execute(
            sql.SQL("INSERT INTO {} ({}, doc) VALUES (%s, %s), (%s, %s)").format(
                sql.Identifier(table), sql.Identifier(column)
            ),
            (key, Jsonb({"visible": True}), "masked", Jsonb({})),
        )
    backend.check_visible(table, column, key)
    backend.check_visible(table, column, "missing")
    with pytest.raises(MaskedDocument):
        backend.check_visible(table, column, "masked")
    with psycopg.connect(backend.url) as conn:
        assert conn.execute("SELECT count(*) FROM plans").fetchone()[0] == 0
        assert (
            conn.execute(
                sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table))
            ).fetchone()[0]
            == 2
        )
