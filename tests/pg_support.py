"""Disposable Postgres and isolated schemas, using the shipped migration files."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import uuid
from contextlib import contextmanager
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from msx_agent.persistence.pg import PgBackend


@contextmanager
def local_postgres(root: Path):
    binary = Path("/opt/homebrew/opt/postgresql@16/bin")
    initdb = str(binary / "initdb") if binary.exists() else shutil.which("initdb")
    pg_ctl = str(binary / "pg_ctl") if binary.exists() else shutil.which("pg_ctl")
    if not initdb or not pg_ctl:
        pytest.fail("Postgres 16 is required; install it or supply MSX_TEST_PG_URL")
    process_env = {**os.environ, "LC_ALL": "C"}
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    subprocess.run(
        [
            initdb,
            "-D",
            str(root / "data"),
            "-A",
            "trust",
            "-U",
            "msxtest",
            "--no-locale",
            "-E",
            "UTF8",
        ],
        check=True,
        env=process_env,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            pg_ctl,
            "-D",
            str(root / "data"),
            "-l",
            str(root / "postgres.log"),
            "-o",
            f"-h 127.0.0.1 -p {port} -k /tmp",
            "-w",
            "start",
        ],
        check=True,
        env=process_env,
        capture_output=True,
        text=True,
    )
    try:
        yield f"postgresql://msxtest@127.0.0.1:{port}/postgres"
    finally:
        subprocess.run(
            [pg_ctl, "-D", str(root / "data"), "-m", "immediate", "-w", "stop"],
            check=True,
            env=process_env,
            capture_output=True,
            text=True,
        )


@pytest.fixture(scope="session")
def postgres_url(tmp_path_factory):
    if configured := os.environ.get("MSX_TEST_PG_URL"):
        yield configured
    else:
        with local_postgres(tmp_path_factory.mktemp("msx-postgres")) as url:
            yield url


@pytest.fixture
def pg_backend_factory(postgres_url):
    backends = {}
    schemas = []

    def factory(key):
        key = str(key)
        if key not in backends:
            schema = "msxtest_" + uuid.uuid4().hex
            with psycopg.connect(postgres_url, autocommit=True) as conn:
                conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            url = make_conninfo(postgres_url, options=f"-csearch_path={schema}")
            with psycopg.connect(url, autocommit=True) as conn:
                for migration in sorted((Path(__file__).parents[1] / "migrations").glob("*.sql")):
                    conn.execute(migration.read_text())
            schemas.append(schema)
            backends[key] = PgBackend(url)
        return backends[key]

    yield factory
    for backend in backends.values():
        backend.close()
    with psycopg.connect(postgres_url, autocommit=True) as conn:
        for schema in schemas:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
