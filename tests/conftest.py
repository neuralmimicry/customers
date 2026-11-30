"""Shared test configuration: run the suite against the file store or PostgreSQL.

By default every test uses the JSON file store under ``tmp_path``. Set
``CUSTOMERS_TEST_POSTGRES_DSN`` to a disposable database to run the same tests
against the production PostgreSQL store instead, for example::

    podman run --rm -d --name customers-pg -e POSTGRES_PASSWORD=test \
        -p 127.0.0.1:55432:5432 docker.io/library/postgres:17-alpine
    CUSTOMERS_TEST_POSTGRES_DSN=postgresql://postgres:test@127.0.0.1:55432/postgres pytest -q

The database is wiped (``DROP SCHEMA public CASCADE``) before every test, so
never point it at a database that holds data you want to keep.
"""

from __future__ import annotations

import os

import pytest

POSTGRES_DSN_ENV = "CUSTOMERS_TEST_POSTGRES_DSN"


def postgres_dsn() -> str:
    return (os.getenv(POSTGRES_DSN_ENV) or "").strip()


def _reset_postgres_schema(dsn: str) -> None:
    import psycopg

    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
        conn.execute("CREATE SCHEMA public")


@pytest.fixture(autouse=True)
def customers_store_backend(monkeypatch):
    """Point every app the test builds at the selected store backend."""
    dsn = postgres_dsn()
    if not dsn:
        yield "file"
        return
    import customers_service.store as store_module

    _reset_postgres_schema(dsn)
    monkeypatch.setenv("CUSTOMERS_DB_DSN", dsn)
    created = []
    original_init = store_module.PostgresCentralStore.__init__

    def _tracking_init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        created.append(self)

    monkeypatch.setattr(store_module.PostgresCentralStore, "__init__", _tracking_init)
    try:
        yield "postgres"
    finally:
        for store in created:
            try:
                store.close()
            except Exception:
                pass
