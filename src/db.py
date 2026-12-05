"""Neon PostgreSQL connection pools and read-only/h303_* database helpers.

Note on Windows: Playwright requires ProactorEventLoop while psycopg async requires
SelectorEventLoop. Using `psycopg_pool.ConnectionPool` + `asyncio.to_thread` for
database operations keeps DB access 100% compatible with both Playwright and Uvicorn.
`AsyncConnectionPool` is also exposed for Linux or explicit SelectorEventLoop callers.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Iterator

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool, ConnectionPool

from src.config import SQL_DIR, get_settings

_async_pool: AsyncConnectionPool | None = None
_sync_pool: ConnectionPool | None = None


def get_sync_pool() -> ConnectionPool:
    """Create (lazily) and return the thread-safe sync ConnectionPool for DATABASE_URL."""
    global _sync_pool
    if _sync_pool is None:
        settings = get_settings()
        if not settings.DATABASE_URL:
            raise RuntimeError("DATABASE_URL belum dikonfigurasi di .env")
        _sync_pool = ConnectionPool(
            conninfo=settings.DATABASE_URL,
            min_size=1,
            max_size=10,
            max_idle=60,
            check=ConnectionPool.check_connection,
            open=True,
            kwargs={
                "row_factory": dict_row,
                "keepalives": 1,
                "keepalives_idle": 30,
                "keepalives_interval": 10,
                "keepalives_count": 3,
            },
        )
    return _sync_pool


@contextmanager
def get_sync_connection() -> Iterator[psycopg.Connection[dict[str, Any]]]:
    """Yield a synchronous pooled connection (safe inside asyncio.to_thread)."""
    pool = get_sync_pool()
    with pool.connection() as conn:
        yield conn


def get_pool() -> AsyncConnectionPool:
    """Create (lazily) and return AsyncConnectionPool (requires SelectorEventLoop on Windows)."""
    global _async_pool
    if _async_pool is None:
        settings = get_settings()
        if not settings.DATABASE_URL:
            raise RuntimeError("DATABASE_URL belum dikonfigurasi di .env")
        _async_pool = AsyncConnectionPool(
            conninfo=settings.DATABASE_URL,
            min_size=1,
            max_size=10,
            max_idle=60,
            check=AsyncConnectionPool.check_connection,
            open=False,
            kwargs={
                "row_factory": dict_row,
                "keepalives": 1,
                "keepalives_idle": 30,
                "keepalives_interval": 10,
                "keepalives_count": 3,
            },
        )
    return _async_pool


async def open_pool() -> AsyncConnectionPool:
    """Open the shared AsyncConnectionPool if not already opened."""
    pool = get_pool()
    if pool.closed:
        await pool.open()
    return pool


async def close_pool() -> None:
    """Close both async and sync pools gracefully."""
    global _async_pool, _sync_pool
    if _async_pool is not None and not _async_pool.closed:
        await _async_pool.close()
    _async_pool = None
    if _sync_pool is not None and not _sync_pool.closed:
        _sync_pool.close()
    _sync_pool = None


@asynccontextmanager
async def get_connection() -> AsyncIterator[psycopg.AsyncConnection[dict[str, Any]]]:
    """Yield an async pooled connection (for Linux or SelectorEventLoop contexts)."""
    pool = await open_pool()
    async with pool.connection() as conn:
        yield conn


def run_migration_sync(sql_file: Path | None = None) -> None:
    """Execute idempotent DDL migration on DATABASE_DIRECT_URL (non-pooler)."""
    settings = get_settings()
    dsn = settings.DATABASE_DIRECT_URL or settings.DATABASE_URL
    if not dsn:
        raise RuntimeError("DATABASE_DIRECT_URL atau DATABASE_URL belum dikonfigurasi di .env")

    target = sql_file or (SQL_DIR / "001_init_h303.sql")
    ddl = target.read_text(encoding="utf-8")
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(ddl)


async def run_migration(sql_file: Path | None = None) -> None:
    """Async wrapper for idempotent DDL migration."""
    await asyncio.to_thread(run_migration_sync, sql_file)


def _fetch_ready_domains_sync(limit: int = 3000) -> list[dict[str, Any]]:
    query = """
        SELECT DISTINCT ON (root_domain)
            id,
            root_domain,
            normalized_url,
            raw_url,
            ai_category,
            ai_confidence,
            http_status,
            created_at
        FROM urls
        WHERE status = 'READY_TO_SUBMIT'
          AND targets_indonesia IS TRUE
          AND root_domain IS NOT NULL
        ORDER BY root_domain, ai_confidence DESC NULLS LAST, id DESC
        LIMIT %s;
    """
    with get_sync_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(query, (limit,))
            return list(cur.fetchall())


async def fetch_ready_domains(limit: int = 3000) -> list[dict[str, Any]]:
    """Fetch READY_TO_SUBMIT Indonesian domains from legacy `urls` table (100% READ-ONLY)."""
    return await asyncio.to_thread(_fetch_ready_domains_sync, limit)


def _upsert_pipeline_run_sync(
    seed_domain: str,
    stage: str,
    status: str,
    cluster_id: int | None = None,
    input_hash: str | None = None,
    error_message: str | None = None,
) -> None:
    query = """
        INSERT INTO h303_pipeline_runs (
            cluster_id, seed_domain, stage, status, attempt_count, input_hash, error_message,
            started_at, finished_at
        )
        VALUES (
            %s, %s, %s, %s, 1, %s, %s,
            CASE WHEN %s = 'RUNNING' THEN NOW() ELSE NULL END,
            CASE WHEN %s IN ('DONE', 'FAILED') THEN NOW() ELSE NULL END
        )
        ON CONFLICT (seed_domain, stage) DO UPDATE SET
            cluster_id = COALESCE(EXCLUDED.cluster_id, h303_pipeline_runs.cluster_id),
            status = EXCLUDED.status,
            attempt_count = h303_pipeline_runs.attempt_count + CASE WHEN EXCLUDED.status = 'RUNNING' THEN 1 ELSE 0 END,
            input_hash = COALESCE(EXCLUDED.input_hash, h303_pipeline_runs.input_hash),
            error_message = EXCLUDED.error_message,
            started_at = CASE WHEN EXCLUDED.status = 'RUNNING' THEN NOW() ELSE h303_pipeline_runs.started_at END,
            finished_at = CASE WHEN EXCLUDED.status IN ('DONE', 'FAILED') THEN NOW() ELSE h303_pipeline_runs.finished_at END;
    """
    with get_sync_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                query,
                (cluster_id, seed_domain, stage, status, input_hash, error_message, status, status),
            )
        conn.commit()


async def upsert_pipeline_run(
    seed_domain: str,
    stage: str,
    status: str,
    cluster_id: int | None = None,
    input_hash: str | None = None,
    error_message: str | None = None,
) -> None:
    """Record or update checkpoint state in h303_pipeline_runs."""
    await asyncio.to_thread(
        _upsert_pipeline_run_sync,
        seed_domain,
        stage,
        status,
        cluster_id,
        input_hash,
        error_message,
    )
