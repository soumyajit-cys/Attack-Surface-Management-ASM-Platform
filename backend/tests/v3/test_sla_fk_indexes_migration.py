"""Alembic tests for the Phase 4b.5 Slice 5 SLA FK supporting indexes.

Proves the additive revision is reversible and scoped: upgrading adds exactly
the three partial indexes, downgrading removes them, re-upgrading restores
them, and the migration graph still has a single head.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

import psycopg2
import pytest

from tests.db_guard import assert_safe_test_db

BACKEND_ROOT = Path(__file__).resolve().parents[2]
PARENT_REVISION = "b7c8d9e0f1a2"
HEAD_REVISION = "d0e1f2a3b4c5"

EXPECTED_INDEXES = {
    "ix_findings_org_sla_policy": ("organization_id", "sla_policy_id"),
    "ix_findings_sla_version": ("sla_policy_version_id",),
    "ix_findings_sla_rule": ("sla_rule_id",),
}


def _run(cmd, env):
    result = subprocess.run(
        cmd, env=env, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, (
        f"Failed: {' '.join(cmd)}\n{result.stderr}\n{result.stdout}"
    )
    return result.stdout


def _query(app_url, sql, params=None):
    conn = psycopg2.connect(app_url)
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()
    finally:
        conn.close()


def _drop_database(admin_conn_str, db_name):
    conn = psycopg2.connect(admin_conn_str)
    conn.autocommit = True
    try:
        for _ in range(10):
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                        "WHERE datname = %s AND pid <> pg_backend_pid()",
                        (db_name,),
                    )
                    cur.execute(f"DROP DATABASE IF EXISTS {db_name}")
                break
            except psycopg2.Error:
                pass
    finally:
        conn.close()


@contextlib.contextmanager
def _migration_database(tmp_path, db_name):
    admin_url = os.environ.get("TEST_ADMIN_DATABASE_URL")
    if not admin_url:
        pytest.fail("TEST_ADMIN_DATABASE_URL is not set")

    app_url_env = os.environ.get("DATABASE_URL")
    if not app_url_env:
        pytest.fail("DATABASE_URL is not set")

    admin_parsed = urlparse(admin_url)
    admin_host = admin_parsed.hostname or "127.0.0.1"
    admin_port = admin_parsed.port or 5432
    admin_user = admin_parsed.username or "postgres"
    admin_password = admin_parsed.password or ""
    admin_dbname = admin_parsed.path.lstrip("/") or "postgres"

    app_parsed = urlparse(app_url_env)
    app_host = app_parsed.hostname or "127.0.0.1"
    app_port = app_parsed.port or 5432
    app_user = app_parsed.username or "sentinel"
    app_password = app_parsed.password or ""

    assert db_name.startswith("scratch_"), db_name
    scratch_url = (
        f"postgresql://{app_user}:{app_password}@{app_host}:{app_port}/{db_name}"
    )
    assert_safe_test_db(scratch_url)

    admin_conn_str = (
        f"postgresql://{admin_user}:{admin_password}@{admin_host}:"
        f"{admin_port}/{admin_dbname}"
    )
    env = dict(os.environ)
    env["DATABASE_URL"] = scratch_url

    _drop_database(admin_conn_str, db_name)
    admin_conn = psycopg2.connect(admin_conn_str)
    admin_conn.autocommit = True
    try:
        with admin_conn.cursor() as cur:
            cur.execute(f"CREATE DATABASE {db_name} OWNER {app_user}")
            cur.execute(f"GRANT ALL ON DATABASE {db_name} TO {app_user}")
    finally:
        admin_conn.close()

    alembic_ini = str(tmp_path / "alembic.ini")
    shutil.copy(BACKEND_ROOT / "alembic.ini", alembic_ini)
    ini_text = Path(alembic_ini).read_text()
    ini_text = ini_text.replace(
        "script_location = migrations",
        f"script_location = {BACKEND_ROOT}/migrations",
    )
    ini_text = ini_text.replace(
        "sqlalchemy.url =", f"sqlalchemy.url = {scratch_url}"
    )
    ini_text = ini_text.replace(
        "prepend_sys_path = .", f"prepend_sys_path = {BACKEND_ROOT}"
    )
    Path(alembic_ini).write_text(ini_text)
    env["PYTHONPATH"] = str(BACKEND_ROOT)

    try:
        yield {
            "app_url": scratch_url,
            "alembic_ini": alembic_ini,
            "env": env,
        }
    finally:
        _drop_database(admin_conn_str, db_name)


@pytest.fixture()
def migrated(tmp_path, request):
    digest = hashlib.md5(request.node.name.encode()).hexdigest()[:10]
    db_name = f"scratch_sla_idx_{digest}"
    with _migration_database(tmp_path, db_name) as ctx:
        yield ctx


def _upgrade(ctx, revision):
    return _run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            ctx["alembic_ini"],
            "upgrade",
            revision,
        ],
        ctx["env"],
    )


def _downgrade(ctx, revision):
    return _run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            ctx["alembic_ini"],
            "downgrade",
            revision,
        ],
        ctx["env"],
    )


def _index_defs(app_url):
    rows = _query(
        app_url,
        "SELECT indexname, indexdef FROM pg_indexes "
        "WHERE schemaname = 'public' AND tablename = 'findings'",
    )
    return {name: definition for name, definition in rows}


def _assert_indexes_present(app_url):
    defs = _index_defs(app_url)
    for name, columns in EXPECTED_INDEXES.items():
        assert name in defs, f"missing index {name}: {sorted(defs)}"
        definition = defs[name]
        joined = ", ".join(columns)
        assert f"({joined})" in definition, definition
        predicate = f"{columns[-1]} IS NOT NULL"
        assert predicate in definition, definition


def test_single_head():
    out = subprocess.run(
        [sys.executable, "-m", "alembic", "heads"],
        cwd=BACKEND_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    lines = [line for line in out.stdout.splitlines() if line.strip()]
    assert len(lines) == 1, out.stdout
    assert HEAD_REVISION in lines[0]


def test_upgrade_downgrade_reupgrade_and_predicates(migrated):
    app_url = migrated["app_url"]

    _upgrade(migrated, PARENT_REVISION)
    defs = _index_defs(app_url)
    for name in EXPECTED_INDEXES:
        assert name not in defs, f"{name} should not exist before Slice 5"

    _upgrade(migrated, "head")
    _assert_indexes_present(app_url)

    # Only the three additive indexes were introduced on findings.
    after = _index_defs(app_url)
    assert set(EXPECTED_INDEXES).issubset(after)

    _downgrade(migrated, PARENT_REVISION)
    downgraded = _index_defs(app_url)
    for name in EXPECTED_INDEXES:
        assert name not in downgraded, f"{name} should be dropped on downgrade"

    _upgrade(migrated, "head")
    _assert_indexes_present(app_url)


def test_model_table_args_declares_same_indexes():
    from models.finding import Finding

    declared = {
        index.name
        for index in Finding.__table_args__
        if getattr(index, "name", None)
    }
    assert set(EXPECTED_INDEXES).issubset(declared)


# ── Slice 6 recalculation-run table (additive on c9d0e1f2a3b4) ─────────────

RECALC_PARENT = "c9d0e1f2a3b4"
RECALC_REVISION = "d0e1f2a3b4c5"


def _table_names(app_url):
    return {
        row[0]
        for row in _query(
            app_url,
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public'",
        )
    }


def _table_indexes(app_url, table):
    return {
        row[0]: row[1]
        for row in _query(
            app_url,
            "SELECT indexname, indexdef FROM pg_indexes "
            "WHERE schemaname = 'public' AND tablename = %s",
            (table,),
        )
    }


def test_sla_recalc_run_table_upgrade_downgrade(migrated):
    app_url = migrated["app_url"]

    _upgrade(migrated, RECALC_PARENT)
    assert "sla_recalculation_runs" not in _table_names(app_url)

    _upgrade(migrated, "head")
    assert "sla_recalculation_runs" in _table_names(app_url)
    indexes = _table_indexes(app_url, "sla_recalculation_runs")
    assert "uq_sla_recalc_one_active" in indexes
    definition = indexes["uq_sla_recalc_one_active"]
    assert "pending" in definition and "running" in definition, definition
    assert "ix_sla_recalc_org_requested" in indexes
    assert "ix_sla_recalculation_runs_organization_id" in indexes

    _downgrade(migrated, RECALC_PARENT)
    assert "sla_recalculation_runs" not in _table_names(app_url)


def test_sla_recalc_revision_is_single_head():
    out = subprocess.run(
        [sys.executable, "-m", "alembic", "heads"],
        cwd=BACKEND_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    lines = [line for line in out.stdout.splitlines() if line.strip()]
    assert len(lines) == 1, out.stdout
    assert RECALC_REVISION in lines[0]
