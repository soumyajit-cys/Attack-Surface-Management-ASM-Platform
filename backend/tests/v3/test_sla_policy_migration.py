"""Migration/model tests for the Phase 4b.5 SLA policy schema (Slice 1)."""

import contextlib
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import types
import uuid
from pathlib import Path
from urllib.parse import urlparse

import psycopg2
import pytest

from tests.db_guard import assert_safe_test_db

BACKEND_ROOT = Path(__file__).resolve().parents[2]
PARENT_REVISION = "e7f8a9b0c1d2"

NEW_TABLES = (
    "sla_policies",
    "sla_policy_versions",
    "sla_policy_rules",
    "sla_policy_assignments",
)

NEW_FINDING_COLUMNS = (
    "sla_policy_id",
    "sla_policy_version_id",
    "sla_rule_id",
    "sla_rule_key",
    "sla_evaluated_at",
    "sla_evaluation",
)

MIGRATION_FKS = (
    "fk_sla_policies_organization",
    "fk_sla_policies_created_by",
    "fk_sla_versions_policy",
    "fk_sla_versions_created_by",
    "fk_sla_policies_active_version",
    "fk_sla_rules_policy_version",
    "fk_sla_assignment_organization",
    "fk_sla_assignment_asset",
    "fk_sla_assignment_policy",
    "fk_sla_assignment_created_by",
    "fk_org_default_sla_policy",
    "fk_findings_sla_policy",
    "fk_findings_sla_version",
    "fk_findings_sla_rule",
)


def _run(cmd, env):
    result = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    assert result.returncode == 0, (
        f"Failed: {' '.join(cmd)}\n{result.stderr}\n{result.stdout}"
    )


def _query(app_url, sql, params=None):
    conn = psycopg2.connect(app_url)
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall()
    finally:
        conn.close()


def _execute(app_url, sql, params=None):
    with psycopg2.connect(app_url) as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            if cur.description is not None:
                return cur.fetchall()
    return []


def _expect_db_error(app_url, exc_type, sql, params=None):
    conn = psycopg2.connect(app_url)
    try:
        with pytest.raises(exc_type):
            with conn:
                with conn.cursor() as cur:
                    cur.execute(sql, params)
    finally:
        conn.close()


def _load_migration_module() -> types.ModuleType:
    candidates = sorted(
        BACKEND_ROOT.glob("migrations/versions/*_phase4b5_sla_policy_schema.py")
    )
    assert len(candidates) == 1, candidates
    spec = importlib.util.spec_from_file_location(
        "phase4b5_sla_policy_schema", candidates[0]
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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
def _migration_database(tmp_path, db_name, populate=True):
    admin_url = os.environ.get("TEST_ADMIN_DATABASE_URL")
    if not admin_url:
        pytest.fail("TEST_ADMIN_DATABASE_URL is not set")

    app_url = os.environ.get("DATABASE_URL")
    if not app_url:
        pytest.fail("DATABASE_URL is not set")

    admin_parsed = urlparse(admin_url)
    admin_host = admin_parsed.hostname or "127.0.0.1"
    admin_port = admin_parsed.port or 5432
    admin_user = admin_parsed.username or "postgres"
    admin_password = admin_parsed.password or ""
    admin_dbname = admin_parsed.path.lstrip("/") or "postgres"

    app_parsed = urlparse(app_url)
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

    backend_root = BACKEND_ROOT
    alembic_ini = str(tmp_path / "alembic.ini")
    shutil.copy(backend_root / "alembic.ini", alembic_ini)
    ini_text = Path(alembic_ini).read_text()
    ini_text = ini_text.replace(
        "script_location = migrations",
        f"script_location = {backend_root}/migrations",
    )
    ini_text = ini_text.replace(
        "sqlalchemy.url =", f"sqlalchemy.url = {scratch_url}"
    )
    ini_text = ini_text.replace(
        "prepend_sys_path = .", f"prepend_sys_path = {backend_root}"
    )
    Path(alembic_ini).write_text(ini_text)
    env["PYTHONPATH"] = str(backend_root)

    try:
        _run(
            [sys.executable, "-m", "alembic", "-c", alembic_ini, "upgrade", PARENT_REVISION],
            env,
        )

        if populate:
            with psycopg2.connect(scratch_url) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO organizations (id, name, require_2fa) "
                        "VALUES (1, 'org-one', false), (2, 'org-two', false)"
                    )
                    cur.execute(
                        "INSERT INTO assets "
                        "(id, organization_id, name, criticality, exposure) VALUES "
                        "(1, 1, 'asset-one', 'dev', 'internet'), "
                        "(2, 2, 'asset-two', 'dev', 'internet')"
                    )
                    cur.execute(
                        "INSERT INTO findings "
                        "(id, organization_id, asset_id, title, severity, "
                        " dedupe_key, first_seen_at) VALUES "
                        "(1, 1, 1, 'finding-one', 'high', 'k1', now()), "
                        "(2, 2, 2, 'finding-two', 'low', 'k2', now())"
                    )

        pre_findings = _query(
            scratch_url,
            "SELECT id, due_date, sla_alerted_at FROM findings ORDER BY id",
        )

        _run(
            [sys.executable, "-m", "alembic", "-c", alembic_ini, "upgrade", "head"],
            env,
        )

        yield {
            "app_url": scratch_url,
            "admin_conn_str": admin_conn_str,
            "alembic_ini": alembic_ini,
            "env": env,
            "pre_findings": pre_findings,
        }
    finally:
        _drop_database(admin_conn_str, db_name)


@pytest.fixture()
def migrated(tmp_path, request):
    digest = hashlib.md5(request.node.name.encode()).hexdigest()[:10]
    db_name = f"scratch_sla_{digest}"
    with _migration_database(tmp_path, db_name) as ctx:
        yield ctx


def _org_policy(app_url, org_id):
    rows = _query(
        app_url,
        "SELECT id, active_version_id FROM sla_policies "
        "WHERE organization_id = %s AND archived_at IS NULL",
        (org_id,),
    )
    assert len(rows) == 1, rows
    return rows[0]


def _published_rule(app_url, policy_id):
    rows = _query(
        app_url,
        "SELECT r.id FROM sla_policy_rules r "
        "JOIN sla_policy_versions v ON v.id = r.policy_version_id "
        "WHERE v.policy_id = %s AND v.status = 'published' "
        "ORDER BY r.priority LIMIT 1",
        (policy_id,),
    )
    assert len(rows) == 1
    return rows[0][0]


def test_seeded_shape_and_no_finding_mutation(migrated):
    app_url = migrated["app_url"]

    for org_id in (1, 2):
        policy_id, active_version_id = _org_policy(app_url, org_id)
        assert active_version_id is not None

        versions = _query(
            app_url,
            "SELECT id, version_number, status, published_at "
            "FROM sla_policy_versions WHERE policy_id = %s",
            (policy_id,),
        )
        assert len(versions) == 1
        version_id, number, status, published_at = versions[0]
        assert version_id == active_version_id
        assert number == 1
        assert status == "published"
        assert published_at is not None

        rules = _query(
            app_url,
            "SELECT priority, duration_days, "
            "conditions->'conditions'->0->>'field', "
            "conditions->'conditions'->0->>'op', "
            "conditions->'conditions'->0->>'value' "
            "FROM sla_policy_rules WHERE policy_version_id = %s "
            "ORDER BY priority",
            (version_id,),
        )
        assert rules == [
            (10, 7, "severity", "eq", "critical"),
            (20, 14, "severity", "eq", "high"),
            (30, 30, "severity", "eq", "medium"),
            (40, 90, "severity", "eq", "low"),
        ]

        info_rules = _query(
            app_url,
            "SELECT count(*) FROM sla_policy_rules "
            "WHERE policy_version_id = %s "
            "AND conditions->'conditions'->0->>'value' = 'info'",
            (version_id,),
        )
        assert info_rules[0][0] == 0

        default = _query(
            app_url,
            "SELECT default_sla_policy_id FROM organizations WHERE id = %s",
            (org_id,),
        )
        assert default[0][0] == policy_id

    # Existing findings were not touched by the seed.
    for finding_id, due_date, alerted_at in migrated["pre_findings"]:
        row = _query(
            app_url,
            "SELECT due_date, sla_alerted_at FROM findings WHERE id = %s",
            (finding_id,),
        )
        assert row[0] == (due_date, alerted_at)

    rows = _query(
        app_url,
        "SELECT " + ", ".join(NEW_FINDING_COLUMNS) + " FROM findings ORDER BY id",
    )
    for row in rows:
        assert row == (None,) * len(NEW_FINDING_COLUMNS)

    nullable = _query(
        app_url,
        "SELECT column_name, is_nullable FROM information_schema.columns "
        "WHERE table_name = 'findings' AND column_name::text = ANY(%s)",
        (list(NEW_FINDING_COLUMNS),),
    )
    assert len(nullable) == len(NEW_FINDING_COLUMNS)
    assert all(is_nullable == "YES" for _, is_nullable in nullable)

    org_nullable = _query(
        app_url,
        "SELECT is_nullable FROM information_schema.columns "
        "WHERE table_name = 'organizations' "
        "AND column_name = 'default_sla_policy_id'",
    )
    assert org_nullable == [("YES",)]

    sweep = _query(
        app_url,
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_sla_findings_sweep'",
    )
    assert len(sweep) == 1
    definition = sweep[0][0]
    assert "due_date IS NOT NULL" in definition
    assert "sla_alerted_at IS NULL" in definition
    assert "status" in definition


def test_all_new_foreign_keys_are_no_action_or_cascade(migrated):
    rows = _query(
        migrated["app_url"],
        "SELECT conname, confdeltype FROM pg_constraint WHERE conname::text = ANY(%s)",
        (list(MIGRATION_FKS),),
    )
    found = {name: behavior for name, behavior in rows}
    assert set(found) == set(MIGRATION_FKS)
    assert all(behavior in ("a", "c") for behavior in found.values()), found


def test_seed_is_idempotent(migrated):
    app_url = migrated["app_url"]
    original = _query(
        app_url,
        "SELECT default_sla_policy_id FROM organizations WHERE id = 1",
    )[0][0]
    assert original is not None

    module = _load_migration_module()
    assert isinstance(module.SEED_SQL, str)

    _execute(
        app_url,
        "UPDATE organizations SET default_sla_policy_id = NULL WHERE id = 1",
    )
    _execute(app_url, module.SEED_SQL)
    _execute(app_url, module.SEED_SQL)

    assert _query(app_url, "SELECT count(*) FROM sla_policies")[0][0] == 2
    assert _query(app_url, "SELECT count(*) FROM sla_policy_versions")[0][0] == 2
    assert _query(app_url, "SELECT count(*) FROM sla_policy_rules")[0][0] == 8

    reset = _query(
        app_url,
        "SELECT default_sla_policy_id FROM organizations WHERE id = 1",
    )[0][0]
    assert reset == original


def test_downgrade_and_reupgrade(migrated):
    app_url = migrated["app_url"]
    env = migrated["env"]
    alembic_ini = migrated["alembic_ini"]

    _run(
        [sys.executable, "-m", "alembic", "-c", alembic_ini, "downgrade", PARENT_REVISION],
        env,
    )

    assert _query(app_url, "SELECT version_num FROM alembic_version") == [
        (PARENT_REVISION,)
    ]
    assert _query(
        app_url,
        "SELECT count(*) FROM information_schema.tables WHERE table_name::text = ANY(%s)",
        (list(NEW_TABLES),),
    )[0][0] == 0
    assert _query(
        app_url,
        "SELECT count(*) FROM pg_trigger WHERE tgname::text = ANY(%s)",
        (["trg_sla_versions_immutable", "trg_sla_rules_immutable"],),
    )[0][0] == 0
    assert _query(
        app_url,
        "SELECT count(*) FROM pg_proc WHERE proname::text = ANY(%s)",
        (["sla_versions_immutable", "sla_rules_immutable"],),
    )[0][0] == 0
    assert _query(
        app_url,
        "SELECT count(*) FROM information_schema.columns "
        "WHERE table_name = 'findings' AND column_name::text = ANY(%s)",
        (list(NEW_FINDING_COLUMNS),),
    )[0][0] == 0
    assert _query(
        app_url,
        "SELECT count(*) FROM information_schema.columns "
        "WHERE table_name = 'organizations' "
        "AND column_name = 'default_sla_policy_id'",
    )[0][0] == 0
    assert _query(
        app_url,
        "SELECT count(*) FROM pg_constraint WHERE conname = 'uq_assets_org_id'",
    )[0][0] == 0

    _run(
        [sys.executable, "-m", "alembic", "-c", alembic_ini, "upgrade", "head"],
        env,
    )
    assert _query(
        app_url,
        "SELECT count(*) FROM information_schema.tables WHERE table_name::text = ANY(%s)",
        (list(NEW_TABLES),),
    )[0][0] == len(NEW_TABLES)
    assert _query(
        app_url,
        "SELECT count(*) FROM sla_policies",
    )[0][0] == 2


def test_cross_tenant_and_active_version_constraints(migrated):
    app_url = migrated["app_url"]

    org1_policy, org1_version = _org_policy(app_url, 1)
    org2_policy, _ = _org_policy(app_url, 2)

    _expect_db_error(
        app_url,
        psycopg2.IntegrityError,
        "INSERT INTO sla_policy_assignments "
        "(organization_id, asset_id, policy_id) VALUES (1, 1, %s)",
        (org2_policy,),
    )

    _expect_db_error(
        app_url,
        psycopg2.IntegrityError,
        "UPDATE organizations SET default_sla_policy_id = %s WHERE id = 1",
        (org2_policy,),
    )

    other_policy = _execute(
        app_url,
        "INSERT INTO sla_policies (organization_id, name) "
        "VALUES (1, 'Other') RETURNING id",
    )[0][0]
    other_version = _execute(
        app_url,
        "INSERT INTO sla_policy_versions "
        "(policy_id, version_number, status, published_at) "
        "VALUES (%s, 1, 'published', now()) RETURNING id",
        (other_policy,),
    )[0][0]

    _expect_db_error(
        app_url,
        psycopg2.IntegrityError,
        "UPDATE sla_policies SET active_version_id = %s WHERE id = %s",
        (other_version, org1_policy),
    )

    # The same-policy pointer is still valid (control case).
    _execute(
        app_url,
        "UPDATE sla_policies SET active_version_id = %s WHERE id = %s",
        (org1_version, org1_policy),
    )


def test_one_draft_priority_key_and_triggers(migrated):
    app_url = migrated["app_url"]
    policy_id, published_version = _org_policy(app_url, 1)

    draft = _execute(
        app_url,
        "INSERT INTO sla_policy_versions "
        "(policy_id, version_number, status) VALUES (%s, 2, 'draft') RETURNING id",
        (policy_id,),
    )[0][0]

    _expect_db_error(
        app_url,
        psycopg2.IntegrityError,
        "INSERT INTO sla_policy_versions "
        "(policy_id, version_number, status) VALUES (%s, 3, 'draft')",
        (policy_id,),
    )

    # Duplicate priority is deferred until COMMIT.
    conn = psycopg2.connect(app_url)
    try:
        with pytest.raises(psycopg2.IntegrityError):
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO sla_policy_rules "
                        "(policy_version_id, priority, duration_days, conditions) "
                        "VALUES (%s, 99, 1, '{}'::jsonb)",
                        (draft,),
                    )
                    cur.execute(
                        "INSERT INTO sla_policy_rules "
                        "(policy_version_id, priority, duration_days, conditions) "
                        "VALUES (%s, 99, 1, '{}'::jsonb)",
                        (draft,),
                    )
    finally:
        conn.close()

    # A priority swap succeeds when the constraint is deferred.
    conn = psycopg2.connect(app_url)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO sla_policy_rules "
                    "(policy_version_id, priority, duration_days, conditions) "
                    "VALUES (%s, 10, 1, '{}'::jsonb) RETURNING id",
                    (draft,),
                )
                rule_a = cur.fetchone()[0]
                cur.execute(
                    "INSERT INTO sla_policy_rules "
                    "(policy_version_id, priority, duration_days, conditions) "
                    "VALUES (%s, 20, 1, '{}'::jsonb) RETURNING id",
                    (draft,),
                )
                rule_b = cur.fetchone()[0]

        with conn:
            with conn.cursor() as cur:
                cur.execute("SET CONSTRAINTS uq_sla_rules_priority DEFERRED")
                cur.execute(
                    "UPDATE sla_policy_rules SET priority = 20 WHERE id = %s",
                    (rule_a,),
                )
                cur.execute(
                    "UPDATE sla_policy_rules SET priority = 10 WHERE id = %s",
                    (rule_b,),
                )
    finally:
        conn.close()

    swapped = _query(
        app_url,
        "SELECT id, priority FROM sla_policy_rules "
        "WHERE policy_version_id = %s ORDER BY id",
        (draft,),
    )
    assert swapped == [(rule_a, 20), (rule_b, 10)]

    # Duplicate rule_key within a version is rejected.
    key = str(uuid.uuid4())
    _expect_db_error(
        app_url,
        psycopg2.IntegrityError,
        "INSERT INTO sla_policy_rules "
        "(policy_version_id, rule_key, priority, duration_days, conditions) "
        "VALUES (%s, %s, 111, 1, '{}'::jsonb), "
        "(%s, %s, 112, 1, '{}'::jsonb)",
        (draft, key, draft, key),
    )

    published_rule = _published_rule(app_url, policy_id)

    _expect_db_error(
        app_url,
        psycopg2.Error,
        "UPDATE sla_policy_rules SET duration_days = 1 WHERE id = %s",
        (published_rule,),
    )
    _expect_db_error(
        app_url,
        psycopg2.Error,
        "DELETE FROM sla_policy_rules WHERE id = %s",
        (published_rule,),
    )
    _expect_db_error(
        app_url,
        psycopg2.Error,
        "UPDATE sla_policy_versions SET notes = 'x' WHERE id = %s",
        (published_version,),
    )
    _expect_db_error(
        app_url,
        psycopg2.Error,
        "DELETE FROM sla_policy_versions WHERE id = %s",
        (published_version,),
    )

    # Draft rules remain writable.
    _execute(
        app_url,
        "DELETE FROM sla_policy_rules WHERE id = %s",
        (rule_a,),
    )


def test_name_uniqueness_and_blank_name(migrated):
    app_url = migrated["app_url"]

    _execute(
        app_url,
        "INSERT INTO organizations (id, name, require_2fa) "
        "VALUES (3, 'org-three', false)",
    )
    policy_id = _execute(
        app_url,
        "INSERT INTO sla_policies (organization_id, name) "
        "VALUES (3, 'Default') RETURNING id",
    )[0][0]

    _expect_db_error(
        app_url,
        psycopg2.IntegrityError,
        "INSERT INTO sla_policies (organization_id, name) VALUES (3, %s)",
        ("  default  ",),
    )

    _execute(
        app_url,
        "UPDATE sla_policies SET archived_at = now() WHERE id = %s",
        (policy_id,),
    )
    _execute(
        app_url,
        "INSERT INTO sla_policies (organization_id, name) VALUES (3, %s)",
        (" default ",),
    )

    _expect_db_error(
        app_url,
        psycopg2.IntegrityError,
        "INSERT INTO sla_policies (organization_id, name) VALUES (3, %s)",
        ("   ",),
    )


def test_org_deletion_cascades_with_linked_findings(migrated):
    app_url = migrated["app_url"]
    policy_id, version_id = _org_policy(app_url, 1)
    rule_id = _published_rule(app_url, policy_id)

    _execute(
        app_url,
        "UPDATE findings SET sla_policy_id = %s, "
        "sla_policy_version_id = %s, sla_rule_id = %s WHERE id = 1",
        (policy_id, version_id, rule_id),
    )

    _execute(app_url, "DELETE FROM organizations WHERE id = 1")

    assert _query(app_url, "SELECT count(*) FROM organizations")[0][0] == 1
    assert _query(
        app_url,
        "SELECT count(*) FROM sla_policies WHERE organization_id = 1",
    )[0][0] == 0
    assert _query(
        app_url,
        "SELECT count(*) FROM findings WHERE organization_id = 1",
    )[0][0] == 0
    assert _query(
        app_url,
        "SELECT count(*) FROM sla_policies WHERE organization_id = 2",
    )[0][0] == 1


def test_models_create_all_includes_new_schema(tmp_path):
    # Metadata (used by the test harness) must be able to build the schema.
    import models  # noqa: F401
    from models.base import Base
    from sqlalchemy import create_engine

    app_url = os.environ.get("DATABASE_URL")
    if not app_url:
        pytest.fail("DATABASE_URL is not set")
    parsed = urlparse(app_url)
    db_name = f"scratch_sla_models_{hashlib.md5(str(tmp_path).encode()).hexdigest()[:8]}"
    assert db_name.startswith("scratch_")
    scratch_url = (
        f"postgresql://{parsed.username}:{parsed.password}@"
        f"{parsed.hostname}:{parsed.port or 5432}/{db_name}"
    )
    assert_safe_test_db(scratch_url)

    admin_conn_str = os.environ.get("TEST_ADMIN_DATABASE_URL")
    if not admin_conn_str:
        pytest.fail("TEST_ADMIN_DATABASE_URL is not set")
    _drop_database(admin_conn_str, db_name)
    admin = psycopg2.connect(admin_conn_str)
    admin.autocommit = True
    try:
        with admin.cursor() as cur:
            cur.execute(f"CREATE DATABASE {db_name} OWNER {parsed.username}")
    finally:
        admin.close()

    engine = create_engine(scratch_url)
    try:
        Base.metadata.create_all(engine)
        assert _query(
            scratch_url,
            "SELECT count(*) FROM information_schema.tables WHERE table_name::text = ANY(%s)",
            (list(NEW_TABLES),),
        )[0][0] == len(NEW_TABLES)
    finally:
        engine.dispose()
        _drop_database(admin_conn_str, db_name)
