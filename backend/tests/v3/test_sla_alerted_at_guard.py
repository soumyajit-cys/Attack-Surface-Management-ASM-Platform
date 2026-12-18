"""Guard: ``sla_alerted_at`` literal writes stay in the reviewed writers.

Phase 4b.6 Slice 0 replaces the old regex guard with a raw-text literal scan
that also covers dict, ``setattr``, ``.values()`` and raw-SQL forms, and scans
``models/``, ``workers/`` and every ``scripts/`` directory. Migrations are
checked separately so a new revision that mentions the column fails until the
list below is updated deliberately.

The scanner matches the exact stripped line text against an explicit
allowlist; comments and docstrings count because the scan is raw text.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from services.findings.sla import (
    apply_reopen,
    apply_severity_change,
    fallback_bundle,
)

UTC = timezone.utc
LITERAL = "sla_alerted_at"

REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROOT = REPO_ROOT / "backend"

#: Reviewed occurrences. Each entry is (logical path, stripped line text,
#: one-line reason). ``find_sla_alerted_at_literals`` only permits the exact
#: line text, so editing one of these lines requires re-reviewing the entry.
ALLOWLIST: list[tuple[str, str, str]] = [
    (
        "models/finding.py",
        "sla_alerted_at = Column(DateTime(timezone=True), nullable=True)",
        "column declaration",
    ),
    (
        "models/finding.py",
        '"AND sla_alerted_at IS NULL "',
        "partial sweep index predicate",
    ),
    (
        "services/findings/sla.py",
        "``ON CONFLICT`` update set); it never contains ``sla_alerted_at`` except",
        "SlaClockChange docstring (documents the invariant)",
    ),
    (
        "services/findings/sla.py",
        'patch["sla_alerted_at"] = None',
        "reopen clears the marker (reviewed writer)",
    ),
    (
        "services/findings/sla_recalc.py",
        '"""Classify the ``sla_alerted_at`` action for a new due date.',
        "baselining helper docstring",
    ),
    (
        "services/findings/sla_recalc.py",
        "if finding.sla_alerted_at is None:",
        "baselining read",
    ),
    (
        "services/findings/sla_recalc.py",
        "finding.sla_alerted_at = None",
        "recalculation clears the marker",
    ),
    (
        "services/findings/sla_recalc.py",
        "finding.sla_alerted_at = now",
        "recalculation baselines the marker",
    ),
]

#: Migration files allowed to mention the literal. The set must match exactly
#: so any new migration mentioning ``sla_alerted_at`` fails until added here.
MIGRATION_LITERAL_FILES = frozenset(
    {
        "20261115_0001-e7f8a9b0c1d2_phase4a_schema.py",
        "20261206_0001-b7c8d9e0f1a2_phase4b5_sla_policy_schema.py",
    }
)

_EXCLUDED_PARTS = frozenset({"tests", "__pycache__", ".venv", "node_modules"})

APP_FINDINGS = BACKEND_ROOT / "app" / "api" / "v1" / "findings.py"
BULK_FINDINGS = BACKEND_ROOT / "services" / "findings" / "bulk.py"


def _scan_roots() -> list[Path]:
    candidates = [
        BACKEND_ROOT / "app",
        BACKEND_ROOT / "services",
        BACKEND_ROOT / "tasks",
        BACKEND_ROOT / "models",
        BACKEND_ROOT / "workers",
        REPO_ROOT / "scripts",
        BACKEND_ROOT / "scripts",
    ]
    return [path for path in candidates if path.is_dir()]


def find_sla_alerted_at_literals(
    roots: Iterable[str | Path],
    allowlist: Iterable[tuple[str, str]],
) -> list[tuple[str, int, str]]:
    """Return every unallowlisted literal occurrence under ``roots``.

    ``roots`` are directories scanned recursively for ``.py`` files; test
    directories, caches and virtualenvs are skipped. ``allowlist`` holds exact
    ``(logical_path, stripped_line_text)`` pairs. The logical path is the
    root directory name plus the path relative to that root, so
    ``backend/models/finding.py`` is ``models/finding.py`` and
    ``scripts/foo.py`` is ``scripts/foo.py``.

    Each offender is ``(logical_path, line_number, stripped_line)``. Comments
    and docstrings count because the file is scanned as raw text.
    """
    allowed = {(path, text) for path, text in allowlist}
    offenders: list[tuple[str, int, str]] = []
    for root in roots:
        root_path = Path(root)
        if not root_path.is_dir():
            continue
        for path in sorted(root_path.rglob("*.py")):
            rel_parts = path.relative_to(root_path).parts
            if any(part in _EXCLUDED_PARTS for part in rel_parts):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            logical = str(Path(root_path.name) / path.relative_to(root_path))
            for line_no, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if LITERAL in line and (logical, stripped) not in allowed:
                    offenders.append((logical, line_no, stripped))
    return offenders


def _allowlist_pairs() -> list[tuple[str, str]]:
    return [(path, text) for path, text, _reason in ALLOWLIST]


def test_sla_alerted_at_literals_are_confined():
    offenders = find_sla_alerted_at_literals(_scan_roots(), _allowlist_pairs())
    assert not offenders, "Unreviewed sla_alerted_at literals:\n" + "\n".join(
        f"{path}:{line_no}: {text}" for path, line_no, text in offenders
    )


def test_allowlist_is_not_stale_and_scanner_is_not_vacuous():
    occurrences = {
        (path, text)
        for path, _line_no, text in find_sla_alerted_at_literals(
            _scan_roots(), []
        )
    }
    missing = [
        (path, text)
        for path, text, _reason in ALLOWLIST
        if (path, text) not in occurrences
    ]
    assert not missing, f"Stale allowlist entries: {missing}"
    assert occurrences, "Scanner found no sla_alerted_at literals at all"


def test_migration_sla_alerted_at_literals_are_explicit():
    found = {
        path.name
        for path in (BACKEND_ROOT / "migrations").rglob("*.py")
        if LITERAL in path.read_text(encoding="utf-8")
    }
    assert found == MIGRATION_LITERAL_FILES, (
        "Migration set mentioning sla_alerted_at changed; add/remove it "
        f"deliberately. Unexpected: {sorted(found - MIGRATION_LITERAL_FILES)}; "
        f"missing: {sorted(MIGRATION_LITERAL_FILES - found)}"
    )


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("f.sla_alerted_at = x\n", id="attr-assignment"),
        pytest.param(
            'patch["sla_alerted_at"] = None\n', id="dict-key-assignment"
        ),
        pytest.param(
            'setattr(f, "sla_alerted_at", now)\n', id="setattr"
        ),
        pytest.param(
            'SQL = "UPDATE findings SET sla_alerted_at = now()"\n',
            id="raw-sql",
        ),
        pytest.param(".values(sla_alerted_at=now)\n", id="sqlalchemy-values"),
        pytest.param('{"sla_alerted_at": now}\n', id="dict-literal"),
    ],
)
def test_scanner_detects_every_literal_form(tmp_path, source):
    (tmp_path / "sample.py").write_text(source, encoding="utf-8")
    offenders = find_sla_alerted_at_literals([tmp_path], [])
    assert len(offenders) == 1
    logical, line_no, text = offenders[0]
    assert Path(logical).name == "sample.py"
    assert line_no == 1
    assert text == source.strip()


def test_scanner_honours_exact_allowlist(tmp_path):
    (tmp_path / "ok.py").write_text(
        "f.sla_alerted_at = now\n", encoding="utf-8"
    )
    logical = f"{tmp_path.name}/ok.py"
    assert (
        find_sla_alerted_at_literals(
            [tmp_path], [(logical, "f.sla_alerted_at = now")]
        )
        == []
    )
    # A different line in the same file is still an offender.
    offenders = find_sla_alerted_at_literals(
        [tmp_path], [(logical, "some other line")]
    )
    assert len(offenders) == 1


def test_scanner_skips_test_directories(tmp_path):
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_x.py").write_text(
        "x = sla_alerted_at\n", encoding="utf-8"
    )
    assert find_sla_alerted_at_literals([tmp_path], []) == []


# ── SlaClockChange patch invariants ────────────────────────────────────────


def test_severity_escalation_patch_never_contains_sla_alerted_at():
    now = datetime.now(UTC)
    change = apply_severity_change(
        fallback_bundle(),
        organization_id=1,
        old_severity="high",
        new_severity="critical",
        category=None,
        changed_at=now,
        existing_due_at=None,
        existing_policy_id=None,
        existing_policy_version_id=None,
    )
    assert change is not None
    assert LITERAL not in change.patch


def test_reopen_patch_contains_sla_alerted_at_none():
    now = datetime.now(UTC)
    change = apply_reopen(
        fallback_bundle(),
        organization_id=1,
        severity="high",
        category=None,
        reopened_at=now,
        existing_due_at=now + timedelta(days=30),
        existing_policy_id=None,
        existing_policy_version_id=None,
    )
    assert LITERAL in change.patch
    assert change.patch[LITERAL] is None


@pytest.mark.parametrize("path", [APP_FINDINGS, BULK_FINDINGS])
def test_reopen_call_sites_apply_only_the_patch(path):
    text = path.read_text(encoding="utf-8")
    # The call site never names the column directly; it applies the keys of
    # the ``SlaClockChange.patch`` mapping via a dynamic ``setattr`` loop.
    assert LITERAL not in text
    assert "for key, value in change.patch.items():" in text
    assert "setattr(finding, key, value)" in text


def test_reopen_patch_applies_only_its_keys():
    now = datetime.now(UTC)
    change = apply_reopen(
        fallback_bundle(),
        organization_id=1,
        severity="high",
        category=None,
        reopened_at=now,
        existing_due_at=now + timedelta(days=30),
        existing_policy_id=None,
        existing_policy_version_id=None,
    )

    class _FakeFinding:
        def __init__(self) -> None:
            self.sla_alerted_at: object = "sentinel"
            self.untouched = "keep"

    target = _FakeFinding()
    before = set(vars(target))
    for key, value in change.patch.items():
        setattr(target, key, value)
    assert target.sla_alerted_at is None
    assert target.untouched == "keep"
    assert set(vars(target)) == before | set(change.patch)
