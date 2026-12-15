"""Tests for Step 6: audit log rotation continuity, head anchor, /dev/null guard, and bounded flock wait."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path

import pytest

from dmint.core.audit import AuditLogger, verify_audit_chain
from dmint.core.errors import ApprovalStoreError
from dmint.core.storage.sql import SQLAlchemyApprovalStore
from dmint.core.storage.sqlite import SQLiteApprovalStore


def test_audit_rotation_preserves_seq_and_prev_hash_and_verifies(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    # Small max_bytes to force rotation after every 1-2 entries
    logger = AuditLogger(log_path, max_bytes=350, backup_count=5)

    entries = []
    for i in range(6):
        e = logger.log_event(
            decision="ALLOW",
            tool="files",
            action="read",
            resource=f"/tmp/file_{i}.txt",
            code="DMT_ALLOWED",
        )
        assert e is not None
        entries.append(e)

    # Sequence numbers must be strictly 1..6 and prev_hash must chain continuously across rotation
    assert [e["seq"] for e in entries] == [1, 2, 3, 4, 5, 6]
    for prev_e, cur_e in zip(entries, entries[1:]):
        assert cur_e["prev_hash"] == prev_e["entry_hash"]

    # Rotation should have produced at least .jsonl.1
    assert log_path.with_suffix(".jsonl.1").exists()

    # Head anchor file should exist and match last entry
    head_path = tmp_path / "audit.head.json"
    assert head_path.exists()
    head_data = json.loads(head_path.read_text(encoding="utf-8"))
    assert head_data == {"last_seq": 6, "head_hash": entries[-1]["entry_hash"]}

    # Full rotated chain verifies cleanly
    res = verify_audit_chain(log_path)
    assert res.valid is True
    assert res.total_entries == 6
    assert res.head_hash == entries[-1]["entry_hash"]


def test_audit_head_anchor_detects_tail_truncation(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path, max_bytes=10 * 1024 * 1024)
    for i in range(3):
        logger.log_event(decision="ALLOW", tool="db", action="query", resource=f"table_{i}")

    assert verify_audit_chain(log_path).valid is True

    # Truncate the last line of audit.jsonl without touching audit.head.json
    lines = log_path.read_text(encoding="utf-8").splitlines()
    log_path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")

    res = verify_audit_chain(log_path)
    assert res.valid is False
    assert res.error is not None
    assert "truncation" in res.error.lower() or "head-anchor" in res.error.lower()


def test_audit_rejects_dev_null_and_non_regular_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="null device"):
        AuditLogger("/dev/null")
    with pytest.raises(ValueError, match="null device"):
        AuditLogger("NUL")
    # Directory is not a regular file
    with pytest.raises(ValueError, match="regular file"):
        AuditLogger(tmp_path)
    # FIFO is not a regular file
    fifo_path = tmp_path / "audit.fifo"
    os.mkfifo(fifo_path)
    with pytest.raises(ValueError, match="regular file"):
        AuditLogger(fifo_path)


def test_sqlite_and_sql_respect_env_recovery_sidecar_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ext_sidecar = tmp_path / "external_vol" / "custom.epoch"
    monkeypatch.setenv("DMINT_RECOVERY_SIDECAR_PATH", str(ext_sidecar))

    db_path = tmp_path / "approvals.sqlite3"
    store = SQLiteApprovalStore(db_path, deployment_epoch="test-epoch")
    try:
        assert store._recovery_file == ext_sidecar
        assert ext_sidecar.exists()
    finally:
        store.close()

    ext_sidecar2 = tmp_path / "external_vol2" / "sql.epoch"
    monkeypatch.setenv("DMINT_RECOVERY_SIDECAR_PATH", str(ext_sidecar2))
    sql_store = SQLAlchemyApprovalStore(f"sqlite:///{tmp_path / 'sql_approvals.db'}", deployment_epoch="test-epoch")
    try:
        assert sql_store._recovery_file == ext_sidecar2
    finally:
        sql_store.close()


def test_recovery_lock_timeout_raises_approval_store_error(tmp_path: Path) -> None:
    db_path = tmp_path / "locked.sqlite3"
    store = SQLiteApprovalStore(db_path, deployment_epoch="test-epoch")
    try:
        assert store._recovery_file is not None
        store._recovery_lock_timeout = 0.08
        lock_path = store._recovery_file.with_name(store._recovery_file.name + ".lock")
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with pytest.raises(ApprovalStoreError, match="timed out"):
                with store._recovery_lock():
                    pass
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
    finally:
        store.close()
