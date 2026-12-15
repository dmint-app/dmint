"""Tests for Step 11: InMemoryApprovalStore, Dmint.for_testing(), and dmint replay."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dmint import ApprovalRequiredError, AuthorizationError, Dmint, InMemoryApprovalStore, Policy, Rule, TrustedContext
from dmint.cli.explain_and_lint import main_replay
from dmint.core.audit import AuditLogger


def test_for_testing_zero_disk_approval_and_retry(tmp_path: Path) -> None:
    policy = Policy([Rule.allow("fs", "read"), Rule.approval_required("db", "delete")])
    engine = Dmint.for_testing(policy, agent_id="qa-agent")
    assert isinstance(engine._approval_store, InMemoryApprovalStore)

    @engine.protect("fs.read")
    def read_doc(name: str) -> str:
        return f"doc:{name}"

    @engine.protect("db.delete")
    def delete_row(row_id: str) -> str:
        return f"deleted:{row_id}"

    assert read_doc("a.txt") == "doc:a.txt"

    with pytest.raises(ApprovalRequiredError) as exc_info:
        delete_row("99")

    approval_id = exc_info.value.approval_id
    assert approval_id is not None

    # One-line test approval helper
    engine.approve_pending(approval_id, approved_by="unit-test")
    assert engine.retry(delete_row, "99") == "deleted:99"

    # Zero files created in tmp_path
    assert list(tmp_path.iterdir()) == []


def test_approve_pending_rejected_on_non_testing_engine() -> None:
    policy = Policy([Rule.allow("fs", "read")])
    engine = Dmint(policy=policy, agent_id="prod-agent", context=TrustedContext({}))
    with pytest.raises(AuthorizationError, match="for_testing"):
        engine.approve_pending("apr_fake")


def test_dmint_replay_reports_decision_diffs(tmp_path: Path, capsys) -> None:
    audit_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(audit_path)
    logger.log_event(decision="ALLOW", tool="fs", action="read", resource="/app/a.txt", agent_id="alice")
    logger.log_event(decision="ALLOW", tool="shell", action="exec", resource="rm -rf /tmp/x", agent_id="alice")
    logger.log_event(decision="DENY", tool="db", action="query", resource="users", agent_id="alice")

    candidate = Policy(
        [
            Rule.allow("fs", "read", resource="/app/*", resource_kind="path"),
            Rule.deny("shell", "exec", resource="*"),
            Rule.allow("db", "query", resource="users"),
        ]
    )
    cand_path = tmp_path / "candidate_policy.json"
    cand_path.write_text(json.dumps(candidate.to_dict()), encoding="utf-8")

    rc = main_replay([str(audit_path), "-p", str(cand_path), "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["total"] == 3
    assert report["unchanged"] == 1
    assert len(report["newly_denied"]) == 1
    assert report["newly_denied"][0]["capability"] == "shell.exec"
    assert len(report["newly_allowed"]) == 1
    assert report["newly_allowed"][0]["capability"] == "db.query"
