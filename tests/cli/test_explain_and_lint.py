"""Tests for Step 10: rule expiry, Policy.explain, dmint explain, dmint lint, and --from-openapi."""

from __future__ import annotations

import json
from pathlib import Path

from dmint import NO_RESOURCE, Condition, Decision, Policy, Rule, ToolRequest, TrustedContext, lint_policy
from dmint.cli.create_policy import main_create
from dmint.cli.explain_and_lint import main_explain, main_lint, scaffold_policy_from_openapi


def test_rule_expiry_denies_with_dmt_rule_expired() -> None:
    expired_rule = Rule.allow("db", "read", expires_at="2020-01-01T00:00:00Z")
    active_rule = Rule.allow("db", "write", expires_at="2099-01-01T00:00:00Z")
    policy = Policy([expired_rule, active_rule])

    req_read = ToolRequest(
        request_id="req_1",
        agent_id="alice",
        tool="db",
        action="read",
        resource=NO_RESOURCE,
        arguments={},
        context=TrustedContext({}),
    )
    decision, code = policy.evaluate_detailed(req_read)
    assert decision is Decision.DENY
    assert code == "DMT_RULE_EXPIRED"

    req_write = ToolRequest(
        request_id="req_2",
        agent_id="alice",
        tool="db",
        action="write",
        resource=NO_RESOURCE,
        arguments={},
        context=TrustedContext({}),
    )
    decision_w, code_w = policy.evaluate_detailed(req_write)
    assert decision_w is Decision.ALLOW
    assert code_w is None

    # Round-trip serialization preserves expires_at
    restored = Policy.from_mapping(policy.to_dict())
    assert restored.rules[0].expires_at == "2020-01-01T00:00:00Z"


def test_policy_explain_and_cli_explain(tmp_path: Path, capsys) -> None:
    policy = Policy(
        [
            Rule.allow(
                "fs",
                "read",
                resource="/workspace/*",
                resource_kind="path",
                conditions=(Condition("env", "equals", "prod"),),
            ),
            Rule.deny("fs", "read", resource="/workspace/secret.txt", resource_kind="path"),
        ]
    )
    pfile = tmp_path / "policy.json"
    pfile.write_text(json.dumps(policy.to_dict()), encoding="utf-8")

    rc = main_explain(
        [
            "fs.read",
            "-r",
            "/workspace/secret.txt",
            "-p",
            str(pfile),
            "-c",
            '{"env":"prod"}',
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "DENY"
    assert out["code"] == "DMT_POLICY_DENIED"
    assert out["matched_rule_indices"] == [0, 1]

    # Condition mismatch trace
    rc2 = main_explain(
        [
            "fs.read",
            "-r",
            "/workspace/readme.md",
            "-p",
            str(pfile),
            "-c",
            '{"env":"dev"}',
            "--json",
        ]
    )
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["decision"] == "DENY"
    assert out2["rules"][0]["failing_clause"] == "condition:env"


def test_lint_policy_and_cli_strict_exit(tmp_path: Path, capsys) -> None:
    policy = Policy(
        [
            Rule.deny("shell", "exec", resource="*"),
            Rule.allow("shell", "exec", resource="/bin/ls"),
            Rule.allow("*", "read", resource="*"),
            Rule.allow("fs", "read", resource="/etc/passwd", expires_at="2020-01-01T00:00:00Z"),
        ]
    )
    findings = lint_policy(policy)
    codes = {f["code"] for f in findings}
    assert "DMT_LINT_SHADOWED_RULE" in codes
    assert "DMT_LINT_OVERBROAD_ALLOW" in codes
    assert "DMT_LINT_EXPIRED_RULE" in codes
    assert "DMT_LINT_PATH_WITHOUT_KIND" in codes

    pfile = tmp_path / "bad_policy.json"
    pfile.write_text(json.dumps(policy.to_dict()), encoding="utf-8")
    assert main_lint(["-p", str(pfile), "--strict", "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["count"] >= 4


def test_openapi_policy_scaffolding_deterministic(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Orders API", "version": "1.0.0"},
        "paths": {
            "/orders": {
                "get": {"operationId": "listOrders", "tags": ["orders"]},
                "post": {"operationId": "createOrder", "tags": ["orders"], "requestBody": {"required": True}},
            },
            "/orders/{id}": {
                "delete": {"operationId": "deleteOrder", "tags": ["orders"]},
            },
        },
    }
    p1 = scaffold_policy_from_openapi(spec)
    p2 = scaffold_policy_from_openapi(spec)
    assert p1.to_dict() == p2.to_dict()

    by_action = {r.action: r for r in p1.rules}
    assert by_action["listOrders"].effect is Decision.ALLOW
    assert by_action["createOrder"].effect is Decision.APPROVAL_REQUIRED
    assert by_action["deleteOrder"].effect is Decision.DENY
    assert all(r.schema_hash and len(r.schema_hash) == 64 for r in p1.rules)

    spec_file = tmp_path / "openapi.json"
    out_file = tmp_path / "out_policy.json"
    spec_file.write_text(json.dumps(spec), encoding="utf-8")
    assert main_create(["--from-openapi", str(spec_file), "-o", str(out_file)]) == 0
    loaded = Policy.from_file(out_file)
    assert len(loaded.rules) == 3
