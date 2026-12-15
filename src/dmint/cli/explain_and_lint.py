"""CLI commands for policy explainability (`dmint explain`), static linting (`dmint lint`), and OpenAPI scaffolding."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

from dmint.core.canonicalize import canonicalize_bytes
from dmint.core.policy import Policy, Rule, lint_policy
from dmint.core.models import NO_RESOURCE, ToolRequest, TrustedContext

_OPENAPI_READ_METHODS = {"get", "head", "options"}
_OPENAPI_MUTATE_METHODS = {"post", "put", "patch"}
_OPENAPI_DELETE_METHODS = {"delete"}


def _sanitize_identifier(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "_", raw.strip()).strip("_.")
    return cleaned or "operation"


def scaffold_policy_from_openapi(spec: dict[str, Any]) -> Policy:
    """Deterministically generate a Dmint Policy from an OpenAPI 3.x specification."""
    paths = spec.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise ValueError("OpenAPI specification contains no 'paths' object")

    rules: list[Rule] = []
    for path_key in sorted(paths.keys()):
        path_item = paths[path_key]
        if not isinstance(path_item, dict):
            continue
        for method_key in sorted(path_item.keys()):
            method_lower = str(method_key).lower()
            if method_lower not in (_OPENAPI_READ_METHODS | _OPENAPI_MUTATE_METHODS | _OPENAPI_DELETE_METHODS):
                continue
            op = path_item[method_key]
            if not isinstance(op, dict):
                continue

            tags = op.get("tags")
            raw_tool = str(tags[0]) if isinstance(tags, list) and tags else "api"
            tool_name = _sanitize_identifier(raw_tool.lower())
            raw_op_id = op.get("operationId") or f"{method_lower}_{path_key}"
            action_name = _sanitize_identifier(str(raw_op_id))

            op_schema_payload = {
                "method": method_lower,
                "path": path_key,
                "parameters": op.get("parameters", []),
                "requestBody": op.get("requestBody", {}),
            }
            schema_hash = hashlib.sha256(canonicalize_bytes(op_schema_payload)).hexdigest()

            if method_lower in _OPENAPI_READ_METHODS:
                rules.append(
                    Rule.allow(
                        tool_name,
                        action_name,
                        resource=path_key,
                        resource_kind="exact",
                        schema_hash=schema_hash,
                    )
                )
            elif method_lower in _OPENAPI_MUTATE_METHODS:
                rules.append(
                    Rule.approval_required(
                        tool_name,
                        action_name,
                        resource=path_key,
                        resource_kind="exact",
                        schema_hash=schema_hash,
                    )
                )
            else:
                rules.append(
                    Rule.deny(
                        tool_name,
                        action_name,
                        resource=path_key,
                        resource_kind="exact",
                        schema_hash=schema_hash,
                    )
                )

    if not rules:
        raise ValueError("No supported HTTP operations found in OpenAPI specification")
    return Policy(tuple(rules))


def main_explain(args: list[str] | None = None) -> int:
    """Explain why a policy allows, denies, or requires approval for a tool call."""
    parser = argparse.ArgumentParser(
        prog="dmint explain",
        description="Explain per-rule policy evaluation for a tool.action invocation.",
    )
    parser.add_argument("capability", help="Capability in 'tool.action' format (e.g. fs.read)")
    parser.add_argument("-r", "--resource", default=None, help="Optional resource value")
    parser.add_argument("-p", "--policy", default="policy.json", help="Path to policy JSON (default: policy.json)")
    parser.add_argument("-a", "--arguments", default="{}", help="JSON object of tool arguments")
    parser.add_argument("-c", "--context", default="{}", help="JSON object of trusted context values")
    parser.add_argument("--agent-id", default="default", help="Agent/principal identifier (default: default)")
    parser.add_argument("--json", dest="output_json", action="store_true", help="Output trace as JSON")
    parsed = parser.parse_args(args)

    if "." not in parsed.capability:
        print("Error: capability must be in 'tool.action' format", file=sys.stderr)
        return 2
    tool, action = parsed.capability.split(".", 1)
    try:
        arguments = json.loads(parsed.arguments)
        context_map = json.loads(parsed.context)
        if not isinstance(arguments, dict) or not isinstance(context_map, dict):
            raise ValueError("--arguments and --context must be JSON objects")
        policy = Policy.from_file(parsed.policy)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    req = ToolRequest(
        request_id="req_explain",
        agent_id=parsed.agent_id,
        tool=tool,
        action=action,
        resource=parsed.resource if parsed.resource is not None else NO_RESOURCE,
        arguments=arguments,
        context=TrustedContext(context_map),
    )
    trace = policy.explain(req)
    if parsed.output_json:
        print(json.dumps(trace, indent=2))
    else:
        print(f"Decision: {trace['decision']} ({trace['code']})")
        for entry in trace["rules"]:
            status = "MATCH" if entry["matched"] else f"MISS({entry['failing_clause']})"
            print(
                f"  [{entry['index']}] {status:<24} {entry['effect']:<18} "
                f"{entry['tool']}.{entry['action']} resource={entry['resource']!r} kind={entry['resource_kind']}"
            )
    return 0


def main_lint(args: list[str] | None = None) -> int:
    """Run static security lint checks against a policy JSON file."""
    parser = argparse.ArgumentParser(
        prog="dmint lint",
        description="Run static security and hygiene lint checks on a Dmint policy.",
    )
    parser.add_argument("-p", "--policy", default="policy.json", help="Path to policy JSON (default: policy.json)")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 if any lint findings are detected")
    parser.add_argument("--json", dest="output_json", action="store_true", help="Output findings as JSON")
    parsed = parser.parse_args(args)

    try:
        policy = Policy.from_file(parsed.policy)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    findings = lint_policy(policy)
    if parsed.output_json:
        print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
    else:
        if not findings:
            print(f"OK: {parsed.policy} passed static lint with 0 findings.")
        else:
            for item in findings:
                print(f"[{item['severity'].upper()}] {item['code']} (rule #{item['rule_index']}): {item['message']}")
    if parsed.strict and findings:
        return 1
    return 0


__all__ = ["main_explain", "main_lint", "scaffold_policy_from_openapi"]
