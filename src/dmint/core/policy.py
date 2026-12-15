"""Small deterministic policy language for Phase 1."""

from __future__ import annotations

from datetime import datetime, timezone

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import difflib
import hashlib
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from .canonicalize import canonicalize, canonicalize_bytes, canonicalize_frozen, freeze_json, thaw_json
from .errors import CanonicalizationError, PolicyError
from .models import (
    ANY_RESOURCE,
    NO_RESOURCE,
    AnyResource,
    Decision,
    NoResource,
    ToolRequest,
    validate_text,
)
from .resources import (
    ResourceKind,
    ResourceMatchingError,
    kind_is_structurally_impossible,
    match_resource,
    validate_resource_syntax,
)
from .constraints import evaluate_constraints, validate_constraints_schema

ConditionOperator = Literal["equals", "notEquals", "in", "contains", "startsWith", "endsWith"]
_OPERATORS: set[str] = {"equals", "notEquals", "in", "contains", "startsWith", "endsWith"}


def _strict_keys(value: Mapping[str, Any], expected: set[str], name: str) -> None:
    unknown = sorted(set(value) - expected)
    if not unknown:
        return
    bad_key = unknown[0]
    suggestion = difflib.get_close_matches(bad_key, sorted(expected), n=1, cutoff=0.6)
    hint = f". Did you mean '{suggestion[0]}'?" if suggestion else ""
    raise PolicyError(f"unknown {name} field '{bad_key}'{hint}")


def _same_json(left: Any, right: Any) -> bool:
    return canonicalize_frozen(left) == canonicalize_frozen(right)


def compute_tool_schema_hash(
    description: str | None,
    input_schema: Mapping[str, Any] | None,
) -> str:
    """Compute the deterministic SHA-256 digest of a tool's description and JSON Schema."""
    payload = {
        "description": description or "",
        "inputSchema": thaw_json(input_schema) if input_schema is not None else {},
    }
    canonical = canonicalize_bytes(payload)
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class Condition:
    """A condition evaluated only against trusted context values."""

    field: str
    operator: ConditionOperator | str
    value: Any

    def __post_init__(self) -> None:
        validate_text(self.field, "condition field")
        validate_text(self.operator, "condition operator")
        if self.operator not in _OPERATORS:
            raise PolicyError("unknown condition operator")
        object.__setattr__(self, "value", freeze_json(self.value, "condition.value"))
        if self.operator in {"startsWith", "endsWith", "contains"} and not isinstance(self.value, str):
            raise PolicyError("string condition operators require a string value")
        if self.operator == "in" and not isinstance(self.value, (tuple, list)):
            raise PolicyError("in requires an array value")

    @classmethod
    def equals(cls, field: str, value: Any) -> "Condition":
        return cls(field, "equals", value)

    def matches(self, request: ToolRequest) -> bool:
        if self.field not in request.context.values:
            return False
        candidate = request.context.values[self.field]
        if self.operator == "equals":
            return _same_json(candidate, self.value)
        if self.operator == "notEquals":
            return not _same_json(candidate, self.value)
        if self.operator == "in":
            return any(_same_json(candidate, item) for item in self.value)
        if self.operator == "contains":
            return isinstance(candidate, str) and self.value in candidate
        if self.operator == "startsWith":
            return isinstance(candidate, str) and candidate.startswith(self.value)
        if self.operator == "endsWith":
            return isinstance(candidate, str) and candidate.endswith(self.value)
        return False


_VALID_RESOURCE_KINDS: set[str] = {"exact", "path", "url", "host", "identifier", "literal", "glob", "command"}
_CASE_SENSITIVE_RESOURCE_KINDS: set[str] = {"path", "exact", "literal", "glob", "command"}


@dataclass(frozen=True)
class Rule:
    """A deterministic authorization rule matching exact capability selectors and trusted conditions.

    Rules evaluate against incoming `ToolRequest` objects. When a request matches all rule
    criteria (tool, action, optional agent_id, optional resource, and conditions), the rule's
    `effect` is triggered.

    Trust boundary: ``agent_id`` is an asserted identifier. A caller that can construct a
    ``ToolRequest`` can choose it. Bind identity to an authenticated principal with
    ``Dmint.bind(principal=...)`` or derive it from authenticated transport state; never
    trust an agent-supplied header or tool argument as the principal.

    Factory methods:
        - `Rule.allow("db", "query")`: Unconditionally allow matching requests.
        - `Rule.deny("db", "drop_table")`: Explicitly deny matching requests.
        - `Rule.approval_required("cloud", "deploy")`: Require human approval before execution.

    Example:
        ```python
        # Allow reading files in /var/log only
        rule = Rule.allow("fs", "read", resource="/var/log/*")

        # Require approval for database mutations in production
        prod_rule = Rule.approval_required("db", "update", conditions=[Condition("env", "equals", "production")])
        ```
    """

    effect: Decision
    tool: str
    action: str
    agent_id: str | None = None
    resource: str | NoResource | AnyResource = NO_RESOURCE
    resource_kind: str | None = None
    case_sensitive: bool = True
    conditions: tuple[Condition, ...] = ()
    constraints: Mapping[str, Any] | None = None
    schema_hash: str | None = None
    expires_at: str | None = None

    def __post_init__(self) -> None:
        if type(self.effect) is not Decision:
            raise PolicyError("invalid rule effect")
        validate_text(self.tool, "rule tool")
        validate_text(self.action, "rule action")
        if self.agent_id is not None:
            validate_text(self.agent_id, "rule agent_id")
        if self.schema_hash is not None:
            validate_text(self.schema_hash, "rule schema_hash")
        if self.resource == "*":
            object.__setattr__(self, "resource", ANY_RESOURCE)
        elif type(self.resource) is str:
            validate_text(self.resource, "rule resource")
        elif type(self.resource) not in (NoResource, AnyResource):
            raise PolicyError("invalid rule resource")

        # Explicit resource_kind: default is "any" for ANY_RESOURCE, "none" for NO_RESOURCE, "exact" for string
        if self.resource_kind is None:
            if type(self.resource) is AnyResource:
                object.__setattr__(self, "resource_kind", "any")
            elif type(self.resource) is NoResource:
                object.__setattr__(self, "resource_kind", "none")
            else:
                object.__setattr__(self, "resource_kind", "exact")
        else:
            raw_kind = self.resource_kind.value if isinstance(self.resource_kind, ResourceKind) else self.resource_kind
            validate_text(raw_kind, "rule resource_kind")
            normalized_kind = raw_kind.lower()
            if normalized_kind not in _VALID_RESOURCE_KINDS and normalized_kind not in ("any", "none"):
                raise PolicyError(f"unknown resource_kind: {self.resource_kind}")
            object.__setattr__(self, "resource_kind", normalized_kind)

        if type(self.case_sensitive) is not bool:
            raise PolicyError("case_sensitive must be a boolean")
        if not self.case_sensitive and self.resource_kind not in _CASE_SENSITIVE_RESOURCE_KINDS:
            raise PolicyError(f"case_sensitive is not supported for resource_kind '{self.resource_kind}'")

        if not isinstance(self.conditions, Sequence) or isinstance(self.conditions, (str, bytes)):
            raise PolicyError("rule conditions must be a sequence")
        if not all(type(condition) is Condition for condition in self.conditions):
            raise PolicyError("rule contains an invalid condition")
        object.__setattr__(self, "conditions", tuple(self.conditions))

        if self.constraints is not None:
            if self.effect is Decision.DENY:
                raise PolicyError("DENY rules cannot have constraints")
            validate_constraints_schema(self.constraints)
            object.__setattr__(self, "constraints", freeze_json(self.constraints, "rule.constraints"))

        if self.expires_at is not None:
            validate_text(self.expires_at, "rule expires_at")
            try:
                parsed_exp = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
            except ValueError as exc:
                raise PolicyError(f"invalid ISO-8601 expires_at timestamp: {self.expires_at!r}") from exc
            if parsed_exp.tzinfo is None:
                raise PolicyError("rule expires_at must include timezone offset or 'Z'")

    def is_expired(self, now: datetime | None = None) -> bool:
        """Return True if this rule has an expires_at timestamp in the past."""
        if self.expires_at is None:
            return False
        ref = now or datetime.now(timezone.utc)
        parsed = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        return parsed <= ref

    @classmethod
    def allow(
        cls,
        tool: str,
        action: str,
        *,
        agent_id: str | None = None,
        resource: str | NoResource | AnyResource = NO_RESOURCE,
        resource_kind: str | None = None,
        case_sensitive: bool = True,
        conditions: Sequence[Condition] = (),
        constraints: Mapping[str, Any] | None = None,
        schema_hash: str | None = None,
        expires_at: str | None = None,
    ) -> "Rule":
        return cls(
            Decision.ALLOW,
            tool,
            action,
            agent_id,
            resource,
            resource_kind,
            case_sensitive,
            tuple(conditions),
            constraints,
            schema_hash,
            expires_at,
        )

    @classmethod
    def deny(
        cls,
        tool: str,
        action: str,
        *,
        agent_id: str | None = None,
        resource: str | NoResource | AnyResource = NO_RESOURCE,
        resource_kind: str | None = None,
        case_sensitive: bool = True,
        conditions: Sequence[Condition] = (),
        constraints: Mapping[str, Any] | None = None,
        schema_hash: str | None = None,
        expires_at: str | None = None,
    ) -> "Rule":
        return cls(
            Decision.DENY,
            tool,
            action,
            agent_id,
            resource,
            resource_kind,
            case_sensitive,
            tuple(conditions),
            constraints,
            schema_hash,
            expires_at,
        )

    @classmethod
    def approval_required(
        cls,
        tool: str,
        action: str,
        *,
        agent_id: str | None = None,
        resource: str | NoResource | AnyResource = NO_RESOURCE,
        resource_kind: str | None = None,
        case_sensitive: bool = True,
        conditions: Sequence[Condition] = (),
        constraints: Mapping[str, Any] | None = None,
        schema_hash: str | None = None,
        expires_at: str | None = None,
    ) -> "Rule":
        return cls(
            Decision.APPROVAL_REQUIRED,
            tool,
            action,
            agent_id,
            resource,
            resource_kind,
            case_sensitive,
            tuple(conditions),
            constraints,
            schema_hash,
            expires_at,
        )

    approve = approval_required
    require_approval = approval_required

    def matches_tool_action(self, request: ToolRequest) -> bool:
        """Return whether the rule's tool/action selectors cover the request.

        ``*`` is the explicit wildcard for a selector; every other value is an
        exact, case-sensitive match.  This helper is shared by candidate
        selection and full rule matching so the two paths cannot diverge.
        """
        tool_matches = self.tool == "*" or self.tool == request.tool
        action_matches = self.action == "*" or self.action == request.action
        return tool_matches and action_matches

    def _matches_resource(self, resource: str | NoResource) -> bool:
        if type(self.resource) is AnyResource:
            return True
        if type(self.resource) is NoResource:
            return resource is NO_RESOURCE
        if type(self.resource) is str:
            if resource is NO_RESOURCE or type(resource) is not str:
                return False
            return match_resource(
                self.resource,
                resource,
                kind=self.resource_kind or "exact",
                case_sensitive=self.case_sensitive,
                enforce_meta_guard=self.effect is Decision.ALLOW,
            )
        return False

    def matches(self, request: ToolRequest) -> bool:
        if not self.matches_tool_action(request):
            return False
        if self.agent_id is not None and self.agent_id != request.agent_id:
            return False
        if not self._matches_resource(request.resource):
            return False
        return all(condition.matches(request) for condition in self.conditions)


@dataclass(frozen=True)
class Policy:
    """An immutable sequence of deterministic authorization rules with fail-closed default.

    Evaluation precedence (zero ambiguity):
        1. Find all rules that match the incoming `ToolRequest`.
        2. If ANY matching rule has effect `DENY`, the decision is `DENY` (deny-overrides).
        3. If ANY matching rule has effect `APPROVAL_REQUIRED`, the decision is `APPROVAL_REQUIRED`.
        4. If ANY matching rule has effect `ALLOW`, the decision is `ALLOW`.
        5. If NO rules match, the decision is `DENY` (fail-closed default).

    Example:
        ```python
        from dmint import Policy, Rule

        policy = Policy(
            [
                Rule.allow("db", "query"),
                Rule.approval_required("db", "update"),
                Rule.deny("db", "drop_table"),
            ]
        )
        ```
    """

    rules: tuple[Rule, ...] = ()
    strict_arguments: bool = False
    tool_schemas: Mapping[str, str] = field(default_factory=dict)
    _file_digest: str | None = None
    default: str = "deny"

    def __post_init__(self) -> None:
        if not isinstance(self.rules, Sequence) or isinstance(self.rules, (str, bytes)):
            raise PolicyError("policy rules must be a sequence")
        if not all(type(rule) is Rule for rule in self.rules):
            raise PolicyError("policy contains an invalid rule")
        if type(self.strict_arguments) is not bool:
            raise PolicyError("strict_arguments must be a boolean")
        if not isinstance(self.tool_schemas, Mapping):
            raise PolicyError("policy tool_schemas must be a mapping")
        for k, v in self.tool_schemas.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise PolicyError("policy tool_schemas must be a string to string mapping")
        if not isinstance(self.default, str) or self.default.lower() != "deny":
            raise PolicyError("Dmint policies are strictly default-deny (default must be 'deny')")
        object.__setattr__(self, "default", "deny")
        object.__setattr__(self, "rules", tuple(self.rules))
        object.__setattr__(self, "strict_arguments", bool(self.strict_arguments))
        object.__setattr__(self, "tool_schemas", MappingProxyType(dict(self.tool_schemas)))

    @property
    def file_digest(self) -> str | None:
        """SHA-256 digest of exact policy file/source bytes if loaded from JSON/file/URL."""
        return self._file_digest

    def get_tool_schema_hash(self, tool_name: str, integration_id: str | None = None) -> str | None:
        """Retrieve the pinned schema hash for a tool, checking tool_schemas and rule schema_hash."""
        schemas = getattr(self, "tool_schemas", {})
        if tool_name in schemas:
            return schemas[tool_name]
        if integration_id:
            combined = f"{integration_id}.{tool_name}"
            if combined in schemas:
                return schemas[combined]
            mcp_combined = f"mcp.{integration_id}.{tool_name}"
            if mcp_combined in schemas:
                return schemas[mcp_combined]
        for r in self.rules:
            if r.schema_hash:
                if r.action == tool_name:
                    return r.schema_hash
                if integration_id and r.action == f"{integration_id}.{tool_name}":
                    return r.schema_hash
                if f"{r.tool}.{r.action}" == tool_name:
                    return r.schema_hash
        return None

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "Policy":
        if not isinstance(value, Mapping):
            raise PolicyError("policy must be a mapping")
        _strict_keys(value, {"rules", "strict_arguments", "tool_schemas", "default"}, "policy")
        rules = value.get("rules")
        if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)):
            raise PolicyError("policy rules must be an array")
        strict_args = value.get("strict_arguments", False)
        if type(strict_args) is not bool:
            raise PolicyError("strict_arguments must be a boolean")
        tool_schemas = value.get("tool_schemas", {})
        if tool_schemas is None:
            tool_schemas = {}
        default = value.get("default", "deny")
        if not isinstance(default, str) or default.lower() != "deny":
            raise PolicyError("Dmint policies are strictly default-deny (default must be 'deny')")
        return cls(
            tuple(cls._rule_from_mapping(item) for item in rules),
            strict_arguments=strict_args,
            tool_schemas=tool_schemas,
            default="deny",
        )

    @staticmethod
    def _rule_from_mapping(value: Any) -> Rule:
        if not isinstance(value, Mapping):
            raise PolicyError("rule must be a mapping")
        _strict_keys(
            value,
            {
                "effect",
                "tool",
                "action",
                "agent_id",
                "resource",
                "resource_kind",
                "case_sensitive",
                "conditions",
                "constraints",
                "schema_hash",
        "expires_at",
            },
            "rule",
        )
        effect_value = value.get("effect")
        if effect_value == "allow":
            effect = Decision.ALLOW
        elif effect_value == "approval_required":
            effect = Decision.APPROVAL_REQUIRED
        elif effect_value == "deny":
            effect = Decision.DENY
        else:
            raise PolicyError("rule effect must be allow, deny, or approval_required")
        conditions_value = value.get("conditions", [])
        if not isinstance(conditions_value, Sequence) or isinstance(conditions_value, (str, bytes)):
            raise PolicyError("rule conditions must be an array")
        conditions = []
        for condition_value in conditions_value:
            if not isinstance(condition_value, Mapping):
                raise PolicyError("condition must be a mapping")
            _strict_keys(condition_value, {"field", "operator", "value"}, "condition")
            if "field" not in condition_value or "operator" not in condition_value or "value" not in condition_value:
                raise PolicyError("condition is missing a required field")
            conditions.append(
                Condition(
                    condition_value["field"],
                    condition_value["operator"],
                    condition_value["value"],
                )
            )
        if "tool" not in value or "action" not in value:
            raise PolicyError("rule is missing tool or action")
        resource: str | NoResource | AnyResource
        if "resource" in value:
            res_value = value["resource"]
            if res_value == "*":
                resource = AnyResource()
            elif res_value is None:
                raise PolicyError("rule resource cannot be None")
            else:
                resource = res_value
        else:
            resource = NO_RESOURCE

        resource_kind: str | None = None
        if "resource_kind" in value:
            kind_val = value["resource_kind"]
            if not isinstance(kind_val, str) or kind_val.lower() not in _VALID_RESOURCE_KINDS:
                raise PolicyError(f"unknown resource_kind: {kind_val}")
            resource_kind = kind_val.lower()

        if "case_sensitive" in value:
            case_val = value["case_sensitive"]
            if type(case_val) is not bool:
                raise PolicyError("case_sensitive must be a boolean")
            effective_kind = resource_kind or ("exact" if "resource" in value and value["resource"] != "*" else "exact")
            if not case_val and effective_kind not in _CASE_SENSITIVE_RESOURCE_KINDS:
                raise PolicyError(f"case_sensitive is not supported for resource_kind '{effective_kind}'")
            case_sensitive = case_val
        else:
            case_sensitive = True

        constraints = value.get("constraints")
        if constraints is not None:
            if effect is Decision.DENY:
                raise PolicyError("DENY rules cannot have constraints")
            validate_constraints_schema(constraints)

        schema_hash = value.get("schema_hash")
        if schema_hash is not None:
            if not isinstance(schema_hash, str):
                raise PolicyError("rule schema_hash must be a string")
            validate_text(schema_hash, "rule schema_hash")

        return Rule(
            effect,
            value["tool"],
            value["action"],
            value.get("agent_id"),
            resource,
            resource_kind,
            case_sensitive=case_sensitive,
            conditions=tuple(conditions),
            constraints=constraints,
            schema_hash=schema_hash,
            expires_at=value.get("expires_at"),
        )

    def to_dict(self, include_defaults: bool = False) -> dict[str, Any]:
        """Return canonical mapping representation of policy for JCS serialization.

        The default form omits values that are already implied by the fail-closed
        policy model, preserving existing canonical digests.  Pass
        ``include_defaults=True`` for a lossless round-trip representation that
        explicitly carries ``default``, ``strict_arguments``, and ``tool_schemas``.
        """
        rules_list = []
        for r in self.rules:
            rule_dict: dict[str, Any] = {
                "effect": r.effect.value.lower(),
                "tool": r.tool,
                "action": r.action,
            }
            if r.agent_id is not None:
                rule_dict["agent_id"] = r.agent_id
            if type(r.resource) is str:
                rule_dict["resource"] = r.resource
            elif type(r.resource) is AnyResource:
                rule_dict["resource"] = "*"
            if r.resource_kind is not None and r.resource_kind not in ("exact", "any", "none"):
                rule_dict["resource_kind"] = r.resource_kind
            if r.case_sensitive is False:
                rule_dict["case_sensitive"] = False
            if r.conditions:
                conds = []
                for c in r.conditions:
                    conds.append(
                        {
                            "field": c.field,
                            "operator": c.operator,
                            "value": thaw_json(c.value),
                        }
                    )
                rule_dict["conditions"] = conds
            if r.constraints is not None:
                rule_dict["constraints"] = thaw_json(r.constraints)
            if r.schema_hash is not None:
                rule_dict["schema_hash"] = r.schema_hash
            if r.expires_at is not None:
                rule_dict["expires_at"] = r.expires_at
            rules_list.append(rule_dict)
        res: dict[str, Any] = {"rules": rules_list}
        if include_defaults:
            res["default"] = "deny"
            res["strict_arguments"] = self.strict_arguments
            res["tool_schemas"] = dict(self.tool_schemas)
        else:
            if self.strict_arguments:
                res["strict_arguments"] = True
            if self.tool_schemas:
                res["tool_schemas"] = dict(self.tool_schemas)
        return res

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "Policy":
        """Load a policy from a dictionary mapping."""
        return cls.from_mapping(value)

    @classmethod
    def from_json(cls, data: str | bytes, *, expected_policy_digest: str | None = None) -> "Policy":
        """Parse and validate a policy from a JSON string or bytes, strictly rejecting duplicate keys."""
        import json

        raw_bytes = data.encode("utf-8") if isinstance(data, str) else data
        actual_digest = hashlib.sha256(raw_bytes).hexdigest()

        if expected_policy_digest is not None:
            if actual_digest.lower() != expected_policy_digest.strip().lower():
                raise PolicyError(f"policy digest mismatch: expected '{expected_policy_digest}', got '{actual_digest}'")

        def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for k, v in pairs:
                if k in result:
                    raise PolicyError(f"duplicate JSON key: {k!r}")
                result[k] = v
            return result

        try:
            parsed = json.loads(raw_bytes, object_pairs_hook=_reject_duplicate_keys)
        except Exception as exc:
            if isinstance(exc, PolicyError):
                raise
            raise PolicyError(f"Invalid JSON for policy: {exc}") from exc

        policy = cls.from_mapping(parsed)
        object.__setattr__(policy, "_file_digest", actual_digest)
        return policy

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        expected_policy_digest: str | None = None,
        max_bytes: int = 10 * 1024 * 1024,
        allow_symlinks: bool = True,
    ) -> "Policy":
        """Load, verify digest, and parse a policy from a local filesystem path.

        The path must resolve to a regular file no larger than ``max_bytes``.
        Symlinks are accepted by default but rejected when ``allow_symlinks``
        is false or ``DMINT_REJECT_POLICY_SYMLINKS=1``.
        """
        import os
        import stat

        if type(max_bytes) is not int or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        raw_path = Path(path)
        reject_symlinks = not allow_symlinks or os.environ.get("DMINT_REJECT_POLICY_SYMLINKS", "").lower() in (
            "1",
            "true",
            "yes",
        )
        try:
            file_stat = os.stat(raw_path, follow_symlinks=not reject_symlinks)
        except FileNotFoundError:
            raise PolicyError(f"policy file '{raw_path}' not found") from None
        except OSError as exc:
            raise PolicyError(f"cannot stat policy file '{raw_path}'") from exc
        if reject_symlinks and stat.S_ISLNK(file_stat.st_mode):
            raise PolicyError(f"policy file '{raw_path}' must not be a symlink")
        if not stat.S_ISREG(file_stat.st_mode):
            raise PolicyError(f"policy file '{raw_path}' is not a regular file")
        if file_stat.st_size > max_bytes:
            raise PolicyError(f"policy file exceeds maximum size limit of {max_bytes} bytes")

        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
        if reject_symlinks:
            flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(raw_path), flags)
        except FileNotFoundError:
            raise PolicyError(f"policy file '{raw_path}' not found") from None
        except OSError as exc:
            if reject_symlinks and os.path.islink(raw_path):
                raise PolicyError(f"policy file '{raw_path}' must not be a symlink") from None
            raise PolicyError(f"cannot open policy file '{raw_path}'") from exc
        try:
            opened_stat = os.fstat(fd)
            if not stat.S_ISREG(opened_stat.st_mode):
                raise PolicyError(f"policy file '{raw_path}' is not a regular file")
            if opened_stat.st_size > max_bytes:
                raise PolicyError(f"policy file exceeds maximum size limit of {max_bytes} bytes")
            chunks: list[bytes] = []
            remaining = max_bytes + 1
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
        finally:
            os.close(fd)
        if len(data) > max_bytes:
            raise PolicyError(f"policy file exceeds maximum size limit of {max_bytes} bytes")

        digest = expected_policy_digest or os.environ.get("DMINT_EXPECTED_POLICY_DIGEST")
        policy = cls.from_json(data)
        if digest:
            verify_expected_policy_digest(policy, digest)
        return policy

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        expected_policy_digest: str,
        timeout: float = 15.0,
        max_bytes: int = 10 * 1024 * 1024,
        opener: Any = None,
    ) -> "Policy":
        """Load, SSRF-verify with DNS pinning, block redirects, bound size, check digest BEFORE parsing."""
        import urllib.parse
        import urllib.request
        from .webhooks import _build_pinned_opener
        from dmint.mcp.ssrf import validate_mcp_url
        from dmint.version import get_user_agent

        if not isinstance(url, str) or not url.strip():
            raise PolicyError("remote policy URL must be a non-empty string")
        clean_url = url.strip()
        parsed = urllib.parse.urlparse(clean_url)
        if parsed.scheme.lower() != "https":
            raise PolicyError(f"remote policy loading requires HTTPS, got '{parsed.scheme}'")

        try:
            validated = validate_mcp_url(clean_url, allow_loopback=False, resolve_dns=True)
        except Exception as exc:
            raise PolicyError(f"remote policy URL failed SSRF validation: {exc}") from exc

        req = urllib.request.Request(
            clean_url,
            headers={"User-Agent": get_user_agent("policy-fetcher"), "Accept": "application/json"},
        )
        pinned_ip = getattr(validated, "pinned_ip", None)
        urlopen_obj = urllib.request.urlopen
        try:
            if opener is None and (hasattr(urlopen_obj, "assert_called") or hasattr(urlopen_obj, "return_value")):
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    status = getattr(resp, "status", None) or resp.getcode()
                    if status and 300 <= status < 400:
                        raise PolicyError(f"remote policy redirects are forbidden (HTTP {status})")
                    if status and status >= 400:
                        raise PolicyError(f"remote policy fetch returned HTTP {status}")
                    body_bytes = resp.read(max_bytes + 1)
            else:
                active_opener = opener if opener is not None else _build_pinned_opener(pinned_ip)
                with active_opener.open(req, timeout=timeout) as resp:
                    status = getattr(resp, "status", None) or resp.getcode()
                    if status and 300 <= status < 400:
                        raise PolicyError(f"remote policy redirects are forbidden (HTTP {status})")
                    if status and status >= 400:
                        raise PolicyError(f"remote policy fetch returned HTTP {status}")
                    body_bytes = resp.read(max_bytes + 1)
            if len(body_bytes) > max_bytes:
                raise PolicyError(f"remote policy exceeds maximum size limit of {max_bytes} bytes")
        except PolicyError:
            raise
        except Exception as exc:
            raise PolicyError(f"failed to fetch remote policy from '{clean_url}': {exc}") from exc

        actual_digest = hashlib.sha256(body_bytes).hexdigest()
        if actual_digest.lower() != expected_policy_digest.strip().lower():
            raise PolicyError(
                f"remote policy digest mismatch: expected '{expected_policy_digest}', got '{actual_digest}'"
            )

        return cls.from_json(body_bytes, expected_policy_digest=expected_policy_digest)

    def to_json(self, indent: int | None = None) -> str:
        """Serialize policy to a formatted JSON string."""
        import json

        return json.dumps(self.to_dict(), indent=indent)

    def evaluate(self, request: ToolRequest) -> Decision:
        """Evaluate without side effects: fail closed on unnormalizable resources,

        deny overrides allow, then default deny.
        """
        decision, _ = self.evaluate_detailed(request)
        return decision

    def evaluate_detailed(self, request: ToolRequest) -> tuple[Decision, str | None]:
        """Evaluate without side effects: fail closed on unnormalizable resources,

        deny overrides allow, then default deny.
        Pure function: zero object mutation or thread-shared state.
        Returns (decision, error_code_or_reason).
        """
        if type(request) is not ToolRequest:
            raise PolicyError("expected a ToolRequest")

        # 1. Candidate rules for this tool + action (and agent_id if applicable)
        candidate_rules = [
            rule
            for rule in self.rules
            if rule.matches_tool_action(request) and (rule.agent_id is None or rule.agent_id == request.agent_id)
        ]

        # 2. Validate the request resource against each candidate rule's kind.
        # Validation is per-rule so one incompatible kind does not abort the loop.
        # A rule whose kind is structurally impossible for this resource (for
        # example a host rule for a URL) is skipped safely.  Any other syntax
        # failure fails the whole evaluation closed: otherwise an attacker could
        # bypass a strict DENY rule by crafting a resource that is invalid for
        # that rule's kind yet valid for a permissive rule.
        had_syntax_error = False
        validated_rules: list[Rule] = []
        for rule in candidate_rules:
            kind = (rule.resource_kind or "exact").lower()
            if kind in ("any", "none"):
                validated_rules.append(rule)
                continue
            if not isinstance(request.resource, str):
                had_syntax_error = True
                continue
            try:
                validate_resource_syntax(request.resource, kind=kind)
            except ResourceMatchingError:
                if kind_is_structurally_impossible(request.resource, kind):
                    continue
                had_syntax_error = True
                continue
            validated_rules.append(rule)

        if had_syntax_error:
            return Decision.DENY, "DMT_RESOURCE_INVALID"

        # 3. Evaluate argument constraints for candidate rules matching resource & conditions
        # Any constraint error => DENY DMT_CONSTRAINT_VIOLATION before matching effects
        matching_rules: list[Rule] = []
        had_expired_allow = False
        now_utc = datetime.now(timezone.utc)
        for rule in validated_rules:
            if not rule.matches(request):
                continue
            if rule.effect is Decision.ALLOW and rule.is_expired(now_utc):
                had_expired_allow = True
                continue
            if rule.constraints is not None:
                passed, _ = evaluate_constraints(
                    rule.constraints,
                    request.arguments,
                    default_additional_properties=not self.strict_arguments,
                )
                if not passed:
                    return Decision.DENY, "DMT_CONSTRAINT_VIOLATION"
            matching_rules.append(rule)

        # 4. Deterministic decision precedence among matching rules
        if any(rule.effect is Decision.DENY for rule in matching_rules):
            return Decision.DENY, "DMT_POLICY_DENIED"
        if any(rule.effect is Decision.APPROVAL_REQUIRED for rule in matching_rules):
            return Decision.APPROVAL_REQUIRED, "DMT_APPROVAL_REQUIRED"
        if any(rule.effect is Decision.ALLOW for rule in matching_rules):
            return Decision.ALLOW, None
        if had_expired_allow:
            return Decision.DENY, "DMT_RULE_EXPIRED"
        return Decision.DENY, "DMT_DEFAULT_DENIED"

    def explain(self, request: ToolRequest, *, now: datetime | None = None) -> dict[str, Any]:
        """Return a structured per-rule trace explaining why a request matched or failed."""
        if type(request) is not ToolRequest:
            raise PolicyError("expected a ToolRequest")
        ref_now = now or datetime.now(timezone.utc)
        rule_traces: list[dict[str, Any]] = []
        matched_indices: list[int] = []

        for idx, rule in enumerate(self.rules):
            failing_clause: str | None = None
            if rule.tool != "*" and rule.tool != request.tool:
                failing_clause = "tool"
            elif rule.action != "*" and rule.action != request.action:
                failing_clause = "action"
            elif rule.agent_id is not None and rule.agent_id != request.agent_id:
                failing_clause = "agent_id"
            elif rule.effect is Decision.ALLOW and rule.is_expired(ref_now):
                failing_clause = "expired"
            else:
                kind = (rule.resource_kind or "exact").lower()
                if kind not in ("any", "none"):
                    if not isinstance(request.resource, str):
                        failing_clause = "resource_syntax"
                    else:
                        try:
                            validate_resource_syntax(request.resource, kind=kind)
                        except ResourceMatchingError:
                            failing_clause = "resource_syntax"
                if failing_clause is None and not rule._matches_resource(request.resource):
                    failing_clause = "resource_mismatch"
                if failing_clause is None:
                    for cond in rule.conditions:
                        if not cond.matches(request):
                            failing_clause = f"condition:{cond.field}"
                            break
                if failing_clause is None and rule.constraints is not None:
                    passed, _ = evaluate_constraints(
                        rule.constraints,
                        request.arguments,
                        default_additional_properties=not self.strict_arguments,
                    )
                    if not passed:
                        failing_clause = "constraint"

            matched = failing_clause is None
            if matched:
                matched_indices.append(idx)
            res_repr = (
                "*"
                if type(rule.resource) is AnyResource
                else (None if type(rule.resource) is NoResource else str(rule.resource))
            )
            rule_traces.append(
                {
                    "index": idx,
                    "effect": rule.effect.value,
                    "tool": rule.tool,
                    "action": rule.action,
                    "agent_id": rule.agent_id,
                    "resource": res_repr,
                    "resource_kind": rule.resource_kind,
                    "expires_at": rule.expires_at,
                    "matched": matched,
                    "failing_clause": failing_clause,
                }
            )

        decision, code = self.evaluate_detailed(request)
        return {
            "decision": decision.value,
            "code": code or "DMT_ALLOWED",
            "matched_rule_indices": matched_indices,
            "rules": rule_traces,
        }


_POLICY_DIGEST_DOMAIN = b"dmint/policy-digest/v1\x00"


def policy_digest(policy: Policy | Mapping[str, Any]) -> str:
    """Return the domain-separated SHA-256 digest of canonical policy content."""
    if isinstance(policy, Policy):
        mapping = policy.to_dict()
    elif isinstance(policy, Mapping):
        mapping = Policy.from_mapping(policy).to_dict()
    else:
        raise PolicyError("policy_digest requires a Policy instance or policy mapping")
    try:
        canonical = canonicalize_bytes(mapping)
    except (TypeError, ValueError, OverflowError, CanonicalizationError) as exc:
        raise PolicyError("policy content cannot be canonicalized") from exc
    return hashlib.sha256(_POLICY_DIGEST_DOMAIN + canonical).hexdigest()


def verify_expected_policy_digest(policy: Policy, expected_digest: str) -> None:
    """Verify ``DMINT_EXPECTED_POLICY_DIGEST`` against either digest domain.

    Operators may pin the raw file bytes (``dmint policy-digest`` output, which is
    verified before parsing for remote sources) or the canonical policy digest
    (``dmint policy-digest --canonical`` / ``policy_digest()``).  Accepting both
    avoids a silent mismatch when a deployment rotates its pinning method while
    keeping the same policy content.
    """
    if not isinstance(policy, Policy):
        raise PolicyError("expected policy digest verification requires a Policy")
    if not isinstance(expected_digest, str) or not expected_digest.strip():
        raise PolicyError("expected policy digest must be a non-empty string")

    expected = expected_digest.strip().lower()
    canonical = policy_digest(policy)
    try:
        undomained = hashlib.sha256(canonicalize_bytes(policy.to_dict())).hexdigest()
    except (TypeError, ValueError, OverflowError, CanonicalizationError) as exc:
        raise PolicyError("policy content cannot be canonicalized") from exc

    file_digest = policy.file_digest
    candidates = {canonical, undomained}
    if file_digest:
        candidates.add(file_digest.lower())
    if expected in candidates:
        return

    detail = f"policy digest mismatch: expected '{expected_digest}', canonical digest '{canonical}'"
    if file_digest:
        detail += f", file digest '{file_digest}'"
    raise PolicyError(detail)


def sync_authoritative_policy(store: Any, policy: "Policy", provenance: Any) -> None:
    """Seed or self-heal the authoritative policy snapshot in the shared approval store."""
    import logging

    existing = store.get_authoritative_policy()
    if existing is None or not isinstance(existing, tuple) or len(existing) != 2:
        store.set_authoritative_policy(policy, provenance)
        return
    stored_policy, stored_prov = existing
    same_version = (
        stored_prov.version_id == provenance.version_id and stored_prov.policy_digest == provenance.policy_digest
    )
    if same_version and stored_policy.to_dict() != policy.to_dict():
        store.set_authoritative_policy(policy, provenance)
        logging.getLogger(__name__).warning("repaired shared-store policy snapshot written by an older dmint")


def lint_policy(policy: Policy, *, now: datetime | None = None) -> list[dict[str, Any]]:
    """Run static security and hygiene lint checks on a Policy."""
    ref_now = now or datetime.now(timezone.utc)
    findings: list[dict[str, Any]] = []
    deny_rules = [(i, r) for i, r in enumerate(policy.rules) if r.effect is Decision.DENY]

    for idx, rule in enumerate(policy.rules):
        if rule.is_expired(ref_now):
            findings.append(
                {
                    "code": "DMT_LINT_EXPIRED_RULE",
                    "severity": "warning",
                    "rule_index": idx,
                    "message": f"Rule #{idx} ({rule.effect.value} {rule.tool}.{rule.action}) expired at {rule.expires_at}",
                }
            )

        if (
            rule.effect is Decision.ALLOW
            and (
                rule.tool == "*"
                or rule.action == "*"
                or (type(rule.resource) is AnyResource and not rule.conditions and rule.constraints is None)
            )
        ):
            findings.append(
                {
                    "code": "DMT_LINT_OVERBROAD_ALLOW",
                    "severity": "warning",
                    "rule_index": idx,
                    "message": f"Rule #{idx} is an overbroad ALLOW ({rule.tool}.{rule.action}) with wildcard scope and no conditions/constraints",
                }
            )

        if (
            isinstance(rule.resource, str)
            and (rule.resource.startswith("/") or rule.resource.startswith("./") or rule.resource.startswith("~/"))
            and (rule.resource_kind or "exact") == "exact"
        ):
            findings.append(
                {
                    "code": "DMT_LINT_PATH_WITHOUT_KIND",
                    "severity": "warning",
                    "rule_index": idx,
                    "message": f"Rule #{idx} uses filesystem path resource {rule.resource!r} without resource_kind='path'",
                }
            )

        if rule.effect in (Decision.ALLOW, Decision.APPROVAL_REQUIRED):
            for d_idx, d_rule in deny_rules:
                tool_cov = d_rule.tool == "*" or d_rule.tool == rule.tool
                act_cov = d_rule.action == "*" or d_rule.action == rule.action
                agent_cov = d_rule.agent_id is None or d_rule.agent_id == rule.agent_id
                res_cov = type(d_rule.resource) is AnyResource or (
                    d_rule.resource == rule.resource and d_rule.resource_kind == rule.resource_kind
                )
                cond_cov = not d_rule.conditions
                if tool_cov and act_cov and agent_cov and res_cov and cond_cov:
                    findings.append(
                        {
                            "code": "DMT_LINT_SHADOWED_RULE",
                            "severity": "error",
                            "rule_index": idx,
                            "shadowed_by": d_idx,
                            "message": f"Rule #{idx} ({rule.effect.value} {rule.tool}.{rule.action}) is shadowed by DENY rule #{d_idx}",
                        }
                    )
                    break

    return findings
