"""Synchronous, request-bound pre-execution enforcement."""

from __future__ import annotations

import asyncio
import contextvars
from functools import wraps
import inspect
import logging
import warnings
import weakref
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, TypeVar, cast

from .approvals import ApprovalRecord, new_request_id
from .verification import ApprovalAssertion, ApprovalVerifier
from .canonicalize import freeze_json, thaw_json
from .errors import (
    ApprovalConsumedError,
    ApprovalPolicyInvalidError,
    ApprovalCredentialInvalidError,
    ApprovalRequiredError,
    AuthorizationError,
    CanonicalizationError,
    ExecutionError,
    PolicyError,
    RequestValidationError,
)
from .hashing import request_fingerprint
from .models import Decision, NO_RESOURCE, NoResource, ToolRequest, TrustedContext, validate_text
from .policy import Policy, policy_digest, sync_authoritative_policy, verify_expected_policy_digest
from .approvals import PolicyProvenance
from .storage import ApprovalStore
from .webhooks import WebhookNotifier

logger = logging.getLogger(__name__)

F = TypeVar("F", bound=Callable[..., Any])
ResourceResolver = Callable[[Mapping[str, Any]], str]
ResourceSpec = NoResource | ResourceResolver

_AUTHORIZATION_TOKEN = object()
_ACTIVE_BOUND_SCOPE: contextvars.ContextVar[tuple["Dmint", str, TrustedContext] | None] = contextvars.ContextVar(
    "dmint_active_bound_scope",
    default=None,
)

_TRUSTED_ISSUER_ALIASES = (
    "dmint-cli",
    "dmint-authority",
    "dmint-dashboard",
    "local-authority",
)


def _add_trusted_key(mapping: dict[str, Any], issuer: str, key: Any) -> None:
    """Register a public key, preserving every key trusted under the same issuer."""
    from .verification import public_key_hex

    existing = mapping.get(issuer)
    if existing is None:
        mapping[issuer] = key
        return
    existing_keys = existing if isinstance(existing, tuple) else (existing,)
    new_keys = key if isinstance(key, tuple) else (key,)
    merged = list(existing_keys)
    known = {public_key_hex(candidate) for candidate in merged}
    for candidate in new_keys:
        candidate_hex = public_key_hex(candidate)
        if candidate_hex not in known:
            merged.append(candidate)
            known.add(candidate_hex)
    mapping[issuer] = merged[0] if len(merged) == 1 else tuple(merged)


def _write_trusted_issuer_file(path: Path, public_key: Any) -> None:
    """Write the public half of an auto-generated local signing key for 3-Zone discovery."""
    import json
    import os

    from .verification import public_key_hex

    payload = json.dumps(
        {"issuer_id": "dmint-authority", "public_key_hex": public_key_hex(public_key)},
        indent=2,
    )
    tmp_path = path.with_name(path.name + ".tmp")
    try:
        fd = os.open(str(tmp_path), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (payload + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        tmp_path.replace(path)
    except OSError:
        tmp_path.unlink(missing_ok=True)


def _weak_callable_ref(function: Callable[..., Any]) -> weakref.ReferenceType[Any] | None:
    """Return a weak reference to a protected callable, or None when unsupported.

    ``classmethod``/``staticmethod`` descriptor objects cannot be weakly referenced;
    for those, the underlying function (``__func__``) is what gets registered.
    """
    try:
        return weakref.ref(function)
    except TypeError:
        return None


@dataclass(frozen=True)
class _ProtectedBinding:
    """Resolved binding for one protected callable.

    The protected callable is referenced weakly whenever possible so the enforcement
    registry (a ``WeakKeyDictionary``) cannot retain entries after the caller drops
    the callable. Callables that do not support weak references fall back to a strong
    reference, but such callables are never stored in the registry keyed by
    themselves (the key assignment is skipped when it cannot be weakly referenced),
    so no registry entry is retained on their behalf.
    """

    owner: "Dmint"
    _function_ref: weakref.ReferenceType[Any] | None
    _function_fallback: Callable[..., Any] | None
    capability: str
    resource: ResourceSpec

    @property
    def function(self) -> Callable[..., Any]:
        """Resolve the protected callable through its weak reference (fail closed if gone)."""
        if self._function_ref is not None:
            function = self._function_ref()
            if function is not None:
                return cast(Callable[..., Any], function)
        elif self._function_fallback is not None:
            return self._function_fallback
        raise AuthorizationError(
            "protected callable is no longer available",
            code="DMT_AUTHORIZATION_FAILED",
        )


def _capability_parts(capability: str) -> tuple[str, str]:
    validate_text(capability, "capability")
    tool, separator, action = capability.partition(".")
    if not separator or not tool or not action:
        raise RequestValidationError("capability must have the form tool.action")
    return tool, action


@dataclass(frozen=True)
class InvocationSnapshot:
    """Immutable JSON-normalized values plus the function's call signature."""

    signature: inspect.Signature
    arguments: Mapping[str, Any]
    _raw_instance: Any = None

    @classmethod
    def from_bound(cls, bound: inspect.BoundArguments) -> "InvocationSnapshot":
        frozen_arguments: dict[str, Any] = {}
        raw_instance: Any = None
        for name, value in bound.arguments.items():
            if name in ("self", "cls"):
                raw_instance = value
                continue
            parameter = bound.signature.parameters[name]
            if parameter.kind is inspect.Parameter.VAR_POSITIONAL:
                if type(value) is not tuple:
                    raise RequestValidationError("invalid variadic argument snapshot")
                value = list(value)
            frozen_arguments[name] = freeze_json(value, f"arguments.{name}")
        return cls(bound.signature, MappingProxyType(frozen_arguments), _raw_instance=raw_instance)

    def as_arguments(self) -> dict[str, Any]:
        """Return a fresh JSON-native mapping for ToolRequest construction."""

        return thaw_json(self.arguments)

    def as_bound_arguments(self) -> inspect.BoundArguments:
        """Rebuild BoundArguments, then let inspect determine call semantics."""

        arguments = self.as_arguments()
        for name, parameter in self.signature.parameters.items():
            if name in ("self", "cls") and self._raw_instance is not None:
                arguments[name] = self._raw_instance
                continue
            if name not in arguments:
                continue
            if parameter.kind is inspect.Parameter.VAR_POSITIONAL:
                arguments[name] = tuple(arguments[name])
            elif parameter.kind is inspect.Parameter.VAR_KEYWORD:
                arguments[name] = dict(arguments[name])
        return inspect.BoundArguments(self.signature, arguments)


class AuthorizedRequest:
    """Opaque local capability binding one request to one invocation snapshot."""

    __slots__ = ("_token", "_owner", "_function", "_request", "_snapshot")

    _token: object
    _owner: "Dmint"
    _function: Callable[..., Any]
    _request: ToolRequest
    _snapshot: InvocationSnapshot

    def __init__(
        self,
        token: object,
        owner: "Dmint",
        function: Callable[..., Any],
        request: ToolRequest,
        snapshot: InvocationSnapshot,
    ) -> None:
        if token is not _AUTHORIZATION_TOKEN:
            raise TypeError("AuthorizedRequest instances are created by Dmint")
        object.__setattr__(self, "_token", token)
        object.__setattr__(self, "_owner", owner)
        object.__setattr__(self, "_function", function)
        object.__setattr__(self, "_request", request)
        object.__setattr__(self, "_snapshot", snapshot)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("AuthorizedRequest is immutable")

    @property
    def request(self) -> ToolRequest:
        return self._request

    @property
    def fingerprint(self) -> str:
        return request_fingerprint(
            self._request,
            integration_id=self._owner._integration_id,
            capability_id=f"{self._request.tool}.{self._request.action}",
        )


def _validate_function(function: Any) -> Callable[..., Any]:
    if isinstance(function, (classmethod, staticmethod)):
        unwrapped = getattr(function, "__func__", None)
        if unwrapped is not None:
            _validate_function(unwrapped)
            return cast(Callable[..., Any], function)
    if not callable(function):
        raise RequestValidationError("protected target must be callable")
    if inspect.isgeneratorfunction(function) or inspect.isasyncgenfunction(function):
        raise RequestValidationError("generator and async generator functions cannot be protected")
    if hasattr(function, "__wrapped__"):
        raise RequestValidationError("Dmint must wrap the actual function, not a functools-wrapped callable")
    return cast(Callable[..., Any], function)


def _resolve_resource(resource: ResourceSpec, arguments: Mapping[str, Any]) -> str | NoResource:
    if type(resource) is NoResource:
        return resource
    if not callable(resource):
        raise RequestValidationError("resource must be NO_RESOURCE or a resolver over bound arguments")
    value = resource(arguments)
    if type(value) is not str:
        raise RequestValidationError("resource resolver must return a string")
    return validate_text(value, "resolved resource")


class Dmint:
    """Deterministic policy enforcement engine for AI agent tool calls.

    Dmint places a cryptographic authorization boundary between an AI agent and
    the functions or tools it executes. Every tool request is canonicalized (RFC 8785),
    hashed, and evaluated against deterministic policy rules before execution.

    Example:
        ```python
        import dmint
        from dmint import Dmint, Policy, Rule, TrustedContext

        policy = Policy(
            [
                Rule.allow("db", "query"),
                Rule.approval_required("db", "delete"),
            ]
        )
        dmint = Dmint(
            policy=policy,
            agent_id="agent-007",
            context=TrustedContext({"env": "prod"}),
        )


        @dmint.protect("db.query")
        def query(sql: str) -> list[dict]: ...
        ```

    Args:
        policy: The compiled deterministic Policy rules.
        agent_id: The unique identifier for the AI agent executing tools.
        context: Immutable security context (e.g. environment, tenant, session).
        integration_id: Identifier for this runtime environment (default: "local-runtime").
        approval_store: Optional SQLite or shared store for human-in-the-loop approvals.
        approval_verifier: Optional Ed25519 verifier for cryptographically signed approvals.
        policy_provenance: Optional metadata proving policy origin and integrity.
        approval_ttl: Optional lifetime duration before an approval expires.
        clock: Optional UTC clock callback for deterministic testing.
    """

    __slots__ = (
        "_policy",
        "_agent_id",
        "_context",
        "_integration_id",
        "_approval_store",
        "_approval_verifier",
        "_policy_provenance",
        "_approval_ttl",
        "_clock",
        "_registered",
        "_sealed",
        "_webhook_notifier",
        "_policy_file",
        "_expected_policy_digest",
        "_test_authority",
    )

    _policy: Policy
    _agent_id: str
    _context: TrustedContext
    _integration_id: str
    _approval_store: ApprovalStore | None
    _approval_verifier: ApprovalVerifier | None
    _policy_provenance: PolicyProvenance | None
    _approval_ttl: timedelta | None
    _clock: Callable[[], datetime]
    _registered: weakref.WeakKeyDictionary[Any, _ProtectedBinding]
    _sealed: bool
    _webhook_notifier: WebhookNotifier | None
    _policy_file: str | Path | None
    _expected_policy_digest: str | None
    _test_authority: Any

    def __init__(
        self,
        policy: Policy | None = None,
        *,
        agent_id: str,
        context: TrustedContext,
        integration_id: str = "local-runtime",
        approval_store: ApprovalStore | None = None,
        approval_verifier: ApprovalVerifier | None = None,
        policy_provenance: PolicyProvenance | None = None,
        approval_ttl: timedelta | None = None,
        clock: Callable[[], datetime] | None = None,
        webhook_notifier: WebhookNotifier | None = None,
        policy_file: str | Path | None = None,
        expected_policy_digest: str | None = None,
    ) -> None:
        import os

        expected_digest = expected_policy_digest or os.environ.get("DMINT_EXPECTED_POLICY_DIGEST")
        if policy is None:
            if policy_file is None:
                raise TypeError("either policy or policy_file must be provided")
            policy_path_str = str(policy_file)
            if policy_path_str.startswith("https://"):
                if not expected_digest:
                    raise PolicyError("remote policy loading requires expected_policy_digest")
                policy = Policy.from_url(policy_path_str, expected_policy_digest=expected_digest)
            else:
                policy = Policy.from_file(policy_file, expected_policy_digest=expected_digest)
        else:
            if not isinstance(policy, Policy):
                raise TypeError("policy must be a Policy")
            if expected_digest:
                verify_expected_policy_digest(policy, expected_digest)

        if type(context) is not TrustedContext:
            raise TypeError("context must be TrustedContext")
        if type(integration_id) is not str or not integration_id or integration_id != integration_id.strip():
            raise TypeError("integration_id must be a non-empty string")
        if approval_store is not None and not isinstance(approval_store, ApprovalStore):
            raise TypeError("approval_store must be an instance of ApprovalStore")
        if approval_store is not None and approval_ttl is None:
            approval_ttl = timedelta(minutes=10)
        if approval_verifier is not None and type(approval_verifier) is not ApprovalVerifier:
            raise TypeError("approval_verifier must be ApprovalVerifier")
        if policy_provenance is not None and type(policy_provenance) is not PolicyProvenance:
            raise TypeError("policy_provenance must be PolicyProvenance")
        if approval_ttl is not None and (type(approval_ttl) is not timedelta or approval_ttl <= timedelta(0)):
            raise TypeError("approval_ttl must be a positive timedelta")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable")
        if webhook_notifier is not None and not isinstance(webhook_notifier, WebhookNotifier):
            raise TypeError("webhook_notifier must be a WebhookNotifier")
        if webhook_notifier is not None:
            warnings.warn(
                "Dmint(webhook_notifier=...) is deprecated and does not dispatch notifications. "
                "Core authorization stays network-free; use the dmint-mcp gateway or call a "
                "WebhookNotifier from your integration layer.",
                DeprecationWarning,
                stacklevel=2,
            )
        object.__setattr__(self, "_policy", policy)
        object.__setattr__(self, "_agent_id", validate_text(agent_id, "agent_id"))
        object.__setattr__(self, "_context", context)
        object.__setattr__(self, "_integration_id", integration_id)
        object.__setattr__(self, "_approval_store", approval_store)
        object.__setattr__(self, "_approval_verifier", approval_verifier)
        object.__setattr__(self, "_policy_provenance", policy_provenance)
        object.__setattr__(self, "_approval_ttl", approval_ttl)
        object.__setattr__(self, "_clock", clock or (lambda: datetime.now(timezone.utc)))
        object.__setattr__(self, "_registered", weakref.WeakKeyDictionary())
        object.__setattr__(self, "_test_authority", None)
        object.__setattr__(self, "_sealed", True)
        object.__setattr__(self, "_webhook_notifier", webhook_notifier)
        object.__setattr__(self, "_policy_file", policy_file)
        object.__setattr__(self, "_expected_policy_digest", expected_digest)
        if approval_store is not None and policy_provenance is not None:
            sync_authoritative_policy(approval_store, policy, policy_provenance)

    @classmethod
    def local(
        cls,
        policy: Policy | str | Path = "policy.json",
        *,
        policy_path: str | Path | None = None,
        db_path: str | Path | None = None,
        storage: str | Path | None = None,
        state_dir: str | Path | None = None,
        agent_id: str = "local-agent",
        context: TrustedContext | Mapping[str, Any] | None = None,
        approval_ttl: timedelta = timedelta(minutes=10),
        deployment_epoch: str = "default",
        integration_id: str = "local-runtime",
        clock: Callable[[], datetime] | None = None,
    ) -> "Dmint":
        """Zero-config local constructor that auto-provisions .dmint/ keys and SQLite store."""
        import os
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from .keys import load_private_key_from_file, write_integrity_key_atomic, write_private_key_atomic
        from .storage.sqlite import SQLiteApprovalStore
        from .verification import DEFAULT_APPROVAL_AUDIENCE

        if policy_path is not None:
            policy = policy_path
        if storage is not None and db_path is None:
            db_path = storage
        resolved_policy_file: str | Path | None = None
        if isinstance(policy, Policy):
            resolved_policy = policy
        else:
            p_str = str(policy).strip()
            if Path(p_str).is_file():
                resolved_policy = Policy.from_file(p_str)
                resolved_policy_file = p_str
            else:
                from dmint.templates import AVAILABLE_TEMPLATES, get_template_policy

                if p_str.lower() in AVAILABLE_TEMPLATES:
                    resolved_policy = get_template_policy(p_str.lower())
                else:
                    resolved_policy = Policy.from_file(p_str)
                    resolved_policy_file = p_str

        if isinstance(context, TrustedContext):
            resolved_ctx = context
        elif isinstance(context, Mapping):
            resolved_ctx = TrustedContext(dict(context))
        else:
            resolved_ctx = TrustedContext({})

        if state_dir is not None:
            dmint_dir = Path(state_dir)
            db_p = Path(db_path) if db_path is not None else (dmint_dir / "approvals.sqlite3")
        elif db_path is not None:
            db_p = Path(db_path)
            dmint_dir = db_p.parent if db_p.parent.name == ".dmint" else (db_p.parent / ".dmint")
        else:
            dmint_dir = Path(".dmint")
            db_p = dmint_dir / "approvals.sqlite3"
        dmint_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(str(dmint_dir), 0o700)
            except OSError as exc:
                warnings.warn(
                    f"could not restrict Dmint state directory permissions ({exc.__class__.__name__}); "
                    "approval records and key material may be accessible to other local users",
                    RuntimeWarning,
                    stacklevel=2,
                )
            else:
                try:
                    import stat

                    dir_mode = stat.S_IMODE(os.stat(dmint_dir).st_mode)
                except OSError:
                    dir_mode = None
                if dir_mode is not None and dir_mode & 0o077:
                    warnings.warn(
                        f"Dmint state directory {dmint_dir} has group/other permissions {oct(dir_mode)}; expected 0700",
                        RuntimeWarning,
                        stacklevel=2,
                    )

        from .verification import load_trusted_issuers_from_public_sources

        effective_epoch = os.environ.get("DMINT_DEPLOYMENT_EPOCH") or deployment_epoch
        trusted_public = load_trusted_issuers_from_public_sources(dmint_dir.parent)

        skey_path = dmint_dir / "signing.key"
        ikey_path = dmint_dir / "integrity.key"
        trusted_map: dict[str, Any] = {}
        for issuer, key in trusted_public.items():
            _add_trusted_key(trusted_map, issuer, key)

        if not skey_path.exists() and trusted_public:
            # 3-Zone isolation: the enforcement zone holds public keys only and must
            # never regenerate a private signing key that an operator removed.
            pass
        elif not skey_path.exists():
            generated_priv = Ed25519PrivateKey.generate()
            write_private_key_atomic(skey_path, generated_priv)
            _write_trusted_issuer_file(dmint_dir / "trusted_issuer.json", generated_priv.public_key())
            pub = generated_priv.public_key()
            for alias in _TRUSTED_ISSUER_ALIASES:
                _add_trusted_key(trusted_map, alias, pub)
        else:
            pub = load_private_key_from_file(skey_path).public_key()
            for alias in _TRUSTED_ISSUER_ALIASES:
                _add_trusted_key(trusted_map, alias, pub)

        has_env_integrity_key = bool(
            os.environ.get("DMINT_INTEGRITY_KEY", "").strip() or os.environ.get("DMINT_INTEGRITY_KEY_FILE", "").strip()
        )
        ikey_source: Path | None = None
        if not has_env_integrity_key:
            if not ikey_path.exists():
                write_integrity_key_atomic(ikey_path, os.urandom(32))
            ikey_source = ikey_path

        now_fn = clock or (lambda: datetime.now(timezone.utc))
        store = SQLiteApprovalStore(
            db_p,
            deployment_epoch=effective_epoch,
            integrity_key=ikey_source,
            clock=now_fn,
        )
        resolved_digest = policy_digest(resolved_policy)
        version_id = f"{effective_epoch}-{resolved_digest[:8]}" if effective_epoch != "default" else "v1"
        prov = PolicyProvenance(version_id, resolved_digest, now_fn())
        store.set_authoritative_policy(resolved_policy, prov)

        aud = os.environ.get("DMINT_AUTHORITY_AUDIENCE", DEFAULT_APPROVAL_AUDIENCE)
        verifier = ApprovalVerifier(trusted_issuers=trusted_map, audience=aud, clock=now_fn)

        return cls(
            policy=resolved_policy,
            agent_id=agent_id,
            context=resolved_ctx,
            approval_store=store,
            approval_verifier=verifier,
            policy_provenance=prov,
            approval_ttl=approval_ttl,
            integration_id=integration_id,
            clock=now_fn,
            policy_file=resolved_policy_file,
        )

    @classmethod
    def for_testing(
        cls,
        policy: Policy | Mapping[str, Any] | str | Path,
        *,
        agent_id: str = "test-agent",
        context: TrustedContext | Mapping[str, Any] | None = None,
        approval_ttl: timedelta = timedelta(minutes=10),
        deployment_epoch: str = "test",
        integration_id: str = "test-runtime",
        clock: Callable[[], datetime] | None = None,
    ) -> "Dmint":
        """Zero-disk, ephemeral-key Dmint engine for unit tests and CI."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from .authority import LocalApprovalAuthority
        from .storage.memory import InMemoryApprovalStore
        from .verification import DEFAULT_APPROVAL_AUDIENCE

        if isinstance(policy, Policy):
            resolved_policy = policy
        elif isinstance(policy, Mapping):
            resolved_policy = Policy.from_mapping(policy)
        else:
            resolved_policy = Policy.from_file(policy)

        if isinstance(context, TrustedContext):
            resolved_ctx = context
        elif isinstance(context, Mapping):
            resolved_ctx = TrustedContext(dict(context))
        else:
            resolved_ctx = TrustedContext({})

        now_fn = clock or (lambda: datetime.now(timezone.utc))
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        issuer_id = "dmint-test-authority"
        authority = LocalApprovalAuthority(
            issuer_id=issuer_id,
            audience=DEFAULT_APPROVAL_AUDIENCE,
            private_key=priv,
            clock=now_fn,
        )
        verifier = ApprovalVerifier(
            trusted_issuers={issuer_id: pub},
            audience=DEFAULT_APPROVAL_AUDIENCE,
            clock=now_fn,
        )
        store = InMemoryApprovalStore(deployment_epoch=deployment_epoch, clock=now_fn)
        prov = PolicyProvenance(
            f"{deployment_epoch}-{policy_digest(resolved_policy)[:8]}", policy_digest(resolved_policy), now_fn()
        )
        store.set_authoritative_policy(resolved_policy, prov)

        engine = cls(
            policy=resolved_policy,
            agent_id=agent_id,
            context=resolved_ctx,
            approval_store=store,
            approval_verifier=verifier,
            policy_provenance=prov,
            approval_ttl=approval_ttl,
            integration_id=integration_id,
            clock=now_fn,
        )
        object.__setattr__(engine, "_test_authority", authority)
        return engine

    def approve_pending(
        self,
        approval_id: str,
        *,
        approved_by: str = "test-approver",
        reason: str | None = None,
    ) -> ApprovalRecord:
        """Approve a pending record using the ephemeral test authority (for_testing() engines only)."""
        authority = getattr(self, "_test_authority", None)
        if authority is None or self._approval_store is None:
            raise AuthorizationError(
                "approve_pending() is only available on Dmint.for_testing() instances",
                code="DMT_AUTHORIZATION_ERROR",
            )
        return self._approval_store.approve_pending(
            approval_id,
            authority=authority,
            approved_by=approved_by,
            reason=reason,
        )

    def reload_policy(self) -> None:
        """Reload policy from configured policy_file, verifying expected digest."""
        import os
        from pathlib import Path

        if self._policy_file is None:
            raise PolicyError("cannot reload policy: no policy_file was configured")
        expected_digest = self._expected_policy_digest or os.environ.get("DMINT_EXPECTED_POLICY_DIGEST")
        policy_path_str = str(self._policy_file)
        if policy_path_str.startswith("https://"):
            if not expected_digest:
                raise PolicyError("remote policy loading requires expected_policy_digest")
            new_policy = Policy.from_url(policy_path_str, expected_policy_digest=expected_digest)
        else:
            new_policy = Policy.from_file(self._policy_file, expected_policy_digest=expected_digest)

        object.__setattr__(self, "_policy", new_policy)
        if self._approval_store is not None and self._policy_provenance is not None:
            new_digest = policy_digest(new_policy)
            epoch = os.environ.get("DMINT_DEPLOYMENT_EPOCH") or "default"
            new_provenance = PolicyProvenance(
                f"{epoch}-{new_digest[:8]}",
                new_digest,
                datetime.now(timezone.utc),
            )
            object.__setattr__(self, "_policy_provenance", new_provenance)
            self._approval_store.set_authoritative_policy(new_policy, new_provenance)

    def __setattr__(self, name: str, value: Any) -> None:
        if getattr(self, "_sealed", False):
            raise AttributeError("Dmint configuration is immutable")
        object.__setattr__(self, name, value)

    def _active_identity(self) -> tuple[str, TrustedContext]:
        """Return the active (agent_id, TrustedContext) from bound scope or base engine."""
        scope = _ACTIVE_BOUND_SCOPE.get()
        if scope is not None and scope[0] is self:
            return scope[1], scope[2]
        return self._agent_id, self._context

    def bind(
        self,
        *,
        principal: str | None = None,
        agent_id: str | None = None,
        context: TrustedContext | Mapping[str, Any] | None = None,
    ) -> "BoundDmintView":
        """Return an O(1) request-scoped view sharing policy, registrations, and store by reference."""
        raw_principal = principal if principal is not None else (agent_id if agent_id is not None else self._agent_id)
        eff_principal = validate_text(raw_principal, "principal")
        if context is None:
            extra_map: Mapping[str, Any] = {}
        elif isinstance(context, TrustedContext):
            extra_map = context.values
        elif isinstance(context, Mapping):
            extra_map = context
        else:
            raise AuthorizationError("context must be a mapping or TrustedContext", code="DMT_INVALID_REQUEST")

        base_values = self._context.values
        merged: dict[str, Any] = dict(base_values)
        for key, val in extra_map.items():
            if key in base_values and base_values[key] != val:
                raise AuthorizationError(
                    f"cannot override immutable base context key {key!r}",
                    code="DMT_INVALID_REQUEST",
                )
            merged[key] = val
        merged_ctx = TrustedContext(merged)
        return BoundDmintView(self, eff_principal, merged_ctx)

    def _evaluate_decision(self, request: ToolRequest) -> Decision:
        if type(request) is not ToolRequest:
            raise AuthorizationError("invalid authorization request", code="DMT_INVALID_REQUEST")
        active_agent_id, active_context = self._active_identity()
        base_mismatch = any(
            k not in request.context.values or request.context.values[k] != v for k, v in self._context.values.items()
        )
        if request.agent_id != active_agent_id or base_mismatch or request.context.values != active_context.values:
            raise AuthorizationError(
                "request identity or trusted context mismatch",
                code="DMT_INVALID_REQUEST",
                request_id=request.request_id,
            )
        try:
            decision = self._policy.evaluate(request)
        except Exception as exc:
            raise AuthorizationError(
                "authorization failed",
                code="DMT_AUTHORIZATION_ERROR",
                request_id=request.request_id,
            ) from exc
        if decision not in (Decision.ALLOW, Decision.DENY, Decision.APPROVAL_REQUIRED):
            raise AuthorizationError(
                "authorization returned an invalid decision",
                code="DMT_AUTHORIZATION_ERROR",
                request_id=request.request_id,
            )
        return decision

    def _evaluate(self, request: ToolRequest) -> Decision:
        if type(request) is not ToolRequest:
            raise AuthorizationError("invalid authorization request", code="DMT_INVALID_REQUEST")
        active_agent_id, active_context = self._active_identity()
        base_mismatch = any(
            k not in request.context.values or request.context.values[k] != v for k, v in self._context.values.items()
        )
        if request.agent_id != active_agent_id or base_mismatch or request.context.values != active_context.values:
            raise AuthorizationError(
                "request identity or trusted context mismatch",
                code="DMT_INVALID_REQUEST",
                request_id=request.request_id,
            )
        try:
            decision, code = self._policy.evaluate_detailed(request)
        except Exception as exc:
            raise AuthorizationError(
                "authorization failed",
                code="DMT_AUTHORIZATION_ERROR",
                request_id=request.request_id,
            ) from exc
        if decision not in (Decision.ALLOW, Decision.DENY, Decision.APPROVAL_REQUIRED):
            raise AuthorizationError(
                "authorization returned an invalid decision",
                code="DMT_AUTHORIZATION_ERROR",
                request_id=request.request_id,
            )
        if decision is Decision.DENY:
            raise AuthorizationError(
                "policy denied the request",
                code=code or "DMT_POLICY_DENIED",
                request_id=request.request_id,
                decision=decision.value,
            )
        if decision is Decision.APPROVAL_REQUIRED:
            raise AuthorizationError(
                "approval is required",
                code=code or "DMT_APPROVAL_REQUIRED",
                request_id=request.request_id,
            )
        return decision

    def register(
        self,
        function: Callable[..., Any],
        capability: str | None = None,
        *,
        tool: str | None = None,
        action: str | None = None,
        resource: ResourceSpec = NO_RESOURCE,
        resource_param: str | None = None,
    ) -> Callable[..., Any]:
        """Register a target callable for a capability on this Dmint instance."""

        if capability is None:
            if tool and action:
                capability = f"{tool}.{action}"
            else:
                raise RequestValidationError("capability (or both tool and action) must be provided")
        _capability_parts(capability)
        if resource_param is not None and type(resource) is NoResource:
            res_param = validate_text(resource_param, "resource_param")

            def _param_resolver(b_args: Mapping[str, Any], _r: str = res_param) -> str:
                return str(b_args[_r])

            resource = _param_resolver
        if type(resource) is not NoResource and not callable(resource):
            raise RequestValidationError("resource must be NO_RESOURCE or a resolver over bound arguments")
        target = _validate_function(function)
        raw_target = target.__func__ if isinstance(target, (classmethod, staticmethod)) else target
        function_ref = _weak_callable_ref(raw_target)
        binding = _ProtectedBinding(
            self,
            function_ref,
            raw_target if function_ref is None else None,
            capability,
            resource,
        )
        try:
            self._registered[raw_target] = binding
        except TypeError:
            pass
        setattr(raw_target, "__dmint_binding__", binding)
        if raw_target is not target:
            try:
                self._registered[target] = binding
            except TypeError:
                pass
            setattr(target, "__dmint_binding__", binding)
        return target

    def _prepare_call(
        self,
        function: Callable[..., Any],
        call_args: tuple[Any, ...],
        call_kwargs: Mapping[str, Any],
        *,
        capability: str,
        resource: ResourceSpec,
        request_id: str | None = None,
    ) -> tuple[Callable[..., Any], InvocationSnapshot, ToolRequest]:
        tool, action = _capability_parts(capability)
        raw_func = function.__func__ if isinstance(function, (classmethod, staticmethod)) else function
        binding = getattr(raw_func, "__dmint_binding__", None) or getattr(function, "__dmint_binding__", None)
        if binding is None:
            try:
                binding = self._registered.get(raw_func) or self._registered.get(function)
            except TypeError:
                pass
        if binding is None or binding.owner is not self or binding.capability != capability:
            raise AuthorizationError(
                "callable is not registered for capability on this Dmint instance",
                code="DMT_AUTHORIZATION_FAILED",
            )
        target = binding.function
        signature = inspect.signature(target)
        bound = signature.bind(*call_args, **call_kwargs)
        bound.apply_defaults()
        snapshot = InvocationSnapshot.from_bound(bound)
        active_agent_id, active_context = self._active_identity()
        request = ToolRequest(
            request_id=request_id or new_request_id(),
            agent_id=active_agent_id,
            tool=tool,
            action=action,
            resource=_resolve_resource(resource, snapshot.arguments),
            arguments=snapshot.as_arguments(),
            context=active_context,
        )
        return target, snapshot, request

    @property
    def webhook_notifier(self) -> WebhookNotifier | None:
        """Deprecated compatibility accessor; Core never dispatches webhooks."""
        return self._webhook_notifier

    def _persist_pending(self, request: ToolRequest) -> None:
        if self._approval_store is None or self._policy_provenance is None or self._approval_ttl is None:
            raise AuthorizationError(
                "approval storage and policy provenance are required (along with approval_ttl)",
                code="DMT_AUTHORIZATION_ERROR",
                request_id=request.request_id,
            )
        now = self._clock()
        provenance = PolicyProvenance(
            self._policy_provenance.version_id,
            self._policy_provenance.policy_digest,
            now,
        )
        record = ApprovalRecord.create(
            request=request,
            integration_id=self._integration_id,
            capability_id=f"{request.tool}.{request.action}",
            policy_provenance=provenance,
            created_at=now,
            expires_at=now + self._approval_ttl,
        )
        try:
            persisted = self._approval_store.save_pending(record)
        except Exception as exc:
            raise AuthorizationError(
                "approval request could not be persisted",
                code="DMT_AUTHORIZATION_ERROR",
                request_id=request.request_id,
            ) from exc
        raise ApprovalRequiredError(
            "trusted approval is required",
            request_id=persisted.request_id,
            approval_id=persisted.approval_id,
            request_fingerprint=persisted.request_fingerprint,
            expires_at=persisted.expires_at.isoformat(),
        )

    def _authorize_call(
        self,
        function: Callable[..., Any],
        call_args: tuple[Any, ...],
        call_kwargs: Mapping[str, Any],
        *,
        capability: str,
        resource: ResourceSpec,
    ) -> AuthorizedRequest:
        function, snapshot, request = self._prepare_call(
            function,
            call_args,
            call_kwargs,
            capability=capability,
            resource=resource,
        )
        decision, code = self._policy.evaluate_detailed(request)
        if decision is Decision.APPROVAL_REQUIRED:
            self._persist_pending(request)
        if decision is Decision.DENY:
            raise AuthorizationError(
                "policy denied the request",
                code=code or "DMT_POLICY_DENIED",
                request_id=request.request_id,
                decision=decision.value,
            )
        return AuthorizedRequest(_AUTHORIZATION_TOKEN, self, function, request, snapshot)

    def authorize(
        self,
        function: F,
        *args: Any,
        capability: str,
        resource: ResourceSpec = NO_RESOURCE,
        **kwargs: Any,
    ) -> AuthorizedRequest:
        """Authorize a callable and its exact arguments as one capability."""

        try:
            return self._authorize_call(
                function,
                args,
                kwargs,
                capability=capability,
                resource=resource,
            )
        except AuthorizationError:
            raise
        except CanonicalizationError as exc:
            raise AuthorizationError(str(exc), code=exc.code) from exc
        except Exception as exc:
            raise AuthorizationError("authorization failed", code="DMT_AUTHORIZATION_ERROR") from exc

    def execute(self, authorized: AuthorizedRequest) -> Any:
        """Execute only the callable and snapshot contained in an authorization artifact."""

        if (
            type(authorized) is not AuthorizedRequest
            or authorized._token is not _AUTHORIZATION_TOKEN
            or authorized._owner is not self
        ):
            raise AuthorizationError(
                "invalid authorization artifact",
                code="DMT_INVALID_AUTHORIZATION",
            )
        self._evaluate(authorized._request)
        return self._execute_snapshot(authorized._function, authorized._snapshot, authorized._request.request_id)

    def _execute_snapshot(
        self,
        function: Callable[..., Any],
        snapshot: InvocationSnapshot,
        request_id: str,
    ) -> Any:
        try:
            bound = snapshot.as_bound_arguments()
        except Exception as exc:
            raise AuthorizationError(
                "invalid authorized invocation",
                code="DMT_INVALID_AUTHORIZATION",
                request_id=request_id,
            ) from exc
        return function(*bound.args, **bound.kwargs)

    def retry(
        self,
        protected_callable: Callable[..., Any],
        *args: Any,
        approval_credential: ApprovalAssertion | bytes | None = None,
        **kwargs: Any,
    ) -> Any:
        """Verify, atomically consume, and execute one exact approved retry."""

        binding = getattr(protected_callable, "__dmint_binding__", None)
        if type(binding) is not _ProtectedBinding or binding.owner is not self:
            raise AuthorizationError(
                "retry requires a callable protected by this Dmint instance",
                code="DMT_AUTHORIZATION_FAILED",
            )
        if self._approval_store is None or self._approval_verifier is None:
            raise AuthorizationError("approval retry is not configured", code="DMT_AUTHORIZATION_FAILED")
        if approval_credential is None and args:
            first_arg = args[0]
            if isinstance(first_arg, (ApprovalAssertion, bytes)):
                approval_credential = first_arg
                args = args[1:]
            elif first_arg is None:
                sig_params = [
                    p
                    for name, p in inspect.signature(binding.function).parameters.items()
                    if name not in ("self", "cls")
                    and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
                ]
                if len(args) == len(sig_params) + 1:
                    warnings.warn(
                        "passing None positionally to Dmint.retry() is deprecated; "
                        "pass approval_credential=... as a keyword argument",
                        DeprecationWarning,
                        stacklevel=2,
                    )
                    args = args[1:]
        bound_self = getattr(protected_callable, "__self__", None)
        call_args = (
            (bound_self, *args) if (bound_self is not None and (not args or args[0] is not bound_self)) else args
        )
        if approval_credential is None and hasattr(self._approval_store, "get_approved_assertion_for_request"):
            from .request_binding import request_binding_fingerprint

            _, _, probe_req = self._prepare_call(
                binding.function,
                call_args,
                kwargs,
                capability=binding.capability,
                resource=binding.resource,
            )
            probe_fp = request_binding_fingerprint(
                probe_req,
                integration_id=self._integration_id,
                capability_id=binding.capability,
            )
            active_agent_id, _ = self._active_identity()
            matched = self._approval_store.get_approved_assertion_for_request(
                request_fingerprint=probe_fp,
                principal_id=active_agent_id,
                integration_id=self._integration_id,
            )
            if matched is not None:
                _, approval_credential = matched
            else:
                existing_record = self._approval_store.find_by_fingerprint(
                    request_fingerprint=probe_fp,
                    principal_id=active_agent_id,
                    integration_id=self._integration_id,
                )
                if existing_record is not None and existing_record.state.value == "CONSUMED":
                    raise ApprovalConsumedError("approval was already consumed")
        if type(approval_credential) is bytes:
            try:
                approval_credential = ApprovalAssertion.from_bytes(approval_credential)
            except Exception as exc:
                raise ApprovalCredentialInvalidError("approval credential is invalid") from exc
        if type(approval_credential) is not ApprovalAssertion:
            raise ApprovalCredentialInvalidError("approval credential is invalid")
        record = self._approval_store.get(approval_credential.approval_id)
        if record is None:
            raise AuthorizationError("approval not found", code="DMT_APPROVAL_NOT_FOUND")
        function, snapshot, request = self._prepare_call(
            binding.function,
            call_args,
            kwargs,
            capability=binding.capability,
            resource=binding.resource,
            request_id=record.request_id,
        )
        store_policy_info = self._approval_store.get_authoritative_policy()
        if isinstance(store_policy_info, tuple) and len(store_policy_info) == 2:
            store_policy, store_provenance = store_policy_info
            if (
                record.policy_provenance.version_id != store_provenance.version_id
                or record.policy_provenance.policy_digest != store_provenance.policy_digest
            ):
                if record.state is not None and record.state.value == "APPROVED":
                    self._approval_store.invalidate_approved(
                        record,
                        reason="shared store policy provenance changed",
                    )
                raise ApprovalPolicyInvalidError("approval policy provenance is stale per shared store")
            store_decision = store_policy.evaluate(request)
            if store_decision is Decision.DENY:
                if record.state is not None and record.state.value == "APPROVED":
                    self._approval_store.invalidate_approved(
                        record,
                        reason="shared store policy denied request",
                    )
                raise ApprovalPolicyInvalidError("current shared store policy denies the approved request")

        if self._policy_provenance is None:
            raise ApprovalPolicyInvalidError("current policy provenance is unavailable")
        if (
            record.policy_provenance.version_id != self._policy_provenance.version_id
            or record.policy_provenance.policy_digest != self._policy_provenance.policy_digest
        ):
            if record.state is not None and record.state.value == "APPROVED":
                self._approval_store.invalidate_approved(
                    record,
                    reason="policy provenance changed",
                )
            raise ApprovalPolicyInvalidError("approval policy provenance is stale")
        decision = self._evaluate_decision(request)
        if decision is Decision.DENY:
            if record.state.value == "APPROVED":
                self._approval_store.invalidate_approved(
                    record,
                    reason="current policy denied request",
                )
            raise ApprovalPolicyInvalidError("current policy denies the approved request")
        consumed = self._approval_store.consume_approved(
            approval_id=record.approval_id,
            credential=approval_credential,
            expected_request=request,
            verifier=self._approval_verifier,
        )
        if inspect.iscoroutinefunction(function):

            async def _retry_coroutine():
                try:
                    res = self._execute_snapshot(function, snapshot, consumed.request_id)
                    if inspect.iscoroutine(res):
                        return await res
                    return res
                except Exception as exc:
                    raise ExecutionError("protected tool execution failed") from exc

            return _retry_coroutine()
        try:
            return self._execute_snapshot(function, snapshot, consumed.request_id)
        except Exception as exc:
            raise ExecutionError("protected tool execution failed") from exc

    def request_approval(
        self,
        protected_callable: Callable[..., Any],
        *args: Any,
        **kwargs: Any,
    ) -> ApprovalRecord:
        """Persist (or deduplicate) a PENDING approval record for a protected call without raising."""
        binding = getattr(protected_callable, "__dmint_binding__", None)
        if type(binding) is not _ProtectedBinding or binding.owner is not self:
            raise AuthorizationError(
                "request_approval requires a callable protected by this Dmint instance",
                code="DMT_AUTHORIZATION_FAILED",
            )
        if self._approval_store is None or self._policy_provenance is None or self._approval_ttl is None:
            raise AuthorizationError(
                "approval storage and policy provenance are required (along with approval_ttl)",
                code="DMT_AUTHORIZATION_ERROR",
            )
        bound_self = getattr(protected_callable, "__self__", None)
        call_args = (
            (bound_self, *args) if (bound_self is not None and (not args or args[0] is not bound_self)) else args
        )
        _, _, request = self._prepare_call(
            binding.function,
            call_args,
            kwargs,
            capability=binding.capability,
            resource=binding.resource,
        )
        now = self._clock()
        provenance = PolicyProvenance(
            self._policy_provenance.version_id,
            self._policy_provenance.policy_digest,
            now,
        )
        record = ApprovalRecord.create(
            request=request,
            integration_id=self._integration_id,
            capability_id=binding.capability,
            policy_provenance=provenance,
            created_at=now,
            expires_at=now + self._approval_ttl,
        )
        return self._approval_store.save_pending(record)

    async def wait_for_approval(
        self,
        approval_id: str,
        *,
        timeout: float = 30.0,
        poll_interval: float = 0.25,
    ) -> tuple[ApprovalRecord, ApprovalAssertion]:
        """Asynchronously wait for an approval without blocking the ASGI event loop."""
        from .approvals import ApprovalState
        from .errors import ApprovalExpiredError

        if self._approval_store is None:
            raise AuthorizationError("approval store is not configured", code="DMT_AUTHORIZATION_ERROR")
        store = self._approval_store
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, float(timeout))
        sleep_step = max(0.01, float(poll_interval))

        while True:
            record = await asyncio.to_thread(store.get, approval_id)
            if record is None:
                raise AuthorizationError("approval not found", code="DMT_APPROVAL_NOT_FOUND")
            if record.state is ApprovalState.APPROVED:
                assertion = None
                if hasattr(store, "get_approved_assertion_for_request"):
                    matched = await asyncio.to_thread(
                        store.get_approved_assertion_for_request,
                        request_fingerprint=record.request_fingerprint,
                        principal_id=record.request.agent_id,
                        integration_id=record.integration_id,
                    )
                    if matched is not None:
                        record, assertion = matched
                if assertion is None:
                    raise AuthorizationError(
                        "approved record is missing signed assertion credential",
                        code="DMT_APPROVAL_INVALID",
                    )
                return record, assertion
            if record.state in (
                ApprovalState.REJECTED,
                ApprovalState.POLICY_INVALIDATED,
                ApprovalState.CANCELLED,
                ApprovalState.CONSUMED,
            ):
                raise AuthorizationError(
                    f"approval {approval_id} entered terminal state {record.state.value}",
                    code="DMT_APPROVAL_REJECTED",
                    request_id=record.request_id,
                )
            if record.state is ApprovalState.EXPIRED or self._clock() >= record.expires_at:
                raise ApprovalExpiredError(f"approval {approval_id} has expired")
            if loop.time() >= deadline:
                raise ApprovalExpiredError(f"timed out waiting for approval {approval_id}")
            await asyncio.sleep(min(sleep_step, max(0.01, deadline - loop.time())))

    def protected(
        self,
        capability: str | None = None,
        *,
        tool: str | None = None,
        action: str | None = None,
        resource: ResourceSpec = NO_RESOURCE,
        resource_param: str | None = None,
    ) -> Callable[[F], F]:
        """Decorator that protects a target function with deterministic pre-execution policy enforcement.

        Every time the decorated function is called, Dmint:
        1. Captures bound arguments and normalizes them into an immutable invocation snapshot.
        2. Evaluates the request against the engine's policy.
        3. If allowed, executes the underlying function.
        4. If denied, raises `AuthorizationError`.
        5. If approval is required, creates a pending approval record and raises `ApprovalRequiredError`.

        Args:
            capability: Exact capability in the form "tool.action" (e.g. "db.query", "fs.read").
            resource: Optional resource identifier or dynamic resolver callable: `lambda args: args["path"]`.

        Example:
            ```python
            @dmint.protect("fs.read_file", resource=lambda args: args["filename"])
            def read_file(filename: str) -> str:
                return open(filename).read()
            ```
        """

        explicit_tool_action = False
        if capability is None:
            if tool and action:
                capability = f"{tool}.{action}"
                explicit_tool_action = True
            else:
                raise RequestValidationError("capability (or both tool and action) must be provided")
        _capability_parts(capability)
        if resource_param is not None and type(resource) is NoResource:
            res_param = validate_text(resource_param, "resource_param")

            def _prot_param_resolver(b_args: Mapping[str, Any], _r: str = res_param) -> str:
                return str(b_args[_r])

            resource = _prot_param_resolver
        if type(resource) is not NoResource and not callable(resource):
            raise RequestValidationError("resource must be NO_RESOURCE or a resolver over bound arguments")

        def decorator(function: F) -> F:
            is_class_method = isinstance(function, classmethod)
            is_static_method = isinstance(function, staticmethod)
            target = getattr(function, "__func__", function)

            # Derive capability including class name for methods (with self/cls):
            effective_capability = capability
            has_self_or_cls = False
            try:
                sig = inspect.signature(target)
                first_param = next(iter(sig.parameters.values()), None)
                if first_param and first_param.name in ("self", "cls"):
                    has_self_or_cls = True
            except Exception:
                pass

            qualname = getattr(target, "__qualname__", "")
            if has_self_or_cls and "." in qualname:
                parts = qualname.split(".")
                if len(parts) > 1 and parts[-2] != "<locals>":
                    class_name = parts[-2]
                    cap_parts = effective_capability.split(".")
                    if class_name not in cap_parts:
                        c_tool, c_action = _capability_parts(effective_capability)
                        cls_action = f"{class_name}.{c_action}"
                        if explicit_tool_action:
                            has_cls_rule = any(
                                r.tool in (c_tool, "*") and r.action == cls_action for r in self._policy.rules
                            )
                            has_base_rule = any(
                                r.tool in (c_tool, "*") and r.action == c_action for r in self._policy.rules
                            )
                            if has_cls_rule or not has_base_rule:
                                effective_capability = f"{c_tool}.{cls_action}"
                        else:
                            effective_capability = f"{c_tool}.{cls_action}"

            registered_target = self.register(target, effective_capability, resource=resource)
            raw_target = getattr(registered_target, "__func__", registered_target)
            binding = cast(
                _ProtectedBinding, getattr(raw_target, "__dmint_binding__", None) or self._registered.get(raw_target)
            )
            signature = inspect.signature(raw_target)
            is_async = inspect.iscoroutinefunction(raw_target)

            guarded: Callable[..., Any]
            if is_async:

                async def async_guarded(*args: Any, **kwargs: Any) -> Any:
                    try:
                        authorized = self._authorize_call(
                            raw_target,
                            args,
                            kwargs,
                            capability=effective_capability,
                            resource=resource,
                        )
                    except AuthorizationError:
                        raise
                    except CanonicalizationError as exc:
                        raise AuthorizationError(str(exc), code=exc.code) from exc
                    except Exception as exc:
                        raise AuthorizationError("authorization failed", code="DMT_AUTHORIZATION_ERROR") from exc
                    res = self.execute(authorized)
                    if inspect.iscoroutine(res):
                        return await res
                    return res

                guarded = async_guarded
            else:

                def sync_guarded(*args: Any, **kwargs: Any) -> Any:
                    try:
                        authorized = self._authorize_call(
                            raw_target,
                            args,
                            kwargs,
                            capability=effective_capability,
                            resource=resource,
                        )
                    except AuthorizationError:
                        raise
                    except CanonicalizationError as exc:
                        raise AuthorizationError(str(exc), code=exc.code) from exc
                    except Exception as exc:
                        raise AuthorizationError("authorization failed", code="DMT_AUTHORIZATION_ERROR") from exc
                    return self.execute(authorized)

                guarded = sync_guarded

            guarded.__name__ = raw_target.__name__
            guarded.__qualname__ = raw_target.__qualname__
            guarded.__doc__ = raw_target.__doc__
            guarded.__annotations__ = getattr(raw_target, "__annotations__", {})
            setattr(guarded, "__signature__", signature)
            setattr(guarded, "__dmint_binding__", binding)
            if binding is not None:
                try:
                    self._registered[guarded] = binding
                except TypeError:
                    pass

            if is_class_method:
                return cast(F, classmethod(guarded))
            elif is_static_method:
                return cast(F, staticmethod(guarded))
            return cast(F, guarded)

        return decorator

    protect = protected


class BoundDmintView:
    """Lightweight, O(1) request-scoped view over a shared Dmint engine."""

    def __init__(self, owner: Dmint, principal: str, context: TrustedContext) -> None:
        self._owner = owner
        self._principal = principal
        self._context = context
        self._tokens: list[contextvars.Token[tuple[Dmint, str, TrustedContext] | None]] = []

    @property
    def principal(self) -> str:
        return self._principal

    @property
    def agent_id(self) -> str:
        return self._principal

    @property
    def context(self) -> TrustedContext:
        return self._context

    @property
    def engine(self) -> Dmint:
        return self._owner

    def __enter__(self) -> "BoundDmintView":
        tok = _ACTIVE_BOUND_SCOPE.set((self._owner, self._principal, self._context))
        self._tokens.append(tok)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._tokens:
            _ACTIVE_BOUND_SCOPE.reset(self._tokens.pop())

    async def __aenter__(self) -> "BoundDmintView":
        return self.__enter__()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.__exit__(exc_type, exc, tb)

    def authorize(
        self,
        function: F,
        *args: Any,
        capability: str,
        resource: ResourceSpec = NO_RESOURCE,
        **kwargs: Any,
    ) -> AuthorizedRequest:
        with self:
            return self._owner.authorize(function, *args, capability=capability, resource=resource, **kwargs)

    def execute(self, authorized: AuthorizedRequest) -> Any:
        with self:
            return self._owner.execute(authorized)

    def retry(
        self,
        protected_callable: Callable[..., Any],
        *args: Any,
        approval_credential: ApprovalAssertion | bytes | None = None,
        **kwargs: Any,
    ) -> Any:
        with self:
            return self._owner.retry(protected_callable, *args, approval_credential=approval_credential, **kwargs)

    def protected(
        self,
        capability: str | None = None,
        *,
        tool: str | None = None,
        action: str | None = None,
        resource: ResourceSpec = NO_RESOURCE,
        resource_param: str | None = None,
    ) -> Callable[[F], F]:
        base_decorator = self._owner.protected(
            capability,
            tool=tool,
            action=action,
            resource=resource,
            resource_param=resource_param,
        )
        view = self

        def _scoped_decorator(function: F) -> F:
            guarded = base_decorator(function)
            if inspect.iscoroutinefunction(guarded):

                @wraps(guarded)
                async def _async_scoped(*args: Any, **kwargs: Any) -> Any:
                    async with view:
                        return await guarded(*args, **kwargs)

                if hasattr(guarded, "__dmint_binding__"):
                    setattr(_async_scoped, "__dmint_binding__", getattr(guarded, "__dmint_binding__"))
                return _async_scoped  # type: ignore[return-value]

            @wraps(guarded)
            def _sync_scoped(*args: Any, **kwargs: Any) -> Any:
                with view:
                    return guarded(*args, **kwargs)

            if hasattr(guarded, "__dmint_binding__"):
                setattr(_sync_scoped, "__dmint_binding__", getattr(guarded, "__dmint_binding__"))
            return _sync_scoped  # type: ignore[return-value]

        return _scoped_decorator

    protect = protected

    def request_approval(
        self,
        protected_callable: Callable[..., Any],
        *args: Any,
        **kwargs: Any,
    ) -> ApprovalRecord:
        with self:
            return self._owner.request_approval(protected_callable, *args, **kwargs)

    async def wait_for_approval(
        self,
        approval_id: str,
        *,
        timeout: float = 30.0,
        poll_interval: float = 0.25,
    ) -> tuple[ApprovalRecord, ApprovalAssertion]:
        async with self:
            return await self._owner.wait_for_approval(approval_id, timeout=timeout, poll_interval=poll_interval)
