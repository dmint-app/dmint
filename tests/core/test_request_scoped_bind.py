"""Tests for Step 8: O(1) request-scoped Dmint.bind(principal, context) view."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from dmint import (
    ApprovalRequiredError,
    AuthorizationError,
    BoundDmintView,
    Condition,
    Dmint,
    Policy,
    Rule,
    TrustedContext,
)
from dmint import ApprovalCredentialInvalidError, LocalApprovalAuthority, PolicyProvenance, policy_digest
from dmint.core.storage.sqlite import SQLiteApprovalStore
from dmint.core.verification import ApprovalVerifier, DEFAULT_APPROVAL_AUDIENCE


def _make_engine(tmp_path: Path, policy: Policy, *, base_context: dict[str, str] | None = None):
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
    store = SQLiteApprovalStore(tmp_path / "approvals.sqlite3", deployment_epoch="test-epoch", clock=lambda: now)
    prov = PolicyProvenance("v1", policy_digest(policy), now)
    store.set_authoritative_policy(policy, prov)
    authority = LocalApprovalAuthority(
        issuer_id="test-issuer", audience=DEFAULT_APPROVAL_AUDIENCE, private_key=priv, clock=lambda: now
    )
    verifier = ApprovalVerifier(
        trusted_issuers={"test-issuer": pub}, audience=DEFAULT_APPROVAL_AUDIENCE, clock=lambda: now
    )
    engine = Dmint(
        policy=policy,
        agent_id="system-default",
        context=TrustedContext(base_context or {"env": "prod"}),
        approval_store=store,
        approval_verifier=verifier,
        policy_provenance=prov,
        approval_ttl=timedelta(minutes=10),
        clock=lambda: now,
    )
    return engine, store, authority


def test_bind_prevents_base_context_override(tmp_path: Path) -> None:
    policy = Policy([Rule.allow("db", "read")])
    engine, store, _ = _make_engine(tmp_path, policy, base_context={"env": "prod"})
    try:
        # Adding new keys or repeating identical base value is allowed
        scoped = engine.bind(principal="user-alice", context={"env": "prod", "tenant": "acme"})
        assert isinstance(scoped, BoundDmintView)
        assert scoped.principal == "user-alice"
        assert scoped.context.values == {"env": "prod", "tenant": "acme"}

        # Overriding an immutable base context key MUST raise AuthorizationError
        with pytest.raises(AuthorizationError, match="cannot override immutable base context key"):
            engine.bind(principal="user-alice", context={"env": "dev"})
    finally:
        store.close()


def test_bind_concurrent_async_requests_isolate_principal_and_context(tmp_path: Path) -> None:
    policy = Policy(
        [
            Rule.allow("billing", "charge", agent_id="alice", conditions=(Condition("tenant", "equals", "acme"),)),
        ]
    )
    engine, store, _ = _make_engine(tmp_path, policy, base_context={"env": "prod"})

    @engine.protect("billing.charge")
    async def charge(amount: int) -> str:
        await asyncio.sleep(0.01)
        return f"charged:{amount}"

    async def _run() -> tuple[str, str]:
        async def alice_call() -> str:
            async with engine.bind(principal="alice", context={"tenant": "acme"}):
                return await charge(100)

        async def bob_call() -> str:
            async with engine.bind(principal="bob", context={"tenant": "acme"}):
                try:
                    await charge(100)
                    return "unexpected-allow"
                except AuthorizationError:
                    return "denied"

        return await asyncio.gather(alice_call(), bob_call())

    try:
        alice_res, bob_res = asyncio.run(_run())
        assert alice_res == "charged:100"
        assert bob_res == "denied"
    finally:
        store.close()


def test_tool_kwargs_cannot_override_bound_principal(tmp_path: Path) -> None:
    policy = Policy([Rule.allow("admin", "run", agent_id="alice")])
    engine, store, _ = _make_engine(tmp_path, policy)

    @engine.protect("admin.run")
    def run_task(principal: str, agent_id: str) -> str:
        return f"{principal}:{agent_id}"

    try:
        # Even if attacker passes principal="alice" / agent_id="alice" as tool kwargs,
        # the bound principal ("bob") is enforced and denied.
        with engine.bind(principal="bob"):
            with pytest.raises(AuthorizationError):
                run_task(principal="alice", agent_id="alice")

        # Bound as alice succeeds
        with engine.bind(principal="alice"):
            assert run_task(principal="bob", agent_id="bob") == "bob:bob"
    finally:
        store.close()


def test_scoped_retry_isolates_approvals_by_principal(tmp_path: Path) -> None:
    policy = Policy([Rule.approval_required("db", "delete")])
    engine, store, authority = _make_engine(tmp_path, policy)

    @engine.protect("db.delete")
    def delete_row(row_id: str) -> str:
        return f"deleted:{row_id}"

    try:
        alice = engine.bind(principal="alice", context={"tenant": "t1"})
        bob = engine.bind(principal="bob", context={"tenant": "t1"})

        with pytest.raises(ApprovalRequiredError) as exc_info:
            with alice:
                delete_row("42")

        approval_id = exc_info.value.approval_id
        assert approval_id is not None
        record = store.get(approval_id)
        assert record is not None
        assert record.request.agent_id == "alice"

        store.approve_pending(approval_id, authority=authority, approved_by="sec-ops")

        # Bob CANNOT retry using Alice's approval
        with pytest.raises(ApprovalCredentialInvalidError):
            bob.retry(delete_row, "42")

        # Alice CAN retry and succeed
        assert alice.retry(delete_row, "42") == "deleted:42"
    finally:
        store.close()
