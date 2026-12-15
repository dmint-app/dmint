"""Tests for Step 9: HTTP 409 envelope, async wait_for_approval, FastAPI web helpers, and pending --prune."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from dmint import (
    ApprovalBacklogError,
    ApprovalExpiredError,
    ApprovalRequiredError,
    ApprovalStoreError,
    AuthorizationError,
    Dmint,
    LocalApprovalAuthority,
    Policy,
    PolicyProvenance,
    RequestValidationError,
    Rule,
    TrustedContext,
    policy_digest,
)
from dmint.core.storage.sqlite import SQLiteApprovalStore
from dmint.core.verification import ApprovalVerifier, DEFAULT_APPROVAL_AUDIENCE
from dmint.web import dmint_request_scope, dmint_status_code_for_error, install_fastapi_exception_handlers


def _make_engine(tmp_path: Path, policy: Policy, *, ttl_seconds: int = 600):
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    clock_box = [datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)]
    store = SQLiteApprovalStore(
        tmp_path / "approvals.sqlite3",
        deployment_epoch="test-epoch",
        clock=lambda: clock_box[0],
    )
    prov = PolicyProvenance("v1", policy_digest(policy), clock_box[0])
    store.set_authoritative_policy(policy, prov)
    authority = LocalApprovalAuthority(
        issuer_id="test-issuer",
        audience=DEFAULT_APPROVAL_AUDIENCE,
        private_key=priv,
        clock=lambda: clock_box[0],
    )
    verifier = ApprovalVerifier(
        trusted_issuers={"test-issuer": pub},
        audience=DEFAULT_APPROVAL_AUDIENCE,
        clock=lambda: clock_box[0],
    )
    engine = Dmint(
        policy=policy,
        agent_id="system",
        context=TrustedContext({"env": "prod"}),
        approval_store=store,
        approval_verifier=verifier,
        policy_provenance=prov,
        approval_ttl=timedelta(seconds=ttl_seconds),
        clock=lambda: clock_box[0],
    )
    return engine, store, authority, clock_box


def test_http_409_envelope_and_status_mapping() -> None:
    err = ApprovalRequiredError(
        "approval needed",
        request_id="req_1",
        approval_id="apr_123",
        request_fingerprint="abcdef",
        expires_at="2026-12-15T12:10:00+00:00",
    )
    status, body, headers = dmint_status_code_for_error(err)
    assert status == 409
    assert headers == {}
    assert body["code"] == "DMT_APPROVAL_REQUIRED"
    assert body["approval_id"] == "apr_123"
    assert body["request_fingerprint"] == "sha256:abcdef"
    assert body["poll_url"] == "/_dmint/approvals/apr_123"
    assert body["expires_at"] == "2026-12-15T12:10:00+00:00"

    assert dmint_status_code_for_error(ApprovalBacklogError("busy"))[0] == 429
    assert dmint_status_code_for_error(RequestValidationError("bad"))[0] == 422
    assert dmint_status_code_for_error(ApprovalStoreError("down"))[0] == 503
    assert dmint_status_code_for_error(AuthorizationError("denied"))[0] == 403
    assert dmint_status_code_for_error(AuthorizationError("no auth", code="DMT_UNAUTHENTICATED"))[0] == 401


def test_request_approval_and_async_wait_for_approval(tmp_path: Path) -> None:
    policy = Policy([Rule.approval_required("db", "drop")])
    engine, store, authority, _ = _make_engine(tmp_path, policy)

    @engine.protect("db.drop")
    def drop_table(name: str) -> str:
        return f"dropped:{name}"

    async def _run() -> str:
        alice = engine.bind(principal="alice", context={"tenant": "acme"})
        rec = alice.request_approval(drop_table, "temp_logs")
        assert rec.approval_id

        async def _approve_soon() -> None:
            await asyncio.sleep(0.05)
            store.approve_pending(rec.approval_id, authority=authority, approved_by="sec-admin")

        approver_task = asyncio.create_task(_approve_soon())
        approved_rec, assertion = await alice.wait_for_approval(rec.approval_id, timeout=2.0, poll_interval=0.02)
        await approver_task
        assert approved_rec.approval_id == rec.approval_id
        return alice.retry(drop_table, "temp_logs", approval_credential=assertion)

    try:
        assert asyncio.run(_run()) == "dropped:temp_logs"
    finally:
        store.close()


def test_wait_for_approval_times_out_with_expired_error(tmp_path: Path) -> None:
    policy = Policy([Rule.approval_required("db", "drop")])
    engine, store, _, _ = _make_engine(tmp_path, policy)

    @engine.protect("db.drop")
    def drop_table(name: str) -> str:
        return name

    try:
        rec = engine.request_approval(drop_table, "t1")
        with pytest.raises(ApprovalExpiredError, match="timed out"):
            asyncio.run(engine.wait_for_approval(rec.approval_id, timeout=0.05, poll_interval=0.01))
    finally:
        store.close()


def test_dmint_request_scope_fails_closed_without_authenticated_principal(tmp_path: Path) -> None:
    policy = Policy([Rule.allow("db", "read")])
    engine, store, _authority, _ = _make_engine(tmp_path, policy)

    async def _run() -> None:
        fake_req = SimpleNamespace(state=SimpleNamespace(user=None))
        with pytest.raises(AuthorizationError) as exc_info:
            async with dmint_request_scope(engine, fake_req, principal_resolver=lambda r: r.state.user):
                pass
        assert exc_info.value.code == "DMT_UNAUTHENTICATED"

    try:
        asyncio.run(_run())
    finally:
        store.close()


def test_fastapi_handlers_and_authenticated_poll_route(tmp_path: Path) -> None:
    from fastapi import FastAPI, Request
    from starlette.testclient import TestClient

    policy = Policy([Rule.approval_required("billing", "refund")])
    engine, store, _authority, _ = _make_engine(tmp_path, policy)

    @engine.protect("billing.refund")
    def refund(order_id: str) -> str:
        return f"refunded:{order_id}"

    app = FastAPI()

    def _auth_principal(request: Request) -> str | None:
        # Simulate verified auth middleware attaching user to request.state
        return getattr(request.state, "verified_user", None)

    @app.middleware("http")
    async def _fake_auth_middleware(request: Request, call_next):
        token = request.headers.get("Authorization", "")
        if token == "Bearer alice-jwt":
            request.state.verified_user = "alice"
        elif token == "Bearer bob-jwt":
            request.state.verified_user = "bob"
        else:
            request.state.verified_user = None
        return await call_next(request)

    install_fastapi_exception_handlers(app, dmint_engine=engine, principal_resolver=_auth_principal)

    async def do_refund(request):
        order_id = request.path_params["order_id"]
        from starlette.responses import JSONResponse

        async with dmint_request_scope(engine, request, principal_resolver=_auth_principal):
            return JSONResponse({"result": refund(order_id)})

    app.add_route("/refund/{order_id}", do_refund, methods=["POST"])

    try:
        client = TestClient(app)
        # Unauthenticated fails closed with 401
        r_unauth = client.post("/refund/ord_1")
        assert r_unauth.status_code == 401

        # Alice triggers 409 envelope with poll_url and expires_at
        r_409 = client.post("/refund/ord_1", headers={"Authorization": "Bearer alice-jwt"})
        assert r_409.status_code == 409
        body = r_409.json()
        assert body["code"] == "DMT_APPROVAL_REQUIRED"
        assert body["poll_url"].startswith("/_dmint/approvals/")
        assert body["expires_at"] is not None

        # Alice can poll her own approval
        r_poll_alice = client.get(body["poll_url"], headers={"Authorization": "Bearer alice-jwt"})
        assert r_poll_alice.status_code == 200
        assert r_poll_alice.json()["state"] == "PENDING"

        # Bob CANNOT enumerate or poll Alice's approval (returns 404)
        r_poll_bob = client.get(body["poll_url"], headers={"Authorization": "Bearer bob-jwt"})
        assert r_poll_bob.status_code == 404
    finally:
        store.close()
