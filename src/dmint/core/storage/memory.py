"""Zero-disk, thread-safe in-memory ApprovalStore for fast unit tests and CI."""

from __future__ import annotations

from collections.abc import Callable, Collection
from datetime import datetime, timezone
import os
import threading
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..approvals import ApprovalRecord, ApprovalState, PolicyProvenance
    from ..authority import ApprovalAssertion, ApprovalVerifier, LocalApprovalAuthority
    from ..models import ToolRequest
    from ..policy import Policy
from .base import ApprovalStore
from .sqlite import SQLiteApprovalStore


class InMemoryApprovalStore(ApprovalStore):
    """Thread-safe, zero-disk approval store backed by an ephemeral in-memory SQLite store."""

    def __init__(
        self,
        *,
        deployment_epoch: str = "test",
        clock: Callable[[], datetime] | None = None,
        integrity_key: bytes | None = None,
        max_pending_per_principal: int = 100,
        redact_keys: Collection[str] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._inner = SQLiteApprovalStore(
            ":memory:",
            deployment_epoch=deployment_epoch,
            integrity_key=integrity_key or os.urandom(32),
            max_pending_per_principal=max_pending_per_principal,
            clock=self._clock,
            redact_keys=redact_keys,
        )

    def close(self) -> None:
        with self._lock:
            self._inner.close()

    def set_authoritative_policy(self, policy: Policy, provenance: PolicyProvenance) -> None:
        with self._lock:
            self._inner.set_authoritative_policy(policy, provenance)

    def get_authoritative_policy(self) -> tuple[Policy, PolicyProvenance] | None:
        with self._lock:
            return self._inner.get_authoritative_policy()

    def cleanup_expired(self, *, now: datetime | None = None) -> int:
        with self._lock:
            return self._inner.cleanup_expired(now=now)

    def save_pending(self, record: ApprovalRecord) -> ApprovalRecord:
        with self._lock:
            return self._inner.save_pending(record)

    def save_approved(self, record: ApprovalRecord) -> None:
        with self._lock:
            self._inner.save_approved(record)

    def get_pending(self, approval_id: str) -> ApprovalRecord | None:
        with self._lock:
            return self._inner.get_pending(approval_id)

    def get_approved(self, approval_id: str) -> ApprovalRecord | None:
        with self._lock:
            return self._inner.get_approved(approval_id)

    def get_approved_assertion_for_request(
        self,
        *,
        request_fingerprint: str,
        principal_id: str,
        integration_id: str,
    ) -> tuple[ApprovalRecord, ApprovalAssertion] | None:
        with self._lock:
            return self._inner.get_approved_assertion_for_request(
                request_fingerprint=request_fingerprint,
                principal_id=principal_id,
                integration_id=integration_id,
            )

    def get(self, approval_id: str) -> ApprovalRecord | None:
        with self._lock:
            return self._inner.get(approval_id)

    def find_by_fingerprint(
        self,
        *,
        request_fingerprint: str,
        principal_id: str,
        integration_id: str,
    ) -> ApprovalRecord | None:
        with self._lock:
            return self._inner.find_by_fingerprint(
                request_fingerprint=request_fingerprint,
                principal_id=principal_id,
                integration_id=integration_id,
            )

    def require_pending(self, approval_id: str) -> ApprovalRecord:
        with self._lock:
            return self._inner.require_pending(approval_id)

    def invalidate_approved(
        self,
        record: ApprovalRecord,
        *,
        reason: str,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        with self._lock:
            return self._inner.invalidate_approved(record, reason=reason, now=now)

    def consume_approved(
        self,
        *,
        approval_id: str,
        credential: ApprovalAssertion | bytes,
        expected_request: ToolRequest,
        verifier: ApprovalVerifier,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        with self._lock:
            return self._inner.consume_approved(
                approval_id=approval_id,
                credential=credential,
                expected_request=expected_request,
                verifier=verifier,
                now=now,
            )

    def list_pending(self, *, limit: int = 100) -> list[ApprovalRecord]:
        with self._lock:
            return self._inner.list_pending(limit=limit)

    def list_records(
        self,
        *,
        states: set[ApprovalState] | None = None,
        limit: int = 100,
    ) -> list[ApprovalRecord]:
        with self._lock:
            return self._inner.list_records(states=states, limit=limit)

    def approve_pending(
        self,
        approval_id: str,
        *,
        authority: LocalApprovalAuthority,
        approved_by: str,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        with self._lock:
            return self._inner.approve_pending(
                approval_id,
                authority=authority,
                approved_by=approved_by,
                reason=reason,
                now=now,
            )

    def reject_pending(
        self,
        approval_id: str,
        *,
        authority: LocalApprovalAuthority,
        rejected_by: str,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        with self._lock:
            return self._inner.reject_pending(
                approval_id,
                authority=authority,
                rejected_by=rejected_by,
                reason=reason,
                now=now,
            )


__all__ = ["InMemoryApprovalStore"]
