"""Framework-agnostic ASGI / FastAPI / Starlette integration helpers for Dmint.

Zero hard dependency on FastAPI or Starlette at import time: HTTP response
classes are imported lazily inside the installer functions.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
import inspect
from typing import Any, AsyncIterator

from .core.enforcement import BoundDmintView, Dmint
from .core.errors import (
    ApprovalBacklogError,
    ApprovalRequiredError,
    ApprovalStoreError,
    AuthorizationError,
    CanonicalizationError,
    RequestValidationError,
)


async def _resolve_maybe_awaitable(fn: Callable[[Any], Any], request: Any) -> Any:
    result = fn(request)
    if inspect.isawaitable(result):
        return await result
    return result


def dmint_status_code_for_error(
    exc: BaseException,
    *,
    poll_url_prefix: str = "/_dmint/approvals",
) -> tuple[int, dict[str, Any], dict[str, str]]:
    """Map a Dmint exception to (http_status, json_body, response_headers)."""
    if isinstance(exc, ApprovalRequiredError):
        return 409, exc.to_http_envelope(poll_url_prefix=poll_url_prefix), {}
    if isinstance(exc, ApprovalBacklogError):
        return 429, {"code": exc.code, "error": str(exc)}, {"Retry-After": "10"}
    if isinstance(exc, (CanonicalizationError, RequestValidationError)):
        return 422, {"code": exc.code, "error": str(exc)}, {}
    if isinstance(exc, ApprovalStoreError):
        return 503, {"code": exc.code, "error": str(exc)}, {"Retry-After": "5"}
    if isinstance(exc, AuthorizationError):
        status = 401 if exc.code == "DMT_UNAUTHENTICATED" else 403
        return status, exc.to_http_envelope(), {}
    return 500, {"code": "DMT_INTERNAL_ERROR", "error": "internal authorization error"}, {}


@asynccontextmanager
async def dmint_request_scope(
    dmint_engine: Dmint,
    request: Any,
    *,
    principal_resolver: Callable[[Any], str | None | Awaitable[str | None]],
    context_resolver: Callable[[Any], Mapping[str, Any] | None | Awaitable[Mapping[str, Any] | None]] | None = None,
) -> AsyncIterator[BoundDmintView]:
    """Bind an authenticated principal and server-derived context for one HTTP request.

    Fails closed with ``AuthorizationError(code="DMT_UNAUTHENTICATED")`` whenever
    ``principal_resolver`` returns ``None`` or an empty string. Never reads raw
    unverified client headers on its own.
    """
    raw_principal = await _resolve_maybe_awaitable(principal_resolver, request)
    if not isinstance(raw_principal, str) or not raw_principal.strip():
        raise AuthorizationError("missing authenticated principal", code="DMT_UNAUTHENTICATED")
    principal = raw_principal.strip()

    extra_context: Mapping[str, Any] | None = None
    if context_resolver is not None:
        resolved_ctx = await _resolve_maybe_awaitable(context_resolver, request)
        if resolved_ctx is not None:
            extra_context = resolved_ctx

    scoped = dmint_engine.bind(principal=principal, context=extra_context)
    async with scoped:
        yield scoped


def install_fastapi_exception_handlers(
    app: Any,
    *,
    dmint_engine: Dmint | None = None,
    principal_resolver: Callable[[Any], str | None | Awaitable[str | None]] | None = None,
    poll_url_prefix: str = "/_dmint/approvals",
) -> None:
    """Register Dmint HTTP exception handlers (and optional auth-scoped poll endpoint) on FastAPI/Starlette."""
    from starlette.responses import JSONResponse

    async def _dmint_exception_handler(_request: Any, exc: Exception) -> Any:
        status_code, payload, headers = dmint_status_code_for_error(exc, poll_url_prefix=poll_url_prefix)
        return JSONResponse(status_code=status_code, content=payload, headers=headers)

    for exc_cls in (
        ApprovalRequiredError,
        ApprovalBacklogError,
        CanonicalizationError,
        RequestValidationError,
        ApprovalStoreError,
        AuthorizationError,
    ):
        app.add_exception_handler(exc_cls, _dmint_exception_handler)

    if dmint_engine is not None:
        if principal_resolver is None:
            raise ValueError(
                "install_fastapi_exception_handlers requires principal_resolver when mounting the approval poll route"
            )
        store = dmint_engine._approval_store
        if store is None:
            raise ValueError("dmint_engine has no approval_store configured for polling")

        prefix = poll_url_prefix.rstrip("/")

        async def _poll_approval(request: Any) -> Any:
            raw_principal = await _resolve_maybe_awaitable(principal_resolver, request)
            if not isinstance(raw_principal, str) or not raw_principal.strip():
                return JSONResponse(
                    status_code=401,
                    content={"code": "DMT_UNAUTHENTICATED", "error": "missing authenticated principal"},
                )
            caller_principal = raw_principal.strip()
            approval_id = str(request.path_params.get("approval_id", "")).strip()
            record = await asyncio.to_thread(store.get, approval_id)
            if record is None or record.request.agent_id != caller_principal:
                return JSONResponse(
                    status_code=404,
                    content={"code": "DMT_APPROVAL_NOT_FOUND", "error": "approval not found"},
                )
            return JSONResponse(
                status_code=200,
                content={
                    "approval_id": record.approval_id,
                    "request_id": record.request_id,
                    "state": record.state.value,
                    "expires_at": record.expires_at.isoformat(),
                    "capability_id": record.capability_id,
                },
            )

        app.add_route(f"{prefix}/{{approval_id}}", _poll_approval, methods=["GET"])


__all__ = [
    "dmint_request_scope",
    "dmint_status_code_for_error",
    "install_fastapi_exception_handlers",
]
