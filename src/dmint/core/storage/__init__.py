"""Approval persistence interfaces and store implementations."""

from typing import TYPE_CHECKING, Any

from .base import ApprovalStore
from .memory import InMemoryApprovalStore
from .factory import create_approval_store, resolve_database_url
from .sqlite import SQLiteApprovalStore
from .thread_safe import ThreadSafeApprovalStore

if TYPE_CHECKING:
    from .sql import SQLAlchemyApprovalStore

__all__ = [
    "ApprovalStore",
    "InMemoryApprovalStore",
    "SQLAlchemyApprovalStore",
    "SQLiteApprovalStore",
    "ThreadSafeApprovalStore",
    "create_approval_store",
    "resolve_database_url",
]


def __getattr__(name: str) -> Any:
    if name == "SQLAlchemyApprovalStore":
        from .sql import SQLAlchemyApprovalStore

        return SQLAlchemyApprovalStore
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
