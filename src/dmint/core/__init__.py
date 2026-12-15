from typing import TYPE_CHECKING, Any

from dmint.version import __version__

if TYPE_CHECKING:
    from .authority import LocalApprovalAuthority
    from .storage.sql import SQLAlchemyApprovalStore
    from .keys import (
        load_private_key,
        load_private_key_from_file,
        write_private_key_atomic,
    )


from .approvals import (
    APPROVAL_RECORD_SCHEMA_VERSION,
    CANONICALIZATION_PROFILE,
    REQUEST_BINDING_VERSION,
    ApprovalAuthority,
    ApprovalAuthorityKind,
    ApprovalRecord,
    ApprovalState,
    PolicyProvenance,
    new_approval_id,
    new_request_id,
    parse_approval_state,
)
from .verification import (
    ApprovalAssertion,
    ApprovalVerifier,
    VerifiedApproval,
    public_key_from_hex,
    public_key_from_pem,
    public_key_hex,
    public_key_pem,
)
from .canonicalize import (
    MAX_CANONICAL_BYTES,
    MAX_CANONICAL_DEPTH,
    MAX_SAFE_INTEGER,
    canonicalize,
    canonicalize_bytes,
    canonicalize_request,
)
from .enforcement import AuthorizedRequest, BoundDmintView, Dmint, InvocationSnapshot
from .redaction import redact_database_url
from .audit import (
    AuditLogger,
    AuditVerificationResult,
    parse_log_level,
    read_audit_entries,
    summarize_audit_entries,
    verify_audit_chain,
)
from .errors import (
    ApprovalAlgorithmUnsupportedError,
    ApprovalAudienceInvalidError,
    ApprovalBacklogError,
    ApprovalConcurrentConsumeError,
    ApprovalCredentialInvalidError,
    ApprovalConsumedError,
    ApprovalDeploymentInvalidError,
    ApprovalError,
    ApprovalExpiredError,
    ApprovalIntegrationMismatchError,
    ApprovalInvalidError,
    ApprovalIssuerInvalidError,
    ApprovalMalformedError,
    ApprovalNotFoundError,
    ApprovalNotApprovedError,
    ApprovalPolicyInvalidError,
    ApprovalPrincipalMismatchError,
    ApprovalRequestMismatchError,
    ApprovalRequiredError,
    ApprovalSignatureInvalidError,
    ApprovalStoreConfigurationError,
    ApprovalStoreError,
    ApprovalVersionUnsupportedError,
    AuthorizationError,
    CanonicalizationError,
    CorruptApprovalRecordError,
    DeprecatedStorageFormatError,
    DmintError,
    ExecutionError,
    IllegalApprovalTransitionError,
    KeyExistsError,
    KeyLoadError,
    KeyPermissionError,
    MalformedApprovalError,
    PolicyError,
    RequestValidationError,
    UnknownApprovalStateError,
    UnknownApprovalVersionError,
)
from .hashing import request_fingerprint
from .models import (
    ANY_RESOURCE,
    NO_RESOURCE,
    AnyResource,
    Decision,
    NoResource,
    ToolRequest,
    TrustedContext,
)
from .policy import lint_policy, Condition, ConditionOperator, Policy, Rule, compute_tool_schema_hash, policy_digest
from .resources import (
    ResourceKind,
    ResourceMatchingError,
    compile_path_pattern,
    match_resource,
    normalize_path,
    normalize_url,
)
from .constraints import evaluate_constraints, validate_constraints_schema
from .request_binding import (
    canonical_request_binding,
    request_binding_envelope,
    request_binding_fingerprint,
)
from .storage import (
    ApprovalStore,
    InMemoryApprovalStore,
    SQLiteApprovalStore,
    ThreadSafeApprovalStore,
    create_approval_store,
)
from .versions import APPROVAL_CREDENTIAL_VERSION, APPROVAL_SIGNATURE_ALGORITHM
from .webhooks import (
    WebhookConfig,
    WebhookNotifier,
    build_discord_payload,
    build_slack_payload,
    build_teams_payload,
    build_denial_payload,
    dispatch_approval_webhook,
    dispatch_denial_webhook,
)

__all__ = [
    "__version__",
    "AuthorizationError",
    "AuthorizedRequest",
    "ANY_RESOURCE",
    "APPROVAL_RECORD_SCHEMA_VERSION",
    "ApprovalAuthority",
    "ApprovalAuthorityKind",
    "APPROVAL_CREDENTIAL_VERSION",
    "ApprovalAlgorithmUnsupportedError",
    "ApprovalAudienceInvalidError",
    "ApprovalBacklogError",
    "ApprovalConcurrentConsumeError",
    "ApprovalCredentialInvalidError",
    "ApprovalConsumedError",
    "ApprovalDeploymentInvalidError",
    "ApprovalAssertion",
    "ApprovalError",
    "ApprovalExpiredError",
    "ApprovalIntegrationMismatchError",
    "ApprovalInvalidError",
    "ApprovalIssuerInvalidError",
    "ApprovalMalformedError",
    "ApprovalNotFoundError",
    "ApprovalNotApprovedError",
    "ApprovalPolicyInvalidError",
    "ApprovalPrincipalMismatchError",
    "ApprovalRecord",
    "ApprovalSignatureInvalidError",
    "ApprovalState",
    "ApprovalRequestMismatchError",
    "ApprovalRequiredError",
    "APPROVAL_SIGNATURE_ALGORITHM",
    "ApprovalVerifier",
    "ApprovalVersionUnsupportedError",
    "CANONICALIZATION_PROFILE",
    "CanonicalizationError",
    "Condition",
    "ConditionOperator",
    "CorruptApprovalRecordError",
    "DeprecatedStorageFormatError",
    "Decision",
    "BoundDmintView",
    "Dmint",
    "DmintError",
    "ExecutionError",
    "IllegalApprovalTransitionError",
    "InvocationSnapshot",
    "MAX_CANONICAL_BYTES",
    "MAX_CANONICAL_DEPTH",
    "MAX_SAFE_INTEGER",
    "MalformedApprovalError",
    "LocalApprovalAuthority",
    "NO_RESOURCE",
    "NoResource",
    "AnyResource",
    "Policy",
    "PolicyProvenance",
    "PolicyError",
    "lint_policy",
    "policy_digest",
    "REQUEST_BINDING_VERSION",
    "RequestValidationError",
    "ResourceKind",
    "ResourceMatchingError",
    "compile_path_pattern",
    "match_resource",
    "normalize_path",
    "normalize_url",
    "Rule",
    "ApprovalStore",
    "ApprovalStoreConfigurationError",
    "SQLAlchemyApprovalStore",
    "InMemoryApprovalStore",
    "SQLiteApprovalStore",
    "ThreadSafeApprovalStore",
    "create_approval_store",
    "ApprovalStoreError",
    "ToolRequest",
    "TrustedContext",
    "UnknownApprovalStateError",
    "UnknownApprovalVersionError",
    "VerifiedApproval",
    "canonicalize",
    "canonicalize_bytes",
    "canonicalize_request",
    "redact_database_url",
    "AuditLogger",
    "AuditVerificationResult",
    "parse_log_level",
    "read_audit_entries",
    "summarize_audit_entries",
    "verify_audit_chain",
    "canonical_request_binding",
    "request_fingerprint",
    "request_binding_envelope",
    "request_binding_fingerprint",
    "new_approval_id",
    "new_request_id",
    "parse_approval_state",
    "WebhookConfig",
    "WebhookNotifier",
    "build_slack_payload",
    "build_discord_payload",
    "build_teams_payload",
    "build_denial_payload",
    "dispatch_approval_webhook",
    "dispatch_denial_webhook",
    # Key management
    "KeyExistsError",
    "KeyLoadError",
    "KeyPermissionError",
    "load_private_key",
    "load_private_key_from_file",
    "public_key_from_hex",
    "public_key_from_pem",
    "public_key_hex",
    "public_key_pem",
    "write_private_key_atomic",
    "evaluate_constraints",
    "validate_constraints_schema",
]


def __getattr__(name: str) -> Any:
    if name == "SQLAlchemyApprovalStore":
        from .storage.sql import SQLAlchemyApprovalStore

        return SQLAlchemyApprovalStore
    if name == "LocalApprovalAuthority":
        from .authority import LocalApprovalAuthority

        return LocalApprovalAuthority
    if name in ("load_private_key", "load_private_key_from_file", "write_private_key_atomic"):
        from .keys import (
            load_private_key,
            load_private_key_from_file,
            write_private_key_atomic,
        )

        return {
            "load_private_key": load_private_key,
            "load_private_key_from_file": load_private_key_from_file,
            "write_private_key_atomic": write_private_key_atomic,
        }[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
