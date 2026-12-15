# Dmint API & Wire-Format Stability Contract

Dmint follows **Semantic Versioning 2.0.0** (`MAJOR.MINOR.PATCH`).

## Stable Public Surfaces (Covered by SemVer)

The following surfaces are considered stable across minor `2.x` releases. Breaking changes require a major version bump (`3.0.0`):

1. **Python SDK (`dmint`)**:
   - `Dmint`, `Dmint.local()`, `Dmint.for_testing()`, `Dmint.bind()`, `BoundDmintView`
   - `Dmint.protect()`, `Dmint.protected()`, `Dmint.authorize()`, `Dmint.execute()`, `Dmint.retry()`, `Dmint.request_approval()`, `Dmint.wait_for_approval()`
   - `Policy`, `Rule`, `Condition`, `Decision`, `ToolRequest`, `TrustedContext`, `lint_policy()`, `policy_digest()`
   - Error hierarchy (`DmintError`, `AuthorizationError`, `ApprovalRequiredError`, `ApprovalBacklogError`, `ApprovalExpiredError`, `ApprovalStoreError`, `PolicyError`, `RequestValidationError`, `CanonicalizationError`) and machine-readable `DMT_*` error codes
   - Web integration helpers (`dmint.web`: `dmint_status_code_for_error`, `dmint_request_scope`, `install_fastapi_exception_handlers`)
   - Storage ABC (`ApprovalStore`, `SQLiteApprovalStore`, `SQLAlchemyApprovalStore`, `InMemoryApprovalStore`)
2. **Cryptographic & Wire Formats**:
   - Approval assertion envelope: `dmint/approval-assertion/v2` (Ed25519 over RFC 8785 JCS)
   - Policy digest domain: `dmint/policy-digest/v1\x00`
   - Audit log hash-chain domain: `dmint/audit-log/v1\x00` and `audit.head.json` anchor
3. **CLI Commands**:
   - `dmint explain`, `dmint lint`, `dmint replay`, `dmint create-policy`, `dmint verify-policy`, `dmint policy-digest`, `dmint pending`, `dmint approve`, `dmint reject`, `dmint doctor`, `dmint logs`

## Beta / Unstable Surfaces

- **Coding-Agent Harness Hooks (`dmint hook`)**: Marked **Beta**. Hook payload formats from upstream coding agents (Claude Code, Cursor, Codex, Windsurf, Cline, OpenCode) evolve independently and may require adapter updates across minor releases.
- **Internal Modules**: Any symbol prefixed with `_` is private and may change without notice.

## Deprecation Policy

Public APIs scheduled for removal are marked with `DeprecationWarning` for at least one minor release before removal in the next major version.
