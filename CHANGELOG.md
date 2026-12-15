# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.1.0] - 2026-12-15

### Added
- **Request-Scoped Multi-Tenant Identity (`dmint.bind`)**: O(1) `BoundDmintView` context manager (`with dmint.bind(principal=..., context=...):` and `async with`) sharing policy and registrations by reference with immutable base-context conflict protection.
- **Web / ASGI Integration (`dmint.web`)**: Standard HTTP `409` approval envelope (`ApprovalRequiredError.to_http_envelope()`), non-blocking `await dmint.wait_for_approval(...)` (offloading synchronous store calls via `asyncio.to_thread`), auth-derived `dmint_request_scope(...)`, and `install_fastapi_exception_handlers(...)` with per-principal poll authorization.
- **Policy Diagnostics & Authoring**: `dmint explain`, `dmint lint --strict`, `dmint replay <audit.jsonl> -p <policy.json>`, `dmint create-policy --from-openapi <openapi.json>`, `dmint pending --prune`, and ISO-8601 rule expiry (`Rule(..., expires_at=...)` returning `DMT_RULE_EXPIRED`).
- **Testing Ergonomics**: Zero-disk, thread-safe `InMemoryApprovalStore` and `Dmint.for_testing()` with ephemeral Ed25519 keys and `engine.approve_pending(...)`.
- **Governance & Supply Chain**: `STABILITY.md`, `SCOPE.md`, `GOVERNANCE.md`, `MAINTAINERS.md`, `CODE_OF_CONDUCT.md`, `.github/CODEOWNERS`, `.github/dependabot.yml`, PR/issue templates, and key-compromise incident runbook in `SECURITY.md`.

### Security & Hardening
- **Audit Log Chain & Rotation Continuity (`G-01..G-04`)**: Preserved `seq` and `prev_hash` across log rotation, added `.dmint/audit.head.json` head anchor with tail-truncation verification, and rejected `/dev/null`, `NUL`, FIFOs, and non-regular audit log paths.
- **Storage Locks & External Sidecar (`S-01..S-03`)**: Supported `DMINT_RECOVERY_SIDECAR_PATH` and replaced unbounded blocking `flock` waits with bounded `5.0s` `LOCK_EX | LOCK_NB` polling.
- **CI/CD & Release Hardening (`P-01..P-12`, `T-04`)**: Pinned all GitHub Actions to live-fetched 40-char commit SHAs, gated PyPI publish on `v*.*.*` tags/releases with `CHANGELOG.md` verification, reproducible `SOURCE_DATE_EPOCH` builds, `SHA256SUMS.txt`, and PEP 740 build attestations; added `--cov-fail-under=80`, `pip-audit`, sdist install verification, and PR mutation checks.

## [2.0.10] - 2026-12-01

### Coding-Agent Hook Hardening & Config Integrity
- **Fail-Closed Path Extraction (`H-01`)**:
  - Path-bearing filesystem calls (`read_file`, `write_file`, `delete_file`, `create_directory`) now return `NO_RESOURCE` instead of `"*"` when no path argument can be extracted, and `evaluate_hook_request()` denies them with `DMT_ARG_EXTRACTION_EMPTY` before policy evaluation. An unrecognized argument key can no longer match a wildcard ALLOW rule. `DMINT_HOOK_PATH_KEYS` declares additional path parameter names.
- **Malformed Envelope Denial (`H-02`, `T-03`)**:
  - Unknown or garbage hook envelopes across all six harnesses now return a structured `DENY` with `DMT_HOOK_PAYLOAD_INVALID` instead of falling through to a generic failure.
- **Hook Install Integrity (`H-03`, `K-01`)**:
  - Installing hooks over a pre-existing harness config creates a `.bak` backup, and `.dmint/hooks_manifest.json` records the SHA-256 digest and enforcement marker of every installed hook file. `dmint hook status` reports and `dmint doctor` fails when a hook config is missing, overwritten, or stripped of its Dmint marker.
- **Shadow Mode & Demo UX (`H-04`–`H-06`)**:
  - Shadow mode prints `[DMINT SHADOW MODE - NOT BLOCKING]` to stderr, `learn_policy_from_audit_logs()` never promotes a `shadow_would_block` event into an ALLOW rule, and `dmint demo` accepts `--harness <name>` for every supported harness protocol.

## [2.0.9] - 2026-11-30

### MCP SSRF, Pinned TLS & Webhook Authenticity
- **Injectable Pinned Openers (`M-01`, `M-03`)**:
  - `Policy.from_url()` and `_post_json()` accept an optional `opener`, and both now share `_build_pinned_opener()`, which disables proxies and redirects while pinning TCP connections to the DNS-validated address. Pinned HTTPS connections still pass the original hostname as SNI and verify the certificate against it.
- **SSRF Edge-Encoding Vectors (`M-02`)**:
  - `is_private_or_metadata_ip()` now inspects Teredo (`2001::/32`) and 6to4 (`2002::/16`) embedded IPv4 endpoints. Added an explicit vector table covering decimal, octal, hex, dword, and short IPv4, IPv4-mapped IPv6, IPv6 ULA/link-local, and cloud metadata hostnames.
- **Stdio Command Validation (`M-04`)**:
  - `mcp_protection.json` stdio commands and arguments reject NUL and newline characters. When `DMINT_MCP_ALLOWED_COMMANDS` is set, the executable basename must appear in the comma-separated allowlist.
- **Webhook HMAC Signing & Replay Window (`M-05`–`M-08`)**:
  - Slack, Discord, and Teams approval payloads now display the first 16 characters of the exact request fingerprint so approvers can cross-check the digest.
  - Webhook delivery supports `DMINT_WEBHOOK_SECRET` / `DMINT_WEBHOOK_SECRET_FILE`; signed deliveries include `X-Dmint-Timestamp` and `X-Dmint-Signature-256` over `"<timestamp>." + raw_body`. Added `verify_webhook_signature()` using `hmac.compare_digest` with a default 300-second replay window.

## [2.0.8] - 2026-11-27

### Approvals, Store ABC, Key Separation & Secret Loading
- **Store-Level Fingerprint Lookup (`A-01`, `DMT_APPROVAL_BACKLOG`)**:
  - Added `find_by_fingerprint()` to the `ApprovalStore` ABC and implemented it in the SQLite, SQLAlchemy, and thread-safe stores. `Dmint.retry()` no longer reaches into the SQLite-only `_connection` internals, so consumed-approval detection works on every backend and remains scoped to the deployment epoch.
  - Added `ApprovalBacklogError` (`DMT_APPROVAL_BACKLOG`), raised when `max_pending_per_principal` is exceeded after expired approvals have been cleaned up.
- **Approval Defaults & Key Separation (`A-02`–`A-07`)**:
  - `Dmint(approval_store=...)` now defaults `approval_ttl` to 10 minutes. Passing `None` positionally to `Dmint.retry()` emits a `DeprecationWarning` in favor of `approval_credential=...`.
  - `Dmint.local()` trusts `DMINT_TRUSTED_PUBLIC_KEY_HEX` and `.dmint/trusted_issuer.json` before generating a signing key, so a 3-Zone enforcement host never recreates a private key that an operator removed. Auto-generated keys now also write `.dmint/trusted_issuer.json`.
  - `DMINT_TRUSTED_PUBLIC_KEY_HEX` accepts comma-separated keys and `trusted_issuer.json` accepts a `keys` array; `ApprovalVerifier` tries every trusted key for an issuer, enabling zero-downtime key rotation.
  - Policy provenance version IDs now include the deployment epoch and a policy digest prefix on reload, and `Dmint.local()` warns when the state directory cannot be restricted to `0700`.
- **Policy File & Secret Hardening (`K-02`–`K-04`)**:
  - `Policy.from_file()` rejects non-regular files, enforces a 10 MiB default size cap, and rejects symlinks via `allow_symlinks=False` or `DMINT_REJECT_POLICY_SYMLINKS=1`, using `O_NOFOLLOW` plus post-open `fstat()` validation.
  - `DMINT_DATABASE_URL_FILE` is honored everywhere database URLs are resolved, and `DMINT_DASHBOARD_TOKEN_FILE` is honored by the dashboard. `Dmint.local()` no longer creates `.dmint/integrity.key` when `DMINT_INTEGRITY_KEY` or `DMINT_INTEGRITY_KEY_FILE` supplies the key.

## [2.0.7] - 2026-11-26

### Canonicalization, Redaction & Property-Test Hardening
- **Fixed RFC 8785 Number Vectors (`C-01`, `C-02`)**:
  - Pinned ECMAScript `Number::toString` output for `1e21`, `1e-7`, `0.1 + 0.2`, `-0.0`, `5e-324`, `1.7976931348623157e308`, and both `±(2**53 - 1)` safe-integer boundaries against the `rfc8785` reference implementation.
  - Integers outside the IEEE 754 safe-integer domain now raise a `CanonicalizationError` that explicitly recommends serializing 64-bit identifiers as JSON strings.
- **Token-Boundary Credential Redaction (`C-03`, `G-05`)**:
  - Key matching now tokenizes on `_`, `-`, `.`, `/`, whitespace, and camelCase transitions and checks individual tokens plus adjacent joined pairs. Multi-word names such as `apiKey`, `client_secret`, `privateKey`, `accessKeyId`, and `connectionString` are redacted while `author`, `monkey`, and `keyboard` survive.
  - `redact_sensitive_data()` and `redact_audit_value()` now also scrub high-confidence secret shapes embedded in string values: `Bearer` tokens, JWTs, URL credentials, `sk-` keys, `ghp_` GitHub tokens, and `AKIA` AWS access key IDs.
- **Generative Canonicalization & Normalizer Tests (`C-04`, `T-01`, `T-02`)**:
  - Added a deterministic 600-structure nested-JSON corpus plus UTF-16 surrogate-pair, equal-prefix key, lone-surrogate, depth, size, and cycle properties, with byte-for-byte differential parity against `rfc8785`.
  - Added seeded mutation corpora for `normalize_path()`, `normalize_url()`, `normalize_host()`, and `normalize_identifier()` asserting idempotence and that invalid inputs raise only `ResourceMatchingError`. Host normalization now rejects whitespace and control characters anywhere, including characters that would otherwise surface after trailing-dot removal.
- Updated the `MUT-49` mutation target to the token-aware query-parameter redaction branch so mutation coverage remains applicable.

## [2.0.6] - 2026-11-24

### Decision Engine & Resource Normalization Hardening
- **Compound-Command Wildcard Guard (`D-01`, `R-01`)**:
  - Wildcard `exact` / `command` ALLOW rules now always reject requests carrying shell control operators (`&&`, `||`, `;`, `|`, `&`, newlines, backticks, `$(`, process substitution, and redirections) that the rule itself does not contain. The previous leading-`* ` exemption allowed rules such as `"* main"` to authorize `"git push origin main && rm -rf /"`.
  - DENY and APPROVAL_REQUIRED wildcards deliberately remain unguarded so broad restrictive rules such as `"* *.env*"` still cover compound commands like `"echo $(cat .env)"`.
- **Explicit Resource Kinds (`D-03`)**:
  - Added `resource_kind="literal"`, `"glob"`, and `"command"`. `literal` never expands `*`; `glob` expands `*` anywhere without shell semantics; `command` expands `*` while retaining the compound-operator guard. All three support `case_sensitive=False` and round-trip through policy JSON.
- **Unified Policy Digest Domains (`D-02`, `D-06`)**:
  - Added `verify_expected_policy_digest()`, accepting the raw policy-file SHA-256, the domain-separated canonical `dmint/policy-digest/v1\x00` digest, or the undomained JCS canonical digest. `Policy.from_file()` and `Dmint(..., expected_policy_digest=...)` now share this verification path.
  - `dmint policy-digest --json` reports both `file_sha256` and `canonical_policy_digest`; `--canonical` prints the canonical digest. `Policy.to_dict(include_defaults=True)` provides a lossless round-trip representation including `default`, `strict_arguments`, and `tool_schemas`.
- **Per-Rule Resource Validation (`D-04`)**:
  - `Policy.evaluate_detailed()` validates the request resource per candidate rule instead of aborting on the first incompatible kind. Structurally impossible cross-kind pairs (for example a host rule receiving a URL) are skipped, while any plausible-kind syntax failure still fails the whole request closed with `DMT_RESOURCE_INVALID`.
- **Policy Mapping Validation (`D-05`, `D-07`, `D-08`)**:
  - Documented that `agent_id` is asserted unless bound through `Dmint.bind(principal=...)` or authenticated transport. `Policy.from_mapping()` now accepts an explicit `"default": "deny"` and rejects every other value. Unknown policy/rule keys report the offending key and a `"Did you mean '<nearest>'?"` suggestion via `difflib`.
- **Resource Normalizer Edge Cases (`R-02`–`R-07`)**:
  - Host patterns with explicit ports now match non-default URL ports. Added `normalize_platform_path()` for Windows drive paths and opt-in `normalize_filesystem_path(..., resolve_symlinks=True)` with a documented lexical/TOCTOU boundary.
  - Percent-encoded traversal detection now rejects encoded separators and dot segments without flagging ordinary escapes such as `report%20final.txt`, and distinguishes malformed encoding from root-escaping traversal. `normalize_host()` rejects path suffixes, identifier wildcards require at least one character and accept `:`, and `case_sensitive=False` is supported on the new literal/glob/command kinds.

## [2.0.5] - 2026-11-23

### Security & Trust-Boundary Hardening
- **Public-Key-Only Hook & Gateway Verification (`dmint.core.verification`, `dmint.cli.hooks`, `dmint.mcp.gateway`)**:
  - Added `load_trusted_issuers_from_public_sources()` to load Ed25519 public keys from `DMINT_TRUSTED_PUBLIC_KEY_HEX`, `DMINT_TRUSTED_ISSUERS_FILE`, `.dmint/trusted_issuer.json`, `/etc/dmint/shared/trusted_issuer.json`, or `/etc/dmint/gate/public.key` without reading private key files.
  - `dmint init` now writes `.dmint/trusted_issuer.json` alongside the local signing key. `dmint hook run` supports `DMINT_STRICT_PUBLIC_KEY_ONLY=1` and does not recreate `.dmint/signing.key` during enforcement, so 3-Zone deployments can remove private keys from the enforcement zone.
  - Removed the MCP gateway's private-key fallback in favor of public-key-only discovery. Added regression coverage for workspace/environment key formats, malformed key material, and a full 3-Zone hook approval lifecycle without an on-disk signing key.
- **MCP HTTP Transport Auth Order & Streaming Body Cap (`dmint.mcp.auth`, `dmint.mcp.gateway`)**:
  - `AgentAuthMiddleware` now enforces Bearer token authentication (`401 Unauthorized`) before buffering any request body, rejects malformed or negative `Content-Length` headers (`400 Bad Request`), and streams POST/PUT/PATCH bodies incrementally with a hard `max_request_body_size` cap (`413 Payload Too Large`), including chunked requests without `Content-Length`.
  - `parse_gateway_request()` now enforces `max_bytes` directly before JSON parsing, with tests for byte-exact limits, UTF-8 byte length, oversized payloads, and duplicate-key rejection.
- **Specification & Repository Hygiene**:
  - Reconciled the documented `ApprovalAssertion` signature schema with the exact `dmint/approval-assertion/v2` RFC 8785 canonical envelope.
  - Added SQLite WAL/SHM, recovery lock, local audit log, and local trusted-issuer patterns to `.gitignore`.

## [2.0.4] - 2026-10-26

### Tier-1 Launch Features: Tamper-Evident Audit Logs, Red-Team Simulator & Shadow Mode (v2.0.4)
- **Feature #1 — Tamper-Evident SHA-256 Hash-Chained Audit Trail & Level-Based Logging (`dmint.core.audit` & `dmint logs` / `dmint audit`)**:
  - Added `AuditLogger` supporting all 5 industry-standard log levels (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` via `DMINT_LOG_LEVEL` or `--log-level`), POSIX `fcntl` advisory file locking, size-bounded log rotation, and automatic credential/DSN/API-key redaction.
  - Every audit entry in `.dmint/audit.jsonl` is cryptographically chained (`prev_hash` -> `entry_hash`) over RFC 8785 (JCS) canonical JSON (`b"dmint/audit-log/v1\x00"`).
  - Added `dmint logs` (alias: `dmint audit`) with `rich` table formatting, `--level`, `--decision` / `--denied`, `--tool`, `--harness`, `--verify` (cryptographic chain verification), `--stats`, `--follow` (`-f` live tailing), and `--export` (`.csv` / `.json`).
- **Feature #2 — 1-Command Interactive 7-Scenario Red-Team Attack Simulator (`dmint demo` / `dmint redteam`)**:
  - Added `dmint demo` (aliases: `dmint redteam`, `dmint attack-sim`) to execute 7 live adversarial scenarios (Safe Read, Compound Shell Smuggling, Symlink Escape to `/etc/passwd`, Multi-File Patch Smuggling, Ed25519 Single-Use Approval Lifecycle, Post-Approval RFC 8785 Parameter Tampering, and Replay + Rogue Key Forgery) with sub-millisecond/millisecond latency metrics and SHA-256 audit chain verification.
- **Feature #3 — Shadow / Dry-Run Mode (`--mode shadow`) & Policy Auto-Learner (`dmint learn-policy` / `create-policy --from-logs`)**:
  - Added `--mode shadow|enforce` (and `DMINT_MODE=shadow`) to `dmint hook run` so teams can observe and log what *would* have been blocked (`shadow_would_block=True` at `WARNING` level in `.dmint/audit.jsonl`) without interrupting agent execution.
  - Added `dmint learn-policy` and `dmint create-policy --from-logs .dmint/audit.jsonl` to synthesize a verified least-privilege `policy.json` from observed session logs while strictly enforcing `DENY` on destructive/secret targets.



### CLI Audit & Modernization (v2.0.4)
- **Unified Terminal UI & Help Formatter (`src/dmint/cli/ui.py`)**:
  - Added `DmintHelpFormatter` (100-column layout with `max_help_position=36`) and `rich`-aware TTY rendering with automatic `NO_COLOR` / `--no-color` / `TERM=dumb` fallback for deterministic piped and CI/CD output.
  - Reorganized `dmint --help` into 5 logical command groups (`Primary Commands`, `Policy Authoring & Verification Commands`, `Approval & Dashboard Commands`, `Key Management & Agent Skill Commands`, `Compatibility Commands`), removed duplicate command listings, and added `dmint help <command>` and `dmint status` / `dmint deny` top-level commands.
- **4-Mode Policy Authoring (`dmint create-policy` & `dmint create-mcp-policy`)**:
  - Added `--template` / `-t` (offline built-in domain templates: `shell,filesystem,postgres,github,stripe,aws,kubernetes`), `--rule` / `-r` (repeatable inline rule specs: `<effect>:<tool>.<action>[:<resource>[:<kind>]]`), `--interactive` / `-i` (offline step-by-step terminal rule builder), and `--prompt` / `-p` (inline natural-language prompt) to `dmint create-policy`.
  - Added `--offline` / `--auto-classify` to `dmint create-mcp-policy` so users can discover live MCP server tools, pin SHA-256 `schema_hash` digests, and generate `policy.json` + `mcp_protection.json` without an LLM API key.
- **CLI Bug Fixes & Flag Consistency**:
  - Fixed `dmint hook install --help` bug where `_normalize_cli_args` previously rewrote `"install"` at arg index `> 0` to `"install-skill"`.
  - Fixed `dmint init-keys --dir <dir>` and `dmint export-public-key --dir <dir>` so `--dir` / `-d` is respected when `--key-file` is not explicitly set.
  - Added positional `<tool.action>` shorthand to `dmint check` (`dmint check postgres.select -r users`), `dmint hook list` alias, and `--json` output across `pending`, `verify-policy`, `policy-digest`, and `export-public-key`.
  - Added PEP 562 lazy subcommand loading in `src/dmint/cli/__init__.py` and `src/dmint/cli/__main__.py`, cutting CLI cold-start latency by **3x (`1,075.7 ms` -> `361.4 ms`)**.

 - 2026-10-25

### Added
- **Per-Harness Dedicated Policies (`.dmint/policies/<harness>.policy.json`)**: Shipped 6 dedicated built-in tool policies (`claude-code`: 722 rules, `codex`: 729, `opencode`: 465, `cursor`: 899, `windsurf`: 715, `cline`: 716) covering every default tool in each coding harness.
- **End-to-End Workspace Diagnostic (`dmint doctor`)**: Added `dmint doctor` (`--dir`, `--json`) to verify RFC 8785 + Ed25519 crypto, `0600` keys, per-harness policies, installed hooks, and a live 4-vector security self-test.
- **Multi-Harness `PreToolUse` Hooks (`dmint hook`)**: Native pre-execution tool interception (`dmint hook install|run|status|uninstall`) for **Claude Code**, **OpenAI Codex CLI**, **OpenCode**, **Cursor**, **Windsurf**, and **Cline / Roo Code**.
- **60-Second Developer Experience (`dmint init`, `dmint check`, `Dmint.local()`)**: One-command workspace bootstrap (`dmint init`), offline CLI policy simulator (`dmint check`), zero-config Python SDK constructor (`Dmint.local()`), and credential-free `dmint.retry()` auto-lookup.
- **Automatic Store-Backed Approval Retry (`F4`)**: `approve_pending()` persists signed Ed25519 assertions in `approval_assertions` so `dmint-mcp`, `dmint hook run`, and `Dmint.retry()` can verify and consume single-use approvals by RFC 8785 fingerprint without requiring the LLM to carry a 942-byte token.
- **Documentation & Generator (`scripts/gen_llms_txt.py`)**: Added dedicated guides for Coding-Agent Hooks, Codex CLI, OpenCode, and Windsurf/Cline (33 total pages) plus deterministic `llms.txt` / `llms-full.txt` / `sitemap.xml` generation.

### Fixed
- **Shared Store Policy Snapshot (`F2`)**: `set_authoritative_policy()` in `SQLiteApprovalStore` and `SQLAlchemyApprovalStore` now serializes via `Policy.to_dict()`, preserving `resource_kind`, `case_sensitive`, `constraints`, `schema_hash`, `strict_arguments`, and `tool_schemas`, with automatic self-healing via `sync_authoritative_policy()`.
- **Overview Example & Missing Config Error (`F1`)**: `Dmint._persist_pending` now explicitly names every missing argument (`approval_store`, `policy_provenance`, `approval_ttl`).
- **Rich Argument Types & `NaN` Error Code (`F7`)**: Non-JSON arguments and non-finite floats (`NaN`, `Infinity`) now consistently surface `DMT_CANONICALIZATION_ERROR` with the argument path.
- **Compound Shell Command & Relative Symlink Smuggling Protection**: Blocked unquoted shell chaining (`&&`, `||`, `;`, `|`, `$()`, backticks) from matching prefix globs, added quote-aware compound command splitting, and resolved relative symlinks via `Path.resolve()` before path matching.
- **Shell Command Prefix/Suffix Wildcards**: `match_resource(..., kind="exact")` now supports bounded command prefix/suffix wildcards (`"docker *"`, `"rm -rf /*"`, `"* | sh"`).
- **Remote Policy SSRF & Postgres Recovery Lock**: `Policy.from_url()` enforces DNS pinning (`_PinnedHTTPSHandler`), redirect blocking, and 10 MB size bounds; `SQLAlchemyApprovalStore` enforces cross-process `.recovery` sidecar locking and pre-increment rollback checks.
- **Test Portability (`F8`)**: Fixed root-user `chmod 000` test skip, optional Node `canonicalize` fixture skip, `FakeStat` owner check, and regex timing assertions.

### Changed
- **Unified Default Deployment Epoch (`F3`)**: `MCPGateway` now defaults `deployment_epoch` to `"default"` (configurable via `"deployment_epoch"` in `mcp_protection.json` or `DMINT_DEPLOYMENT_EPOCH`), matching `dmint pending`, `dmint approve`, and `dmint dashboard` out of the box.
- **PyPI Maturity Classifier (`F6`)**: Updated classifier from `5 - Production/Stable` to `4 - Beta`.

### Security, MCP & Hook Hardening (v2.0.4)
- **Uncharted Real-World & Adversarial Chaos Hardening**:
  - Blocked standalone background shell operator `&` (`git status & rm -rf /`) in both `_split_compound_shell_commands()` (`src/dmint/cli/hooks.py`) and `_match_resource_unchecked()` (`src/dmint/core/resources.py`).
  - Added non-standard path argument keys (`filepath`, `filename`, `file_name`, `target_path`, `destination`, `dest`, `source`, `src`, `folder_path`, `folder`) to `_extract_all_paths_from_args()`.
  - Fixed `_assert_no_secrets` in `src/dmint/mcp/config_loader.py` so tool names in `tool_bindings` containing `secret`, `token`, `password`, `credential`, or `key` (e.g. `rotate_master_secret`, `create_secret_key`) are not rejected as hardcoded secrets, and added support for `"Bearer ${ENV_VAR}"` / `"Bearer $ENV_VAR"` header templates in `config_loader.py` and `DownstreamMCPClient`.
  - Fixed Starlette `<0.29` `BaseHTTPMiddleware` request body stream exhaustion in `AgentAuthMiddleware` (`src/dmint/mcp/auth.py`) and `_stdlib_mcp.py` so `dmint-mcp --transport http` (`--http`) serves Streamable HTTP requests without hanging on `await request.body()`.
  - Fixed `load_integrity_key_source` precedence in `src/dmint/core/keys.py` so `DMINT_INTEGRITY_KEY` takes precedence over the fallback `DEFAULT_INTEGRITY_KEY_FILE`.
  - Hardened `evaluate_hook_request` (`src/dmint/cli/hooks.py`) to verify policy digest provenance before consuming approvals, handle concurrent double-spend `ApprovalConsumedError` races without crashing, and return deterministic `DENY` on forged/invalid approval signatures (`ApprovalError`).
  - Enhanced Python SDK (`Dmint.local`, `Dmint.protect`, `Dmint.retry`) to support `tool=...` / `action=...` keyword arguments, string resource resolvers, `policy_path` / `storage` aliases, `ApprovalRequired` exception alias, and bound class/instance method retries (`dm.retry(svc.method, ...)`).

- **Pure-Python JSON-RPC 2.0 MCP Client & Server Fallback (`_stdlib_mcp.py`)**: Added native `stdio` and `streamable-http` MCP client/server support in `src/dmint/mcp/_stdlib_mcp.py` so `dmint create-mcp-policy` and `dmint-mcp` operate out of the box without requiring the optional `mcp` PyPI package, and fixed missing `sync_authoritative_policy` import in `src/dmint/mcp/proxy.py`.
- **End-to-End Black-Box Hook, CLI & Policy Authoring Hardening**:
  - Inspected nested `"edits"`, `"replacements"`, and `"changes"` file lists in `_extract_all_paths_from_args()` to block `MultiEdit` batch path smuggling even when no top-level `file_path` is provided.
  - Accepted `"tool"` and `"name"` in addition to `"toolName"` / `"tool_name"` in Cline `preToolUse` hook envelopes.
  - Defaulted Cursor `beforeMCPExecution` and Windsurf `pre_mcp_tool_use` to `APPROVAL_REQUIRED` fallback evaluation when no server-specific MCP rule matches.
  - Added `read`, `write`, `delete`, and `list` action aliases to `filesystem.json` alongside `read_file`, `write_file`, `delete_file`, and `list_directory`.
  - Added `--templates all` support to `dmint init` and `dmint hook install`, `--harness` / `--agent` filtering to `dmint doctor`, `-t <tool.action> -a '{...}'` JSON shorthand detection to `dmint check`, dynamic `Path.home()` resolution in `dmint install-skill`, `./approvals.sqlite3` auto-discovery in `dmint dashboard`, and automatic `policy_ready` envelope normalization in `dmint create-policy` / `dmint create-mcp-policy`.

## [2.0.3] - 2026-10-24

### Security & Supply Chain
- **Dependency Lower Bounds Hardening**: Tightened Python package minimum bounds across core, MCP, and dashboard to eliminate known vulnerabilities (GHSA/PYSEC advisories):
  - `cryptography`: bumped minimum from `>=42` to `>=50.0.0,<52` (mitigating 15 historical CVEs).
  - `starlette`: bumped minimum from `>=0.27` to `>=0.40.0` (mitigating 14 historical multipart/path traversal CVEs).
  - `httpx2`: bumped minimum from `>=2.5` to `>=2.12.0,<3.0.0` (mitigating 5 connection-splitting CVEs).
  - `fastapi`: bumped minimum from `>=0.110` to `>=0.116.0,<1.0` to enforce secure Starlette pairing.
  - `jinja2`: bumped minimum from `>=3.1` to `>=3.1.6,<4.0` (mitigating 10 HTML attribute injection CVEs).
  - `python-multipart`: bumped minimum from `>=0.0.9` to `>=0.0.20,<1.0` (mitigating 14 ReDoS/parsing CVEs).
  - `psycopg2-binary`: bumped minimum from `>=2.9.0` to `>=2.9.9` (eliminating source build failures on Python 3.12+).
  - `psycopg[binary]`: bumped minimum from `>=3.1.0` to `>=3.1.18`.
- **Docs & Frontend Supply Chain**: Remediated 11 npm vulnerabilities in `docs/package-lock.json` via `npm audit fix`, eliminating 1 critical vulnerability (`dompurify` DOM XSS) and 8 high vulnerabilities (`@modelcontextprotocol/sdk`, `undici`, `sharp`, `source-map-js`, `vite`).

### CI
- **Conditional PyPI Publish**: Updated `.github/workflows/publish.yml` to publish exclusively when an unpublished version is introduced on `main`, cleanly skipping already-published releases without failing the CI/CD pipeline.

## [2.0.2] - 2026-10-23

### Fixed
- Updated test version assertions and user-agent strings to match `2.0.2` monorepo version.
- Aligned `tests/cli/test_version_consistency.py`, `tests/core/test_webhooks.py`, and `tests/skills/test_policy_manager_skill.py` with the `2.0.2` release.

### CI
- Added `workflow_run` trigger to `publish.yml` so every successful CI push to `main` automatically publishes to PyPI without requiring a manual GitHub Release.
- Added PyPI version existence check to reject re-publishing an already-published version.
- Added `concurrency` guard to prevent double-publish races.

## [2.0.1] - 2026-10-21

### Security
- **Policy wildcard enforcement (H1)**: `tool` and `action` selectors now honor whole-field `*` wildcards consistently in both candidate selection and full rule matching. Wildcard `deny` and `approval_required` rules now override matching `allow` rules under the fixed precedence `DENY > APPROVAL_REQUIRED > ALLOW`.
- **Recovery-counter race (H2)**: serialized recovery sidecar/database synchronization across store instances and processes with a dedicated file lock, preventing false rollback detection during concurrent construction and consumption.
- **MCP/OAuth SSRF hardening (M1, M2)**: canonicalized IDNA hostnames before SSRF checks, pinned validated destinations for transport connections, rejected unpinned fallbacks, rejected remote MCP hostnames whose DNS answers resolve to loopback, and restricted loopback OAuth endpoints to loopback MCP servers.
- **Webhook DNS pinning (M3)**: webhook delivery now connects to the IP validated during the SSRF check while preserving Host/SNI, closing the DNS-rebinding window; redirects and environment proxies remain disabled.
- **Webhook dispatch correctness (M4)**: Core’s `webhook_notifier` parameter is deprecated and inert, preserving Core’s zero-network authorization invariant. MCP notification dispatch runs off the asyncio event loop in a serialized worker thread and remains isolated from authorization decisions.
- **Approval handoff and identity attribution (M5)**: added a dashboard assertion download endpoint for approved records, `CoreClient.approve_with_assertion()` / `issue_assertion()`, and `LocalApprovalAuthority.issue_for_human()`. Dashboard identities are labeled self-asserted unless supplied by a configured trusted proxy; missing trusted-proxy headers fail closed for login and state-changing approval actions.

### Documentation
- Corrected policy effects, precedence, wildcard, resource-default, and constraint semantics.
- Replaced the refund tutorial with an executable two-capability approval/retry flow and corrected the quickstart.
- Corrected Core API signatures, approval CLI/dashboard handoff, MCP gateway flags and retry payloads, notification behavior, error codes, and MCP protection schema.

### Fixed
- Added the Python 3.13 classifier and aligned package metadata, CI coverage, and release/version declarations with the supported Python 3.10–3.13 range and `2.0.1`.

### Tests
- Added regressions for wildcard policy precedence, cross-instance recovery locking, IDN SSRF, OAuth loopback policy, webhook DNS pinning/rebinding, off-loop serialized MCP notification dispatch, Core notifier deprecation, dashboard assertion handoff, and trusted-proxy missing-header failure.

## [2.0.0] - 2026-09-30

### Added
- **PostgreSQL Database Storage (`DMINT_DATABASE_URL`)**:
  - Added `SQLAlchemyApprovalStore` and `ThreadSafeApprovalStore` powered by SQLAlchemy Core.
  - Concurrency guarantees with row-level locking (`SELECT ... FOR UPDATE`), preventing double-consumption races.
  - Unified factory `create_approval_store()` supporting automatic switching between SQLite and PostgreSQL.
  - Fail-closed configuration: invalid or unreachable `DMINT_DATABASE_URL` halts execution at startup with `ApprovalStoreConfigurationError` (no silent SQLite fallback).
- **Terminal Approval Management (CLI)**:
  - Added `dmint pending` command to query pending approvals across SQLite and PostgreSQL.
  - Added `dmint approve <id>` command with policy re-verification, Ed25519 signing, and optional `--reason` audit notes.
  - Added `dmint reject <id>` command to explicitly mark requests as `REJECTED`.
- **Real-Time Webhook Notifications**:
  - Real-time outgoing notifications to Slack, Discord, and Microsoft Teams on `APPROVAL_REQUIRED` events via `DMINT_SLACK_WEBHOOK_URL`, `DMINT_DISCORD_WEBHOOK_URL`, and `DMINT_TEAMS_WEBHOOK_URL`.
  - Real-time policy denial notifications on `DENY` events via `build_denial_payload` and `dispatch_denial_webhook`.
  - Strict isolation: webhook network errors or timeouts never block runtime authorization decisions.
- **Security & SSRF Hardening**:
  - Gated OAuth PKCE loopback validation with full IP and DNS resolution via `is_loopback_host` to prevent SSRF vulnerabilities.
- **Centralized Version & User-Agent Management**:
  - Centralized runtime version resolution via `dmint.version` with `DMINT_VERSION` override support.
  - Centralized HTTP User-Agent builder with `DMINT_USER_AGENT` override support.

### Changed
- **Unified Monorepo Architecture**: Consolidated 5 separate packages (`dmint`, `dmint-cli`, `dmint-mcp`, `dmint-dashboard`, `dmint-skills`) into a single distribution package (`dmint`).
- Submodules are now organized as:
  - `dmint.core`: Core deterministic policy evaluation, canonicalization, request binding, and storage.
  - `dmint.cli`: Command-line tools and interactive wizards (`dmint`).
  - `dmint.mcp`: Model Context Protocol proxy and gateway (`dmint-mcp`).
  - `dmint.dashboard`: Local human approval review dashboard (`dmint-dashboard`).
  - `dmint.skills`: Policy management skills and prompts.
- Top-level `dmint` package preserves backwards-compatible imports for core symbols (`Dmint`, `Policy`, `Rule`, `SQLiteApprovalStore`, etc.).
- Optional extras allow granular dependency installation: `pip install dmint[mcp]`, `pip install dmint[dashboard]`, or `pip install dmint[all]`.
