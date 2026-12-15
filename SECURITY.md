# Security Policy

Dmint is a deterministic authorization and policy enforcement engine designed specifically to protect sensitive infrastructure from unauthorized AI agent actions. Because Dmint sits directly in the critical execution path, we treat security vulnerabilities with the highest priority.

---

## Supported Versions

Only the latest major and minor release receive active security updates, vulnerability patches, and backports.

| Version | Status | Security Patches |
| :--- | :--- | :--- |
| **`2.0.x`** | **Active (Latest)** | :white_check_mark: Supported |
| `1.x.x` | Deprecated (Replaced by v2.0 Monorepo) | :x: Unsupported (Upgrade to 2.0.0+) |
| `< 1.0.0` | EOL / Experimental | :x: Unsupported |

---

## Threat Model & Security Boundaries

Dmint provides a tamper-evident, deterministic boundary between an AI agent and execution environments.

### What Dmint Protects Against
1. **Adversarial Prompt Injection & Tool Jailbreaks**: An AI agent manipulated via prompt injection into calling destructive tools (e.g. `DROP TABLE`, `rm -rf`, `cloud.delete_instance`) is blocked before the tool call reaches downstream execution.
2. **Unauthorized Scope Escalation**: Agents cannot access tools, actions, or resources outside the declarative policy definition.
3. **Parameter Tampering & Replay Attacks**: Request parameters are bound to cryptographic signatures using RFC 8785 canonicalization. Modifying even a single character in arguments invalidates the approval token.
4. **SSRF & Metadata Exfiltration (MCP Transports)**: The MCP gateway rigorously inspects target URLs, resolving DNS and blocking:
   - Loopback interfaces (`127.0.0.0/8`, `::1`)
   - Private RFC 1918 addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
   - Link-local addresses (`169.254.0.0/16`, `fe80::/10`)
   - Cloud instance metadata endpoints (`http://169.254.169.254`)
   - Non-standard IP encodings (octal, hex, dword representations)
   - DNS rebinding attacks via host and IP inspection, with connection-level socket IP pinning (the resolved address is pinned for the HTTP transport, closing the DNS-rebinding TOCTOU window)
5. **Approval Re-use & Concurrency Races**: Approval records in SQLite transition atomically (`PENDING` $\to$ `APPROVED` $\to$ `CONSUMED`). An approval token can only be consumed once.

### Out of Scope & Threat Boundaries
- **Same-OS-User Agents**: Dmint does not protect against an agent executing under the same OS user account as Dmint. A same-user agent can read signing keys, modify policies, tamper with the database, steal the dashboard token, and replace MCP configuration. Protection holds strictly when the agent runs under a different OS user or in an isolated container.
- Compromised host operating system, root access, or physical hardware tampering.
- Tampering with the Python interpreter memory space from within the same trusted host process.
- Social engineering of human approvers outside the cryptographic assertions.

---

## Cryptographic Standards & Design

Dmint adheres to rigorous cryptographic specifications:

| Component | Standard / Algorithm | Specification |
| :--- | :--- | :--- |
| **Canonicalization** | RFC 8785 (JSON Canonicalization Scheme - JCS) | Guarantees identical byte sequences regardless of whitespace or dictionary key ordering. |
| **Request Hashing** | SHA-256 with Domain Separation | Domain: `b"dmint/request-fingerprint/v2\x00"` |
| **Policy Digest** | SHA-256 with Domain Separation | Domain: `b"dmint/policy-digest/v1\x00"` |
| **Approval Signatures** | Ed25519 (EdDSA over Curve25519) | Fast, deterministic public-key signatures resistant to side-channel and timing attacks. |
| **Row Integrity** | HMAC-SHA256 with Domain Separation | Domain: `b"dmint/approval-record-integrity/v2\x00"` over canonical row bytes, state, version, and epoch. |
| **Audit Log Hash Chain** | SHA-256 with Domain Separation | Domain: `b"dmint/audit-log/v1\x00"` over RFC 8785 canonicalized entries. Each entry stores `seq`, `prev_hash`, and `entry_hash`, forming a tamper-evident chain verified by `dmint logs --verify`. |
| **MCP Schema Pinning** | SHA-256 over RFC 8785 JCS `{"description": ..., "inputSchema": ...}` | Pins downstream tool definitions in `policy.json` (`tool_schemas` or rule-level `schema_hash`). The MCP gateway fails closed with `DMT_MCP_SCHEMA_MISMATCH` if a server changes its schema. |
| **Storage State Machine** | SQLite WAL mode + `PRAGMA busy_timeout` / PostgreSQL Row Locks | Enforces atomic, serialized state transitions without approval token replay. |

For 3-Zone deployments, `load_trusted_issuers_from_public_sources()` loads Ed25519 public keys from `DMINT_TRUSTED_PUBLIC_KEY_HEX`, `DMINT_TRUSTED_ISSUERS_FILE`, `.dmint/trusted_issuer.json`, `.dmint/public.key`, `/etc/dmint/shared/trusted_issuer.json`, `/etc/dmint/gate/public.key`, or `~/.config/dmint/trusted_issuer.json`. The MCP gateway uses these public-key sources only; hooks support `DMINT_STRICT_PUBLIC_KEY_ONLY=1` to forbid private-key fallback. This lets the enforcement zone verify approvals without storing `signing.key`.

> Hash chaining is tamper-evident, not tamper-proof: an attacker with write access to both the log and the verification code can recompute the chain. Ship logs to append-only/WORM storage or an external SIEM for an independent anchor.

### Database Rollback Limitations
Restoring an older copy of the entire database file (a database rollback) is **not detected by row-level HMACs alone**, because the row MACs in the older snapshot were valid when created. Mitigations include:
1. **Monotonic recovery counter (SQLite)**: The default SQLite store maintains a `store_recovery` counter mirrored to a `0600` `.epoch` sidecar file protected by cross-process `flock` locking. If the database counter lags the sidecar counter, Dmint fails closed with `ApprovalStoreError` (`DMT_APPROVAL_STORE_ERROR`). PostgreSQL deployments store the counter transactionally but do not use a local sidecar; use managed PITR/backups, short TTLs, and deployment epochs.
2. **Short assertion TTL** (configured explicitly per deployment via `approval_ttl`; no default) ensuring restored older approvals have already expired.
3. **Filesystem permissions** (mode 0600) restricting database file write access to the owner UID.
4. **Tamper-evident audit log**: JSONL entries are SHA-256 hash-chained. Verify the chain with `dmint logs --verify` to detect post-hoc insertion, reordering, mid-chain deletion, or payload edits.

See [`PRODUCTION_SECURITY_GUIDE.md`](PRODUCTION_SECURITY_GUIDE.md) for production key placement and the full 3-zone deployment model.

---

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

If you discover or suspect a security vulnerability in Dmint, please report it privately:

1. **GitHub Private Vulnerability Advisory (Preferred)**:
   - Go to the **Security** tab of the [`dmint-app/dmint`](https://github.com/dmint-app/dmint) repository.
   - Click **Report a vulnerability** to open a confidential advisory draft.
2. **Email Disclosure**:
   - Send full technical details to: **`security@dmint.app`**

### What to Include in Your Report
To help us triage and resolve the issue quickly, please provide:
- A concise summary of the vulnerability and its potential impact.
- The affected component(s) (`dmint.core`, `dmint.mcp`, `dmint.cli`, `dmint.dashboard`, `dmint.skills`).
- Step-by-step reproduction instructions or a minimal Proof-of-Concept (PoC) script.
- Any observed failure of Dmint's security invariants (e.g. bypass of `DENY`, SSRF bypass, replay of approval).
- Suggested remediation or patch, if known.

---

## Vulnerability Handling & Response Process

We follow responsible disclosure principles and commit to the following response timeline:

1. **Initial Acknowledgment**: Within **24–48 hours** of receiving the report.
2. **Triage & Assessment**: Within **72 hours**, confirming reproducibility and assigning a CVSS severity score.
3. **Patch Development & Testing**: We will develop and test a fix in a private branch, sharing the patch with the reporter for verification.
4. **Release & Advisory**: We will publish a patched release on PyPI and GitHub, followed by a public Security Advisory crediting the finder (unless anonymity is requested).
5. **Disclosure Window**: We adhere to a 90-day responsible disclosure window before public disclosure, or earlier upon mutual agreement once patches are deployed.


## Key Compromise & Incident Recovery Runbook

If an Ed25519 approval signing key (`signing.key`) or HMAC integrity key (`integrity.key`) is suspected compromised:

1. **Rotate `DMINT_DEPLOYMENT_EPOCH`** immediately to a new epoch identifier (e.g., `prod-2026-12-15-r2`). This invalidates all pending and approved records from prior epochs.
2. **Generate fresh keys** in the isolated authority zone (`dmint init-keys --force`) and export the new public key (`dmint export-public-key`).
3. **Update `trusted_issuer.json` / `DMINT_TRUSTED_PUBLIC_KEY_HEX`** on all enforcement nodes and remove the compromised public key.
4. **Verify audit log integrity** with `dmint logs --verify` (checks both rotated files and `.dmint/audit.head.json` anchor) and inspect recent `APPROVED`/`CONSUMED` events.
5. **Re-verify policy digest** with `dmint policy-digest policy.json` against `DMINT_EXPECTED_POLICY_DIGEST`.
