# Scope & Threat Model Boundaries

## What Dmint Protects Against

- **Unauthorized tool invocations**: Default-deny deterministic policy evaluation before Python callables or MCP tools execute.
- **Argument & resource tampering**: RFC 8785 JCS canonicalization and exact request-fingerprint binding (`sha256`) so an approved action cannot be replayed with modified arguments, resource, principal, or context.
- **Privilege escalation via shell chaining or path traversal**: Compound-operator guards on allow-wildcards and normalized `path`, `url`, `host`, and `command` resource matchers.
- **Replay & TOCTOU races**: Single-use atomic approval consumption (`CONSUMED` state), policy-provenance verification, and bounded recovery-epoch rollback checks.
- **Audit log tampering & truncation**: SHA-256 hash-chained `audit.jsonl` with rotation continuity and `audit.head.json` head anchoring.

## What Dmint Does Not Protect Against

- **Compromised Python interpreter / host root**: Dmint enforces boundaries inside the application process (or MCP gateway). An attacker with arbitrary code execution or root access on the same host can bypass in-process decorators or read local memory.
- **Prompt injection within allowed tool inputs**: If policy explicitly allows `email.send` to `*`, Dmint cannot judge whether the email body was influenced by prompt injection—use tight resource rules, argument constraints, or `approval_required`.
- **Unauthenticated caller identity**: `ToolRequest.agent_id` is an asserted string unless derived from verified server-side authentication (`dmint.bind(principal=...)` or `dmint_request_scope` backed by verified JWT/session middleware). Never trust raw client-controlled headers.
- **Host/OS sandboxing**: Dmint is an authorization and approval layer, not a container, seccomp, or VM sandbox. Pair Dmint with OS-level isolation for untrusted code execution.
- **Filesystem encryption at rest**: Approval databases and audit logs should reside on encrypted volumes (LUKS, EBS KMS, Cloud SQL CMEK) in production.
