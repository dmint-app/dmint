"""Multi-harness pre-execution hooks, zero-config project init, and offline policy checker.

Provides first-class runtime tool interception for popular AI coding harnesses:
  - claude-code : Anthropic Claude Code (.claude/settings.json PreToolUse hook)
  - codex       : OpenAI Codex CLI (.codex/hooks.json PreToolUse & .codex/dmint-hook.sh)
  - opencode    : OpenCode (.opencode/plugins/dmint-guard.ts & .opencode/plugin/dmint-guard.ts)
  - cursor      : Cursor (.cursor/hooks.json version 1 preToolUse, beforeShellExecution, beforeReadFile, beforeMCPExecution, subagentStart)
  - windsurf    : Windsurf Cascade (.windsurf/hooks.json pre_run_command, pre_read_code, pre_write_code, pre_mcp_tool_use)
  - cline       : Cline / Roo Code (.clinerules/hooks/PreToolUse, .cline/hooks/PreToolUse.sh, .clinerules/hooks.json)
  - generic     : Standard JSON stdin/stdout pre-tool hook protocol

Each harness automatically receives its own dedicated built-in policy file in
`.dmint/policies/<harness>.policy.json` tailored to every built-in tool shipped by that harness.
"""

from __future__ import annotations

from dmint.cli.ui import DmintHelpFormatter

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dmint.core.approvals import ApprovalRecord, PolicyProvenance, new_request_id
from dmint.core.canonicalize import thaw_json
from dmint.core.keys import (
    load_private_key_from_file,
    public_key_hex,
    write_integrity_key_atomic,
    write_private_key_atomic,
)
from dmint.core.models import Decision, NO_RESOURCE, NoResource, ToolRequest, TrustedContext
from dmint.core.policy import Policy, policy_digest
from dmint.core.request_binding import request_binding_fingerprint
from dmint.core.storage.sqlite import SQLiteApprovalStore
from dmint.core.verification import ApprovalVerifier, load_trusted_issuers_from_public_sources
from dmint.core.webhooks import WebhookNotifier
from dmint.templates import (
    AVAILABLE_TEMPLATES,
    HARNESS_TEMPLATES,
    deduplicate_policy_dict,
    get_harness_template_dict,
    get_template_dict,
)

SUPPORTED_HARNESSES: tuple[str, ...] = (
    "claude-code",
    "codex",
    "opencode",
    "cursor",
    "windsurf",
    "cline",
    "generic",
)

HARNESS_ALIASES: dict[str, str] = {
    "claude": "claude-code",
    "claude-code": "claude-code",
    "claudecode": "claude-code",
    "codex": "codex",
    "openai-codex": "codex",
    "opencode": "opencode",
    "open-code": "opencode",
    "cursor": "cursor",
    "windsurf": "windsurf",
    "cascade": "windsurf",
    "cline": "cline",
    "roo": "cline",
    "roocode": "cline",
    "roo-code": "cline",
    "generic": "generic",
}

_SHELL_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "bash",
        "powershell",
        "monitor",
        "sh",
        "zsh",
        "shell",
        "exec",
        "exec_command",
        "execute_command",
        "run_commands",
        "run_terminal_cmd",
        "run_command",
        "pre_run_command",
        "beforeshellexecution",
        "write_stdin",
        "terminal",
        "command",
        "cmd",
    }
)

_FS_READ_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "read",
        "read_file",
        "read_files",
        "notebookread",
        "notebook_read",
        "view_file",
        "view_code_item",
        "view_image",
        "pre_read_code",
        "beforereadfile",
        "beforetabfileread",
        "cat",
        "get_file_contents",
        "open_file",
        "read_text_file",
    }
)

_FS_WRITE_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "write",
        "write_file",
        "write_to_file",
        "edit",
        "editor",
        "edit_file",
        "multiedit",
        "multi_edit",
        "notebookedit",
        "notebook_edit",
        "str_replace_editor",
        "replace_in_file",
        "replace_file_content",
        "multi_replace_file_content",
        "search_replace",
        "apply_patch",
        "apply_diff",
        "patch",
        "create_file",
        "insert_text",
        "insert_content",
        "pre_write_code",
    }
)

_FS_DELETE_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "delete",
        "delete_file",
        "remove_file",
        "rm",
        "unlink",
    }
)

_FS_LIST_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "ls",
        "list",
        "list_dir",
        "list_directory",
        "list_files",
        "list_code_definition_names",
        "glob",
        "grep",
        "grep_files",
        "grep_search",
        "file_search",
        "codebase_search",
        "search_files",
        "find_by_name",
        "lsp",
    }
)

_FS_MKDIR_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "mkdir",
        "create_directory",
        "make_directory",
    }
)

_PATCH_HEADER_RE = re.compile(
    r"^\*\*\*\s+(?:Add File|Update File|Delete File|Move to):\s+(.+?)\s*$",
    re.MULTILINE,
)

# Filesystem actions that mutate or disclose a specific path. When the harness payload
# omits a recognizable path argument, these must fail closed instead of matching a
# wildcard ALLOW rule with the synthetic "*" resource.
_FAIL_CLOSED_FS_ACTIONS: frozenset[str] = frozenset({"read_file", "write_file", "delete_file", "create_directory"})

_DEFAULT_PATH_ARG_KEYS: tuple[str, ...] = (
    "file_path",
    "filePath",
    "filepath",
    "filename",
    "file_name",
    "dirPath",
    "path",
    "target_file",
    "TargetFile",
    "target_path",
    "destination",
    "dest",
    "source",
    "src",
    "AbsolutePath",
    "notebook_path",
    "directory",
    "dir_path",
    "folder_path",
    "folder",
    "pattern",
    "url",
    "uri",
    "resource",
)

_HOOKS_MANIFEST_VERSION = 1
_HOOKS_MANIFEST_FILENAME = "hooks_manifest.json"
_HOOK_COMMAND_MARKER = "dmint hook run"


def _custom_path_arg_keys() -> tuple[str, ...]:
    """Return operator-declared path argument names from ``DMINT_HOOK_PATH_KEYS``.

    The variable accepts a comma-separated list of JSON argument keys. Entries are
    trimmed, deduplicated, and rejected when they are empty, excessively long, or
    contain control characters. Invalid entries are ignored rather than silently
    broadening extraction to a malformed key.
    """
    raw = os.environ.get("DMINT_HOOK_PATH_KEYS", "")
    if not raw:
        return ()
    keys: list[str] = []
    for part in raw.split(","):
        key = part.strip()
        if not key or key in keys:
            continue
        if len(key) > 128 or any(ch in key for ch in "\x00\r\n"):
            continue
        keys.append(key)
    return tuple(keys)


def normalize_harness_name(name: str) -> str:
    clean = name.strip().lower()
    if clean not in HARNESS_ALIASES:
        raise ValueError(f"Unsupported harness '{name}'. Supported harnesses: {', '.join(SUPPORTED_HARNESSES)}")
    return HARNESS_ALIASES[clean]


def get_harness_policy_path(workspace_dir: Path, harness: str) -> Path:
    """Return the canonical path to a harness's dedicated policy file inside .dmint/policies/."""
    norm = normalize_harness_name(harness)
    return workspace_dir.resolve() / ".dmint" / "policies" / f"{norm}.policy.json"


def _hooks_manifest_path(workspace_dir: Path) -> Path:
    return workspace_dir.resolve() / ".dmint" / _HOOKS_MANIFEST_FILENAME


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_hooks_manifest(workspace_dir: Path) -> dict[str, Any]:
    """Load the hook integrity manifest, returning an empty skeleton when absent or malformed."""
    manifest_path = _hooks_manifest_path(workspace_dir)
    empty: dict[str, Any] = {"version": _HOOKS_MANIFEST_VERSION, "harnesses": {}}
    if not manifest_path.exists():
        return empty
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        return empty
    if not isinstance(data, dict):
        return empty
    harnesses = data.get("harnesses")
    if not isinstance(harnesses, dict):
        harnesses = {}
    return {"version": _HOOKS_MANIFEST_VERSION, "harnesses": harnesses}


def _save_hooks_manifest(workspace_dir: Path, manifest: Mapping[str, Any]) -> Path:
    """Atomically persist the hook integrity manifest under `.dmint/`."""
    manifest_path = _hooks_manifest_path(workspace_dir)
    manifest_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = {"version": _HOOKS_MANIFEST_VERSION, "harnesses": dict(manifest.get("harnesses", {}))}
    tmp_path = manifest_path.with_name(f".{manifest_path.name}.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp_path, manifest_path)
    return manifest_path


def _backup_hook_config(path: Path) -> Path | None:
    """Create `<config>.bak` before modifying a pre-existing user-owned hook config."""
    if not path.is_file():
        return None
    backup_path = path.with_name(path.name + ".bak")
    try:
        backup_path.write_bytes(path.read_bytes())
    except OSError:
        return None
    return backup_path


def _write_hook_config(
    path: Path,
    content: str,
    *,
    marker: str,
    files_written: list[dict[str, str]],
    executable: bool = False,
) -> None:
    """Write a hook config, backing up any differing pre-existing file and recording its digest."""
    path.parent.mkdir(parents=True, exist_ok=True)
    existing_text: str | None = None
    if path.is_file():
        try:
            existing_text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            existing_text = None
    if existing_text is not None and existing_text != content:
        _backup_hook_config(path)
    path.write_text(content, encoding="utf-8")
    if executable:
        try:
            path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        except OSError:
            pass
    files_written.append({"path": str(path), "sha256": _sha256_text(content), "marker": marker})


_HOOK_CONFIG_CANDIDATES: tuple[tuple[str, str], ...] = (
    (".claude/settings.json", _HOOK_COMMAND_MARKER),
    (".codex/hooks.json", _HOOK_COMMAND_MARKER),
    (".codex/dmint-hook.sh", _HOOK_COMMAND_MARKER),
    (".opencode/plugins/dmint-guard.ts", "spawnSync("),
    (".opencode/plugin/dmint-guard.ts", "spawnSync("),
    (".cursor/hooks.json", _HOOK_COMMAND_MARKER),
    (".windsurf/hooks.json", _HOOK_COMMAND_MARKER),
    (".clinerules/hooks/PreToolUse", _HOOK_COMMAND_MARKER),
    (".cline/hooks/PreToolUse.sh", _HOOK_COMMAND_MARKER),
    (".clinerules/hooks.json", _HOOK_COMMAND_MARKER),
)


def _hooks_appear_installed(workspace_dir: Path) -> bool:
    """Return True when any known harness config still contains a Dmint enforcement marker."""
    for rel_path, marker in _HOOK_CONFIG_CANDIDATES:
        candidate = workspace_dir / rel_path
        if not candidate.is_file():
            continue
        try:
            if marker in candidate.read_text(encoding="utf-8", errors="replace"):
                return True
        except OSError:
            continue
    return False


def verify_hooks_manifest(workspace_dir: Path | None = None) -> dict[str, Any]:
    """Verify installed hook configs against the recorded SHA-256 digests and required markers.

    Returns a JSON-friendly report. ``ok`` is False when a recorded file is missing,
    its digest changed, or its enforcement marker was stripped. When no manifest exists,
    an unverifiable install (hooks present without a manifest) is treated as a failure;
    a workspace with no hooks at all is reported as trivially OK.
    """
    base = (workspace_dir or Path.cwd()).resolve()
    manifest_path = _hooks_manifest_path(base)
    report: dict[str, Any] = {
        "manifest_path": str(manifest_path),
        "manifest_present": manifest_path.exists(),
        "ok": True,
        "harnesses": {},
    }
    if not manifest_path.exists():
        if _hooks_appear_installed(base):
            report["ok"] = False
            report["detail"] = (
                "hooks are installed but .dmint/hooks_manifest.json is missing; re-run `dmint hook install`"
            )
        return report

    manifest = _load_hooks_manifest(base)
    for harness_name, entry in manifest.get("harnesses", {}).items():
        files = entry.get("files", []) if isinstance(entry, Mapping) else []
        harness_report: dict[str, Any] = {"ok": True, "files": []}
        if not isinstance(files, list) or not files:
            harness_report["ok"] = False
            harness_report["detail"] = "no files recorded in manifest"
        else:
            for file_entry in files:
                if not isinstance(file_entry, Mapping):
                    harness_report["ok"] = False
                    harness_report["files"].append({"ok": False, "detail": "invalid manifest entry"})
                    continue
                file_path = Path(str(file_entry.get("path", "")))
                expected_digest = str(file_entry.get("sha256", ""))
                marker = str(file_entry.get("marker") or _HOOK_COMMAND_MARKER)
                file_report: dict[str, Any] = {"path": str(file_path), "ok": True}
                if not file_path.is_file():
                    file_report["ok"] = False
                    file_report["detail"] = "missing"
                else:
                    try:
                        actual_digest = _sha256_file(file_path)
                        file_report["sha256"] = actual_digest
                    except OSError as exc:
                        actual_digest = ""
                        file_report["ok"] = False
                        file_report["detail"] = f"unreadable: {exc}"
                    if file_report["ok"] and expected_digest and actual_digest != expected_digest:
                        file_report["ok"] = False
                        file_report["detail"] = "digest mismatch (hook config was modified or overwritten)"
                    if file_report["ok"] and marker:
                        try:
                            text = file_path.read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            text = ""
                        if marker not in text:
                            file_report["ok"] = False
                            file_report["detail"] = f"missing enforcement marker {marker!r} (hook stripped)"
                if not file_report["ok"]:
                    harness_report["ok"] = False
                harness_report["files"].append(file_report)
        if not harness_report["ok"]:
            report["ok"] = False
        report["harnesses"][harness_name] = harness_report
    if not report["harnesses"] and _hooks_appear_installed(base):
        report["ok"] = False
        report["detail"] = "manifest contains no harness entries but Dmint hooks are present"
    return report


def ensure_harness_policy_file(
    workspace_dir: Path,
    harness: str,
    *,
    extra_templates: list[str] | None = None,
    force: bool = False,
) -> Path:
    """Ensure `.dmint/policies/<harness>.policy.json` exists with all built-in tools for that harness."""
    norm = normalize_harness_name(harness)
    policies_dir = workspace_dir.resolve() / ".dmint" / "policies"
    policies_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    target_path = policies_dir / f"{norm}.policy.json"

    if not target_path.exists() or force:
        combined_rules: list[dict[str, Any]] = []
        if norm in HARNESS_TEMPLATES:
            combined_rules.extend(get_harness_template_dict(norm).get("rules", []))
        else:
            for base_tpl in ("shell", "filesystem"):
                combined_rules.extend(get_template_dict(base_tpl).get("rules", []))

        for tpl_name in extra_templates or []:
            clean_tpl = tpl_name.strip().lower()
            if clean_tpl and clean_tpl not in ("shell", "filesystem", norm):
                tpl_dict = get_template_dict(clean_tpl)
                combined_rules.extend(tpl_dict.get("rules", []))

        merged = deduplicate_policy_dict({"rules": combined_rules, "strict_arguments": False})
        target_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")

    return target_path


def ensure_local_dmint_environment(
    workspace_dir: Path | None = None,
    *,
    policy_path: Path | None = None,
    templates: list[str] | None = None,
    harnesses: list[str] | None = None,
    force_policy: bool = False,
    create_signing_key: bool = True,
) -> dict[str, Any]:
    """Ensure .dmint/ keys, approval DB path, starter policy.json, and per-harness policies exist."""
    base = (workspace_dir or Path.cwd()).resolve()
    dmint_dir = base / ".dmint"
    dmint_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(str(dmint_dir), 0o700)
    except OSError:
        pass

    signing_key_path = dmint_dir / "signing.key"
    trusted_issuer_path = dmint_dir / "trusted_issuer.json"
    integrity_key_path = dmint_dir / "integrity.key"
    db_path = dmint_dir / "approvals.sqlite3"
    target_policy_path = (policy_path or (base / "policy.json")).resolve()

    has_public_issuer = bool(load_trusted_issuers_from_public_sources(base))
    if create_signing_key and not has_public_issuer and not signing_key_path.exists():
        generated_priv = Ed25519PrivateKey.generate()
        write_private_key_atomic(signing_key_path, generated_priv)
        try:
            trusted_issuer_path.write_text(
                json.dumps(
                    {
                        "issuer_id": "dmint-authority",
                        "public_key_hex": public_key_hex(generated_priv.public_key()),
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        except OSError:
            pass
    elif signing_key_path.exists() and not trusted_issuer_path.exists():
        try:
            existing_pub = load_private_key_from_file(signing_key_path).public_key()
            trusted_issuer_path.write_text(
                json.dumps(
                    {
                        "issuer_id": "dmint-authority",
                        "public_key_hex": public_key_hex(existing_pub),
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        except Exception:
            pass

    if not integrity_key_path.exists():
        write_integrity_key_atomic(integrity_key_path, os.urandom(32))

    chosen_templates = templates or ["shell", "filesystem"]
    harness_policies: dict[str, Path] = {}
    target_harnesses = [normalize_harness_name(h) for h in (harnesses or []) if h.strip().lower() != "generic"]
    for h_norm in target_harnesses:
        harness_policies[h_norm] = ensure_harness_policy_file(
            base,
            h_norm,
            extra_templates=chosen_templates,
            force=force_policy,
        )

    if not target_policy_path.exists() or force_policy:
        combined_rules: list[dict[str, Any]] = []
        for tpl_name in chosen_templates:
            tpl_dict = get_template_dict(tpl_name)
            combined_rules.extend(tpl_dict.get("rules", []))
        for h_norm in target_harnesses:
            if h_norm in HARNESS_TEMPLATES:
                combined_rules.extend(get_harness_template_dict(h_norm).get("rules", []))
        merged_policy = deduplicate_policy_dict({"rules": combined_rules, "strict_arguments": False})
        target_policy_path.parent.mkdir(parents=True, exist_ok=True)
        target_policy_path.write_text(json.dumps(merged_policy, indent=2) + "\n", encoding="utf-8")

    return {
        "dmint_dir": dmint_dir,
        "signing_key": signing_key_path,
        "integrity_key": integrity_key_path,
        "db_path": db_path,
        "policy_path": target_policy_path,
        "harness_policies": harness_policies,
    }


def _dejson(val: Any) -> Any:
    """Parse JSON-stringified parameter values (used by Cline VS Code extension and Cursor MCP hooks)."""
    if isinstance(val, str):
        stripped = val.strip()
        if (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        ):
            try:
                return json.loads(stripped)
            except Exception:
                return val
    return val


def _normalize_workspace_path(raw_path: str, workspace_dir: Path | None = None) -> str:
    """Convert workspace paths (including relative symlinks and '..' segments) to canonical relative POSIX paths."""
    clean = raw_path.strip()
    if not clean:
        return clean
    base = (workspace_dir or Path.cwd()).resolve()
    # Resolve both absolute paths and concrete relative paths (without glob wildcards) via os.path.realpath / Path.resolve()
    if "*" not in clean and "?" not in clean:
        try:
            p = Path(clean)
            candidate = p if p.is_absolute() else (base / p)
            resolved = candidate.resolve()
            try:
                rel = resolved.relative_to(base)
                rel_str = rel.as_posix()
                return rel_str if rel_str != "." else "*"
            except ValueError:
                return resolved.as_posix()
        except Exception:
            pass
    while clean.startswith("./"):
        clean = clean[2:]
    return clean or "*"


def _split_compound_shell_commands(cmd: str) -> list[str]:
    """Split a compound shell command on unquoted &&, ||, ;, |, or newline operators."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            buf.append(ch)
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if cmd[i : i + 2] in ("&&", "||", "|&"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 2
                continue
            if ch in (";", "|", "\n", "\r"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue
            if ch == "&" and cmd[i : i + 2] not in ("&&", "&>") and (i == 0 or cmd[i - 1] not in (">", "<", "&")):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments if segments else ([cmd.strip()] if cmd.strip() else [])


def _extract_patch_paths(patch_text: str, workspace_dir: Path | None = None) -> list[str]:
    """Extract all file paths from Codex / OpenCode / Cline unified patch headers."""
    paths: list[str] = []
    for match in _PATCH_HEADER_RE.finditer(patch_text):
        raw_p = match.group(1).strip()
        if raw_p:
            norm_p = _normalize_workspace_path(raw_p, workspace_dir)
            if norm_p not in paths:
                paths.append(norm_p)
    return paths


def _extract_all_paths_from_args(args: Mapping[str, Any], workspace_dir: Path | None = None) -> list[str]:
    """Extract one or more target file paths from tool arguments (including patch bodies and Cline file arrays)."""
    collected: list[str] = []
    custom_keys = _custom_path_arg_keys()

    # 1. Check unified patch text (OpenCode patchText, Codex/Cline input/patch/command)
    for patch_key in ("patchText", "patch", "diff", "input", "command"):
        pval = _dejson(args.get(patch_key))
        if isinstance(pval, str) and "*** " in pval:
            for pp in _extract_patch_paths(pval, workspace_dir):
                if pp not in collected:
                    collected.append(pp)

    # 2. Check multi-file list fields (Cline read_files: {files: [{path: ...}]}, paths: [...], file_paths: [...])
    for list_key in ("files", "paths", "file_paths", "edits", "replacements", "changes"):
        lval = _dejson(args.get(list_key))
        if isinstance(lval, list):
            for item in lval:
                item_parsed = _dejson(item)
                if isinstance(item_parsed, str) and item_parsed.strip():
                    np = _normalize_workspace_path(item_parsed, workspace_dir)
                    if np not in collected:
                        collected.append(np)
                elif isinstance(item_parsed, Mapping):
                    for k in ("path", "file_path", "filePath", *custom_keys):
                        sub = item_parsed.get(k)
                        if isinstance(sub, str) and sub.strip():
                            np = _normalize_workspace_path(sub, workspace_dir)
                            if np not in collected:
                                collected.append(np)

    # 3. Check standard and operator-declared single-path keys
    for key in (*_DEFAULT_PATH_ARG_KEYS, *custom_keys):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            np = _normalize_workspace_path(val, workspace_dir) if key not in ("url", "uri") else val.strip()
            if np not in collected:
                collected.append(np)

    return collected


def _extract_path_from_args(args: Mapping[str, Any], workspace_dir: Path | None = None) -> str | NoResource:
    paths = _extract_all_paths_from_args(args, workspace_dir)
    return paths[0] if paths else "*"


def _extract_fs_resource(
    args: Mapping[str, Any],
    workspace_dir: Path | None,
    explicit_resource: str | NoResource | None,
    *,
    fail_closed: bool,
) -> str | NoResource:
    """Resolve a filesystem resource, optionally refusing to synthesize a wildcard.

    ``fail_closed`` is used for path-bearing actions (read/write/delete/mkdir) where
    an empty extraction result would otherwise let an unrecognized argument key match
    a wildcard ALLOW rule.
    """
    if explicit_resource is not None:
        return explicit_resource
    paths = _extract_all_paths_from_args(args, workspace_dir)
    if paths:
        return paths[0]
    return NO_RESOURCE if fail_closed else "*"


def _extract_all_commands_from_args(args: Mapping[str, Any], payload: Mapping[str, Any]) -> list[str]:
    """Extract one or more shell command strings from tool arguments (including Cline run_commands arrays)."""
    commands: list[str] = []

    # Cline run_commands uses {"commands": [...]}
    raw_cmds = _dejson(args.get("commands"))
    if isinstance(raw_cmds, list):
        for item in raw_cmds:
            item_parsed = _dejson(item)
            if isinstance(item_parsed, str) and item_parsed.strip():
                commands.append(item_parsed.strip())
            elif isinstance(item_parsed, Mapping):
                c_str = item_parsed.get("command") or item_parsed.get("cmd")
                if isinstance(c_str, str) and c_str.strip():
                    commands.append(c_str.strip())

    for key in ("command", "command_line", "cmd", "script", "shell_command", "chars"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            c_clean = val.strip()
            if c_clean not in commands:
                commands.append(c_clean)
        elif isinstance(val, list) and val:
            if len(val) >= 3 and val[0] in ("bash", "sh", "zsh", "/bin/bash", "/bin/sh") and val[1] in ("-c", "-lc"):
                c_clean = str(val[2]).strip()
            else:
                c_clean = " ".join(str(x) for x in val).strip()
            if c_clean and c_clean not in commands:
                commands.append(c_clean)

    for top_key in ("command", "command_line"):
        top_cmd = payload.get(top_key)
        if isinstance(top_cmd, str) and top_cmd.strip():
            c_clean = top_cmd.strip()
            if c_clean not in commands:
                commands.append(c_clean)
        elif isinstance(top_cmd, list) and top_cmd:
            if (
                len(top_cmd) >= 3
                and top_cmd[0] in ("bash", "sh", "zsh", "/bin/bash", "/bin/sh")
                and top_cmd[1] in ("-c", "-lc")
            ):
                c_clean = str(top_cmd[2]).strip()
            else:
                c_clean = " ".join(str(x) for x in top_cmd).strip()
            if c_clean and c_clean not in commands:
                commands.append(c_clean)

    return commands


def _extract_command_from_args(args: Mapping[str, Any], payload: Mapping[str, Any]) -> str:
    cmds = _extract_all_commands_from_args(args, payload)
    return cmds[0] if cmds else ""


def _unpack_harness_envelope(
    payload: Mapping[str, Any],
) -> tuple[str, dict[str, Any], Path | None]:
    """Unpack harness-specific outer envelopes (Windsurf Cascade, Cline VS Code/CLI, Cursor events)."""
    detected_ws: Path | None = None
    ws_roots = payload.get("workspaceRoots") or payload.get("workspace_roots")
    if isinstance(ws_roots, list) and ws_roots and isinstance(ws_roots[0], str) and ws_roots[0].strip():
        try:
            detected_ws = Path(ws_roots[0].strip()).resolve()
        except Exception:
            detected_ws = None

    # 1. Windsurf Cascade envelope: {"agent_action_name": "pre_run_command", "tool_info": {...}}
    agent_action = payload.get("agent_action_name")
    if isinstance(agent_action, str) and agent_action.strip():
        tool_info = payload.get("tool_info")
        info_dict: dict[str, Any] = dict(tool_info) if isinstance(tool_info, Mapping) else {}
        if agent_action.strip() == "pre_mcp_tool_use":
            server_name = str(info_dict.get("mcp_server_name") or "mcp").strip()
            mcp_tool = str(info_dict.get("mcp_tool_name") or "execute").strip()
            mcp_args = info_dict.get("mcp_tool_arguments")
            args_out = dict(mcp_args) if isinstance(mcp_args, Mapping) else dict(info_dict)
            args_out["_mcp_server_name"] = server_name
            args_out["_mcp_tool_name"] = mcp_tool
            return "pre_mcp_tool_use", args_out, detected_ws
        return agent_action.strip(), info_dict, detected_ws

    # 2. Cline VS Code extension envelope: {"preToolUse": {"toolName": "...", "parameters": {...}}}
    cline_ext = payload.get("preToolUse")
    if isinstance(cline_ext, Mapping):
        t_name = str(
            cline_ext.get("toolName")
            or cline_ext.get("tool_name")
            or cline_ext.get("tool")
            or cline_ext.get("name")
            or ""
        ).strip()
        raw_params = _dejson(cline_ext.get("parameters") or cline_ext.get("input") or {})
        params_dict: dict[str, Any] = {}
        if isinstance(raw_params, Mapping):
            params_dict = {str(k): _dejson(v) for k, v in raw_params.items()}
        return t_name, params_dict, detected_ws

    # 3. Cline CLI / SDK envelope: {"tool_call": {"name": "...", "input": {...}}}
    cline_cli = payload.get("tool_call")
    if isinstance(cline_cli, Mapping):
        t_name = str(cline_cli.get("name") or cline_cli.get("tool_name") or "").strip()
        raw_in = _dejson(cline_cli.get("input") or cline_cli.get("parameters") or {})
        in_dict: dict[str, Any] = {}
        if isinstance(raw_in, Mapping):
            in_dict = {str(k): _dejson(v) for k, v in raw_in.items()}
        return t_name, in_dict, detected_ws

    # 4. Cursor specific hook events (beforeShellExecution, beforeReadFile, beforeTabFileRead, beforeMCPExecution, subagentStart)
    hook_event = str(payload.get("hook_event_name") or "").strip()
    if hook_event == "beforeMCPExecution":
        server_name = str(payload.get("mcp_server_name") or "mcp").strip()
        mcp_tool = str(payload.get("tool_name") or "execute").strip()
        raw_ti = _dejson(payload.get("tool_input") or {})
        ti_dict = dict(raw_ti) if isinstance(raw_ti, Mapping) else {}
        ti_dict["_mcp_server_name"] = server_name
        ti_dict["_mcp_tool_name"] = mcp_tool
        return "beforeMCPExecution", ti_dict, detected_ws

    if hook_event in (
        "beforeShellExecution",
        "beforeReadFile",
        "beforeTabFileRead",
        "subagentStart",
    ) and not payload.get("tool_name"):
        args_copy: dict[str, Any] = {}
        for k in ("command", "cwd", "file_path", "subagent_type", "task", "subagent_model"):
            if k in payload:
                args_copy[k] = payload[k]
        return hook_event, args_copy, detected_ws

    # 5. Standard Claude Code / Codex / OpenCode / Cursor preToolUse / Generic envelope
    raw_tool_name = (
        payload.get("tool_name") or payload.get("tool") or payload.get("name") or payload.get("capability") or ""
    )
    if not isinstance(raw_tool_name, str) or not raw_tool_name.strip():
        if "command" in payload or "command_line" in payload:
            raw_tool_name = "shell.execute"
        elif "file_path" in payload:
            raw_tool_name = "beforeReadFile"
        else:
            raise ValueError("Hook payload missing 'tool_name' or 'tool' field")

    raw_args = (
        _dejson(payload.get("tool_input"))
        if payload.get("tool_input") is not None
        else _dejson(payload.get("arguments"))
        if payload.get("arguments") is not None
        else _dejson(payload.get("args"))
        if payload.get("args") is not None
        else _dejson(payload.get("input"))
        if payload.get("input") is not None
        else {}
    )
    args: dict[str, Any] = dict(raw_args) if isinstance(raw_args, Mapping) else {}
    return raw_tool_name.strip(), args, detected_ws


def normalize_harness_payload(
    payload: Mapping[str, Any],
    *,
    policy: Policy | None = None,
    workspace_dir: Path | None = None,
) -> tuple[str, str, str | NoResource, dict[str, Any]]:
    """Normalize a tool-call payload from Claude Code, Codex, OpenCode, Cursor, Windsurf, Cline, or generic JSON.

    Returns:
        (tool, action, resource, normalized_arguments)
    """
    clean_name, args, detected_ws = _unpack_harness_envelope(payload)
    eff_ws = workspace_dir or detected_ws

    explicit_res = payload.get("resource")
    explicit_resource: str | NoResource | None = (
        explicit_res.strip() if isinstance(explicit_res, str) and explicit_res.strip() else None
    )

    lower_name = clean_name.lower()

    # 1a. Cursor HTTP MCP prefix: "MCP:<tool_name>"
    if clean_name.startswith("MCP:"):
        mcp_action = clean_name.split(":", 1)[1].strip() or "execute"
        res = explicit_resource or _extract_path_from_args(args, eff_ws)
        return "mcp", mcp_action, res, args

    # 1b. MCP-prefixed tools in Claude Code / Codex / OpenCode: mcp__<server>__<tool>
    if clean_name.startswith("mcp__"):
        parts = clean_name.split("__", 2)
        if len(parts) == 3 and parts[1] and parts[2]:
            server_id, mcp_action = parts[1], parts[2]
            res = explicit_resource or _extract_path_from_args(args, eff_ws)
            if policy is not None and any(
                r.tool == "mcp" and r.action == f"{server_id}.{mcp_action}" for r in policy.rules
            ):
                return "mcp", f"{server_id}.{mcp_action}", res, args
            return server_id, mcp_action, res, args

    # 1c. Cline use_mcp_tool / Cursor beforeMCPExecution / Windsurf pre_mcp_tool_use
    if lower_name in ("use_mcp_tool", "beforemcpexecution", "pre_mcp_tool_use"):
        server_id = str(args.get("server_name") or args.get("_mcp_server_name") or "mcp").strip()
        mcp_action = str(args.get("tool_name") or args.get("_mcp_tool_name") or "execute").strip()
        sub_args = _dejson(args.get("arguments") if "arguments" in args else args)
        merged_args = {
            k: v
            for k, v in (dict(sub_args) if isinstance(sub_args, Mapping) else dict(args)).items()
            if not str(k).startswith("_mcp_")
        }
        res = explicit_resource or _extract_path_from_args(merged_args, eff_ws)
        if policy is not None:
            if any(r.tool == server_id and r.action == mcp_action for r in policy.rules):
                return server_id, mcp_action, res, merged_args
            if any(r.tool == "mcp" and r.action == f"{server_id}.{mcp_action}" for r in policy.rules):
                return "mcp", f"{server_id}.{mcp_action}", res, merged_args
            if "." in mcp_action:
                s_part, _, a_part = mcp_action.partition(".")
                if any(r.tool == s_part and r.action == a_part for r in policy.rules):
                    return s_part, a_part, res, merged_args
        return clean_name, "execute", res, merged_args

    # 2. Explicit dotted capability: e.g. "shell.execute", "filesystem.read_file", "postgres.select"
    if "." in clean_name:
        tool_part, _, action_part = clean_name.partition(".")
        if tool_part == "shell":
            cmd_str = explicit_resource or _extract_command_from_args(args, payload)
            if cmd_str and "command" not in args:
                args["command"] = cmd_str
            return tool_part, action_part, (cmd_str or NO_RESOURCE), args
        if tool_part == "filesystem":
            f_res = _extract_fs_resource(
                args,
                eff_ws,
                explicit_resource,
                fail_closed=action_part in _FAIL_CLOSED_FS_ACTIONS,
            )
            return tool_part, action_part, f_res, args
        res_val = explicit_resource if explicit_resource is not None else _extract_path_from_args(args, eff_ws)
        return tool_part, action_part, res_val, args

    # 3. Shell / Terminal tools (Bash, PowerShell, exec_command, run_commands, pre_run_command, beforeShellExecution)
    if lower_name in _SHELL_TOOL_NAMES:
        cmd_str = explicit_resource or _extract_command_from_args(args, payload)
        if cmd_str and "command" not in args:
            args["command"] = cmd_str
        return "shell", "execute", (cmd_str if cmd_str else NO_RESOURCE), args

    # 4. Filesystem Read tools (Read, read_file, read_files, pre_read_code, beforeReadFile)
    if lower_name in _FS_READ_TOOL_NAMES:
        f_res = _extract_fs_resource(args, eff_ws, explicit_resource, fail_closed=True)
        return "filesystem", "read_file", f_res, args

    # 5. Filesystem Write / Edit tools (Write, Edit, MultiEdit, apply_patch, editor, pre_write_code)
    if lower_name in _FS_WRITE_TOOL_NAMES:
        f_res = _extract_fs_resource(args, eff_ws, explicit_resource, fail_closed=True)
        return "filesystem", "write_file", f_res, args

    # 6. Filesystem Delete tools
    if lower_name in _FS_DELETE_TOOL_NAMES:
        f_res = _extract_fs_resource(args, eff_ws, explicit_resource, fail_closed=True)
        return "filesystem", "delete_file", f_res, args

    # 7. Filesystem List / Search tools (LS, Glob, Grep, list_directory, search_files)
    if lower_name in _FS_LIST_TOOL_NAMES:
        f_res = explicit_resource or _extract_path_from_args(args, eff_ws)
        return "filesystem", "list_directory", f_res, args

    # 8. Filesystem Mkdir tools
    if lower_name in _FS_MKDIR_TOOL_NAMES:
        f_res = _extract_fs_resource(args, eff_ws, explicit_resource, fail_closed=True)
        return "filesystem", "create_directory", f_res, args

    # 9. Subagent / Task / Skill / Web / Session built-in tools
    action_str = str(payload.get("action", "execute")).strip() or "execute"
    if lower_name in ("subagentstart", "task", "agent"):
        sub_res = explicit_resource or str(args.get("subagent_type") or args.get("description") or "*").strip() or "*"
        return clean_name, action_str, sub_res, args

    res_fallback = explicit_resource if explicit_resource is not None else _extract_path_from_args(args, eff_ws)
    return clean_name, action_str, res_fallback, args


def _evaluate_dual_policy(
    policy: Policy,
    *,
    norm_req: ToolRequest,
    native_tool_name: str,
) -> tuple[Decision, str | None]:
    """Evaluate policy against both canonical capability (e.g. shell.execute) and native tool name (e.g. Bash.execute).

    Enforces strict Dmint precedence across all matching rules:
      1. DENY overrides everything
      2. APPROVAL_REQUIRED overrides ALLOW
      3. ALLOW if at least one rule matched
      4. Default DENY (DMT_DEFAULT_DENY) if no rule matched
    """
    candidates = [norm_req]
    clean_native = native_tool_name.strip()
    if clean_native and "." not in clean_native and not clean_native.startswith("mcp__"):
        if (clean_native, "execute") != (norm_req.tool, norm_req.action):
            candidates.append(
                ToolRequest(
                    request_id=norm_req.request_id,
                    agent_id=norm_req.agent_id,
                    tool=clean_native,
                    action="execute",
                    resource=norm_req.resource,
                    arguments=thaw_json(norm_req.arguments),
                    context=norm_req.context,
                )
            )

    decisions: list[tuple[Decision, str | None]] = []
    for cand in candidates:
        has_match = any(r.matches_tool_action(cand) and r.matches(cand) for r in policy.rules)
        dec, code = policy.evaluate_detailed(cand)
        if has_match or code != "DMT_DEFAULT_DENY":
            decisions.append((dec, code))

    if not decisions:
        return Decision.DENY, "DMT_DEFAULT_DENY"

    for dec, code in decisions:
        if dec is Decision.DENY:
            return Decision.DENY, code
    for dec, code in decisions:
        if dec is Decision.APPROVAL_REQUIRED:
            return Decision.APPROVAL_REQUIRED, code
    return decisions[0]


def _invalid_hook_payload_result(harness: str, detail: str) -> dict[str, Any]:
    """Build a structured fail-closed DENY for a malformed or unrecognized hook envelope."""
    reason = (
        "Dmint DENY [DMT_HOOK_PAYLOAD_INVALID]: malformed or unrecognized hook payload "
        f"({detail}). The tool call is blocked."
    )
    return _build_hook_result(
        harness=harness,
        decision=Decision.DENY,
        code="DMT_HOOK_PAYLOAD_INVALID",
        tool="unknown",
        action="unknown",
        resource=None,
        reason=reason,
    )


def evaluate_hook_request(
    payload: Mapping[str, Any],
    *,
    harness: str = "claude-code",
    policy_path: Path | str = "policy.json",
    db_path: Path | str | None = None,
    agent_id: str | None = None,
    deployment_epoch: str | None = None,
    workspace_dir: Path | None = None,
    mode: str | None = None,
    log_level: str | None = None,
    audit_log_path: Path | str | None = None,
) -> dict[str, Any]:
    """Evaluate a pre-tool hook event deterministically against policy and approval store."""
    import time as _time

    _t0 = _time.perf_counter()
    norm_harness = normalize_harness_name(harness)
    try:
        if not isinstance(payload, Mapping):
            raise TypeError("hook payload must be a JSON object")
        raw_native_tool, unpacked_args, detected_ws = _unpack_harness_envelope(payload)
    except (ValueError, KeyError, TypeError) as exc:
        return _invalid_hook_payload_result(norm_harness, str(exc) or type(exc).__name__)
    inferred_ws: Path | None = None
    if workspace_dir is None and detected_ws is None and db_path is not None:
        db_p = Path(db_path).resolve()
        if db_p.parent.name == ".dmint":
            inferred_ws = db_p.parent.parent
    base = (workspace_dir or detected_ws or inferred_ws or Path.cwd()).resolve()

    p_path = Path(policy_path)
    if not p_path.is_absolute():
        p_path = (base / p_path).resolve()
    if not p_path.exists():
        # Fall back to dedicated per-harness policy file if default policy.json was not created
        harness_p = get_harness_policy_path(base, norm_harness)
        if harness_p.exists():
            p_path = harness_p

    policy = Policy.from_file(p_path)
    try:
        tool, action, resource, arguments = normalize_harness_payload(
            payload,
            policy=policy,
            workspace_dir=base,
        )
    except (ValueError, KeyError, TypeError) as exc:
        return _invalid_hook_payload_result(norm_harness, str(exc) or type(exc).__name__)
    if not isinstance(tool, str) or not tool.strip() or not isinstance(action, str) or not action.strip():
        return _invalid_hook_payload_result(norm_harness, "envelope did not resolve to a tool and action")

    # Multi-resource / batch & compound shell command inspection (prevents smuggling a denied file/command)
    candidate_resources: list[str | NoResource] = [resource]
    full_shell_lines: list[str] = []
    if tool == "shell":
        raw_cmds = _extract_all_commands_from_args(unpacked_args, payload)
        if not raw_cmds and isinstance(resource, str) and resource:
            raw_cmds = [resource]
        expanded_cmds: list[str | NoResource] = []
        for rc in raw_cmds:
            full_shell_lines.append(rc)
            sub_segs = _split_compound_shell_commands(rc)
            for seg in sub_segs:
                if seg not in expanded_cmds:
                    expanded_cmds.append(seg)
        if expanded_cmds:
            candidate_resources = expanded_cmds
    elif tool == "filesystem" and action in ("read_file", "write_file", "delete_file"):
        all_paths = _extract_all_paths_from_args(unpacked_args, base)
        if len(all_paths) > 1:
            candidate_resources = list(all_paths)

    effective_agent = agent_id or str(payload.get("agent_id") or f"{norm_harness}-agent").strip()
    hook_event_name = str(payload.get("hook_event_name") or payload.get("agent_action_name") or "PreToolUse")

    eff_mode = (mode or os.environ.get("DMINT_MODE") or "enforce").strip().lower()
    if eff_mode not in ("enforce", "shadow"):
        eff_mode = "enforce"
    if eff_mode == "shadow":
        print("[DMINT SHADOW MODE - NOT BLOCKING]", file=sys.stderr)

    def _finish_hook(
        *,
        final_dec: Decision,
        final_code: str,
        final_reason: str,
        final_apr_id: str | None = None,
        final_consumed: bool = False,
        shadow_blocked: bool = False,
        orig_dec: Decision | None = None,
    ) -> dict[str, Any]:
        from dmint.core.audit import AuditLogger

        lat_ms = (_time.perf_counter() - _t0) * 1000.0
        target_audit = Path(audit_log_path).resolve() if audit_log_path else (base / ".dmint" / "audit.jsonl")
        try:
            alog = AuditLogger(log_path=target_audit, min_level=log_level)
            logged_dec = "CONSUMED" if final_consumed else (orig_dec.value if orig_dec is not None else final_dec.value)
            alog.log_event(
                decision=logged_dec,
                tool=tool,
                action=action,
                resource=resource if isinstance(resource, str) else None,
                code=final_code,
                harness=norm_harness,
                agent_id=effective_agent,
                mode=eff_mode,
                shadow_would_block=shadow_blocked,
                approval_id=final_apr_id,
                latency_ms=lat_ms,
                arguments=arguments,
                details={"native_tool": raw_native_tool, "policy_file": str(p_path.name)},
            )
        except Exception:
            pass
        return _build_hook_result(
            harness=norm_harness,
            decision=final_dec,
            code=final_code,
            tool=tool,
            action=action,
            resource=resource if isinstance(resource, str) else None,
            reason=final_reason,
            approval_id=final_apr_id,
            consumed_approval=final_consumed,
            hook_event_name=hook_event_name,
            mode=eff_mode,
            shadow_would_block=shadow_blocked,
        )

    # H-01: a path-bearing filesystem call whose arguments yielded no path must never
    # be evaluated as "*" (which a wildcard ALLOW rule would match). Fail closed before
    # policy evaluation so an unrecognized argument key cannot bypass the policy.
    if tool == "filesystem" and action in _FAIL_CLOSED_FS_ACTIONS and resource is NO_RESOURCE:
        return _finish_hook(
            final_dec=Decision.DENY,
            final_code="DMT_ARG_EXTRACTION_EMPTY",
            final_reason=(
                f"Dmint DENY [DMT_ARG_EXTRACTION_EMPTY]: {tool}.{action} request has no extractable "
                "path argument, so it cannot match a wildcard policy rule. Declare custom path "
                "parameter names with DMINT_HOOK_PATH_KEYS if this harness uses non-standard keys."
            ),
        )

    chosen_req: ToolRequest | None = None
    decision = Decision.ALLOW
    code: str | None = "DMT_ALLOWED"

    # First check full unsplit shell lines against explicit DENY rules (e.g. "* | sh", "* | bash", "* *.env*")
    for full_line in full_shell_lines:
        full_req = ToolRequest(
            request_id=new_request_id(),
            agent_id=effective_agent,
            tool=tool,
            action=action,
            resource=full_line,
            arguments=thaw_json(arguments),
            context=TrustedContext({}),
        )
        f_dec, f_code = _evaluate_dual_policy(
            policy,
            norm_req=full_req,
            native_tool_name=raw_native_tool,
        )
        if f_dec is Decision.DENY and f_code == "DMT_POLICY_DENIED":
            chosen_req = full_req
            decision, code = f_dec, f_code
            break

    if chosen_req is None:
        for res_item in candidate_resources:
            req_item = ToolRequest(
                request_id=new_request_id(),
                agent_id=effective_agent,
                tool=tool,
                action=action,
                resource=res_item,
                arguments=thaw_json(arguments),
                context=TrustedContext({}),
            )
            item_dec, item_code = _evaluate_dual_policy(
                policy,
                norm_req=req_item,
                native_tool_name=raw_native_tool,
            )
            if chosen_req is None:
                chosen_req = req_item
                decision, code = item_dec, item_code
            elif item_dec is Decision.DENY:
                chosen_req = req_item
                decision, code = item_dec, item_code
                break
            elif item_dec is Decision.APPROVAL_REQUIRED and decision is Decision.ALLOW:
                chosen_req = req_item
                decision, code = item_dec, item_code

    assert chosen_req is not None
    # Preserve the full original resource string on APPROVAL_REQUIRED so retry fingerprints match 1:1
    if decision is Decision.APPROVAL_REQUIRED and isinstance(resource, str) and chosen_req.resource != resource:
        req = ToolRequest(
            request_id=chosen_req.request_id,
            agent_id=effective_agent,
            tool=tool,
            action=action,
            resource=resource,
            arguments=thaw_json(arguments),
            context=TrustedContext({}),
        )
    else:
        req = chosen_req
        resource = req.resource
    res_display = resource if isinstance(resource, str) else "(none)"
    capability_id = f"{tool}.{action}"

    if decision is Decision.ALLOW:
        reason = f"Dmint ALLOW: {capability_id} on '{res_display}'"
        return _finish_hook(
            final_dec=Decision.ALLOW,
            final_code=code or "DMT_ALLOWED",
            final_reason=reason,
        )

    if eff_mode == "shadow":
        orig_code = code or ("DMT_POLICY_DENIED" if decision is Decision.DENY else "DMT_APPROVAL_REQUIRED")
        reason = (
            f"Dmint SHADOW ALLOW (would {decision.value} [{orig_code}]): "
            f"{capability_id} on '{res_display}' logged to audit.jsonl"
        )
        return _finish_hook(
            final_dec=Decision.ALLOW,
            final_code=orig_code,
            final_reason=reason,
            shadow_blocked=True,
            orig_dec=decision,
        )

    if decision is Decision.DENY:
        err_code = code or "DMT_POLICY_DENIED"
        reason = f"Dmint DENY [{err_code}]: {capability_id} on '{res_display}' is blocked by policy."
        return _finish_hook(
            final_dec=Decision.DENY,
            final_code=err_code,
            final_reason=reason,
        )

    # Decision.APPROVAL_REQUIRED: Check or persist in SQLiteApprovalStore
    env_paths = ensure_local_dmint_environment(base, policy_path=p_path, create_signing_key=False)
    target_db = Path(db_path).resolve() if db_path else env_paths["db_path"]
    target_epoch = deployment_epoch or os.environ.get("DMINT_DEPLOYMENT_EPOCH", "default")

    integrity_key: bytes | Path | str | None = None
    if not os.environ.get("DMINT_INTEGRITY_KEY") and not os.environ.get("DMINT_INTEGRITY_KEY_FILE"):
        if (target_db.parent / "integrity.key").exists():
            integrity_key = target_db.parent / "integrity.key"
        elif env_paths["integrity_key"].exists():
            integrity_key = env_paths["integrity_key"]

    now = datetime.now(timezone.utc)
    prov = PolicyProvenance("v1", policy_digest(policy), now)
    integration_id = f"hook-{norm_harness}"

    store = SQLiteApprovalStore(
        target_db,
        deployment_epoch=target_epoch,
        integrity_key=integrity_key,
        clock=lambda: now,
    )
    try:
        store.set_authoritative_policy(policy, prov)
        candidate_fp = request_binding_fingerprint(
            req,
            integration_id=integration_id,
            capability_id=capability_id,
        )
        matched = store.get_approved_assertion_for_request(
            request_fingerprint=candidate_fp,
            principal_id=effective_agent,
            integration_id=integration_id,
        )
        if matched is not None:
            approved_rec, assertion = matched
            signing_key_file = env_paths["signing_key"]
            issuer_key = assertion.issuer
            trusted_issuers: dict[str, Any] = dict(
                load_trusted_issuers_from_public_sources(base, extra_issuer_ids=(issuer_key,))
            )
            strict_pub_only = os.environ.get("DMINT_STRICT_PUBLIC_KEY_ONLY", "").lower() in ("1", "true", "yes")
            if not trusted_issuers and not strict_pub_only:
                if signing_key_file.exists():
                    priv = load_private_key_from_file(signing_key_file)
                    pub = priv.public_key()
                    trusted_issuers[issuer_key] = pub
                    trusted_issuers["dmint-cli"] = pub
                    trusted_issuers["dmint-authority"] = pub
                    trusted_issuers["dmint-dashboard"] = pub
                default_key_file = Path.home() / ".config" / "dmint" / "signing.key"
                if default_key_file.exists() and not signing_key_file.exists():
                    try:
                        priv_def = load_private_key_from_file(default_key_file)
                        trusted_issuers[issuer_key] = priv_def.public_key()
                    except Exception:
                        pass

            if approved_rec.policy_provenance.policy_digest != prov.policy_digest:
                try:
                    store.invalidate_approved(approved_rec, reason="policy provenance changed")
                except Exception:
                    pass
            elif trusted_issuers:
                from dmint.core.errors import ApprovalConsumedError, ApprovalError

                verifier = ApprovalVerifier(
                    trusted_issuers=trusted_issuers,
                    audience=assertion.audience,
                    clock=lambda: now,
                )
                expected_req = ToolRequest(
                    request_id=approved_rec.request.request_id,
                    agent_id=effective_agent,
                    tool=tool,
                    action=action,
                    resource=resource,
                    arguments=thaw_json(arguments),
                    context=TrustedContext({}),
                )
                try:
                    store.consume_approved(
                        approval_id=approved_rec.approval_id,
                        credential=assertion,
                        expected_request=expected_req,
                        verifier=verifier,
                        now=now,
                    )
                    reason = (
                        f"Dmint ALLOW (Approved retry consumed single-use credential {approved_rec.approval_id}): "
                        f"{capability_id} on '{res_display}'"
                    )
                    return _finish_hook(
                        final_dec=Decision.ALLOW,
                        final_code="DMT_APPROVAL_CONSUMED_ALLOW",
                        final_reason=reason,
                        final_apr_id=approved_rec.approval_id,
                        final_consumed=True,
                    )
                except ApprovalConsumedError:
                    pass
                except ApprovalError as exc:
                    err_code = getattr(exc, "code", "DMT_APPROVAL_CREDENTIAL_INVALID")
                    return _finish_hook(
                        final_dec=Decision.DENY,
                        final_code=err_code,
                        final_reason=f"Dmint DENY [{err_code}]: {exc}",
                        final_apr_id=approved_rec.approval_id,
                    )

        # Otherwise persist pending approval record
        record = ApprovalRecord.create(
            request=req,
            integration_id=integration_id,
            capability_id=capability_id,
            policy_provenance=prov,
            created_at=now,
            expires_at=now + timedelta(minutes=15),
        )
        persisted = store.save_pending(record)
        notifier = WebhookNotifier(deployment_epoch=target_epoch)
        if notifier.is_configured:
            notifier.send_approval_required(persisted)

        approve_cmd = f"dmint approve {persisted.approval_id}"
        reason = (
            f"Dmint APPROVAL_REQUIRED [{persisted.approval_id}]: {capability_id} on '{res_display}' "
            f"requires human sign-off. To approve, run: `{approve_cmd}` (or use `dmint dashboard`), then retry."
        )
        return _finish_hook(
            final_dec=Decision.APPROVAL_REQUIRED,
            final_code="DMT_APPROVAL_REQUIRED",
            final_reason=reason,
            final_apr_id=persisted.approval_id,
        )
    finally:
        store.close()


def _build_hook_result(
    *,
    harness: str,
    decision: Decision,
    code: str,
    tool: str,
    action: str,
    resource: str | None,
    reason: str,
    approval_id: str | None = None,
    consumed_approval: bool = False,
    hook_event_name: str = "PreToolUse",
    mode: str = "enforce",
    shadow_would_block: bool = False,
) -> dict[str, Any]:
    dmint_meta: dict[str, Any] = {
        "decision": decision.value,
        "code": code,
        "tool": tool,
        "action": action,
        "resource": resource,
        "approval_id": approval_id,
        "consumed_approval": consumed_approval,
        "mode": mode,
        "shadow_would_block": shadow_would_block,
    }
    perm_map = {
        Decision.ALLOW: "allow",
        Decision.DENY: "deny",
        Decision.APPROVAL_REQUIRED: "ask",
    }
    if harness == "claude-code":
        harness_output: dict[str, Any] = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": perm_map[decision],
                "permissionDecisionReason": reason,
            },
            "dmint": dmint_meta,
        }
    elif harness == "codex":
        # OpenAI Codex CLI PreToolUse only enforces "allow" or "deny" (not "ask")
        codex_perm = "allow" if decision is Decision.ALLOW else "deny"
        harness_output = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": codex_perm,
                "permissionDecisionReason": reason,
            },
            "decision": "allow"
            if decision is Decision.ALLOW
            else ("approval_required" if decision is Decision.APPROVAL_REQUIRED else "deny"),
            "allow": decision is Decision.ALLOW,
            "permission": codex_perm,
            "permissionDecision": codex_perm,
            "permissionDecisionReason": reason,
            "code": code,
            "tool": tool,
            "action": action,
            "resource": resource,
            "reason": reason,
            "dmint": dmint_meta,
        }
        if approval_id:
            harness_output["approval_id"] = approval_id
    elif harness == "cursor":
        # Cursor preToolUse/beforeReadFile/subagentStart enforce "allow" | "deny";
        # beforeShellExecution/beforeMCPExecution also accept "ask", but fail-closed "deny"
        # ensures Dmint's cryptographic approval store (`dmint approve <id>`) is required.
        cursor_perm = "allow" if decision is Decision.ALLOW else "deny"
        harness_output = {
            "permission": cursor_perm,
            "user_message": reason,
            "agent_message": reason,
            "decision": perm_map[decision] if decision is not Decision.APPROVAL_REQUIRED else "approval_required",
            "allow": decision is Decision.ALLOW,
            "code": code,
            "tool": tool,
            "action": action,
            "resource": resource,
            "reason": reason,
            "dmint": dmint_meta,
        }
        if approval_id:
            harness_output["approval_id"] = approval_id
    elif harness == "cline":
        # Cline extension (.clinerules/hooks/PreToolUse) & CLI (.cline/hooks/PreToolUse.sh)
        # expect {"cancel": false} on allow and {"cancel": true, "errorMessage": "..."} on block.
        is_blocked = decision is not Decision.ALLOW
        harness_output = {
            "cancel": is_blocked,
            "decision": perm_map[decision] if decision is not Decision.APPROVAL_REQUIRED else "approval_required",
            "allow": not is_blocked,
            "permission": "allow" if not is_blocked else "deny",
            "code": code,
            "tool": tool,
            "action": action,
            "resource": resource,
            "reason": reason,
            "dmint": dmint_meta,
        }
        if is_blocked:
            harness_output["errorMessage"] = reason
        if approval_id:
            harness_output["approval_id"] = approval_id
    else:
        harness_output = {
            "decision": perm_map[decision] if decision is not Decision.APPROVAL_REQUIRED else "approval_required",
            "allow": decision is Decision.ALLOW,
            "permission": perm_map[decision],
            "permissionDecision": "allow" if decision is Decision.ALLOW else "deny",
            "code": code,
            "tool": tool,
            "action": action,
            "resource": resource,
            "reason": reason,
            "dmint": dmint_meta,
        }
        if approval_id:
            harness_output["approval_id"] = approval_id

    return {
        "decision": decision.value,
        "code": code,
        "tool": tool,
        "action": action,
        "resource": resource,
        "approval_id": approval_id,
        "consumed_approval": consumed_approval,
        "mode": mode,
        "shadow_would_block": shadow_would_block,
        "reason": reason,
        "harness_output": harness_output,
    }


def install_harness_hooks(
    harnesses: list[str],
    *,
    workspace_dir: Path | None = None,
    global_install: bool = False,
    policy_path: Path | None = None,
    db_path: Path | None = None,
    templates: list[str] | None = None,
    per_harness_policy: bool = True,
) -> dict[str, Path]:
    """Install Dmint pre-tool hooks for one or more AI coding harnesses.

    By default (`per_harness_policy=True`), each harness gets its own dedicated policy file
    at `.dmint/policies/<harness>.policy.json` containing rules for all built-in tools
    shipped by that harness, and its hook configuration points directly to that dedicated policy.
    """
    base = (workspace_dir or Path.cwd()).resolve()
    norm_harnesses = [normalize_harness_name(h) for h in harnesses]
    env_paths = ensure_local_dmint_environment(
        base,
        policy_path=policy_path,
        templates=templates,
        harnesses=norm_harnesses,
    )
    resolved_shared_policy = env_paths["policy_path"]
    resolved_db = Path(db_path).resolve() if db_path else env_paths["db_path"]
    root_dir = Path.home() if global_install else base

    # Determine whether caller explicitly asked for a custom non-default single policy file
    default_policy_file = (base / "policy.json").resolve()
    explicit_custom_policy = policy_path is not None and Path(policy_path).resolve() != default_policy_file

    installed: dict[str, Path] = {}
    written_files: dict[str, list[dict[str, str]]] = {}
    for norm in norm_harnesses:
        files_written: list[dict[str, str]] = []
        if per_harness_policy and not explicit_custom_policy and norm in HARNESS_TEMPLATES:
            harness_policy_file = ensure_harness_policy_file(
                base,
                norm,
                extra_templates=templates,
            )
        else:
            harness_policy_file = resolved_shared_policy

        hook_cmd = f'dmint hook run --harness {norm} --policy "{harness_policy_file}" --db-path "{resolved_db}"'

        if norm == "claude-code":
            settings_file = root_dir / ".claude" / "settings.json"
            settings_file.parent.mkdir(parents=True, exist_ok=True)
            existing: dict[str, Any] = {}
            if settings_file.exists():
                try:
                    existing = json.loads(settings_file.read_text(encoding="utf-8"))
                except Exception:
                    existing = {}
            hooks_section = existing.setdefault("hooks", {})
            pre_tool_list = hooks_section.setdefault("PreToolUse", [])
            pre_tool_list = [
                entry
                for entry in pre_tool_list
                if not any("dmint hook run" in str(hk.get("command", "")) for hk in entry.get("hooks", []))
            ]
            pre_tool_list.append(
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": hook_cmd,
                        }
                    ],
                }
            )
            hooks_section["PreToolUse"] = pre_tool_list
            _write_hook_config(
                settings_file,
                json.dumps(existing, indent=2) + "\n",
                marker=_HOOK_COMMAND_MARKER,
                files_written=files_written,
            )
            installed["claude-code"] = settings_file

        elif norm == "codex":
            codex_dir = root_dir / ".codex"
            codex_dir.mkdir(parents=True, exist_ok=True)
            hooks_file = codex_dir / "hooks.json"
            sh_file = codex_dir / "dmint-hook.sh"
            hooks_payload = {
                "version": 1,
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash|apply_patch|mcp__.*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": hook_cmd,
                                }
                            ],
                        }
                    ],
                    "pre_tool_use": {
                        "command": "dmint",
                        "args": [
                            "hook",
                            "run",
                            "--harness",
                            "codex",
                            "--policy",
                            str(harness_policy_file),
                            "--db-path",
                            str(resolved_db),
                        ],
                    },
                },
            }
            _write_hook_config(
                hooks_file,
                json.dumps(hooks_payload, indent=2) + "\n",
                marker=_HOOK_COMMAND_MARKER,
                files_written=files_written,
            )
            _write_hook_config(
                sh_file,
                f"#!/usr/bin/env sh\n# Dmint Pre-Execution Hook for OpenAI Codex CLI\nexec {hook_cmd}\n",
                marker=_HOOK_COMMAND_MARKER,
                files_written=files_written,
                executable=True,
            )
            installed["codex"] = hooks_file

        elif norm == "opencode":
            # OpenCode v2 uses .opencode/plugins/ (plural); v1 used .opencode/plugin/ (singular).
            # Write both so every OpenCode release loads the guard plugin automatically.
            plugins_plural_dir = (
                (Path.home() / ".config" / "opencode" / "plugins")
                if global_install
                else (root_dir / ".opencode" / "plugins")
            )
            plugin_singular_dir = (
                (Path.home() / ".config" / "opencode" / "plugin")
                if global_install
                else (root_dir / ".opencode" / "plugin")
            )
            plugins_plural_dir.mkdir(parents=True, exist_ok=True)
            plugin_singular_dir.mkdir(parents=True, exist_ok=True)

            plugin_code = f"""// Dmint Deterministic Security Guard Plugin for OpenCode
// Automatically generated by `dmint hook install --harness opencode`
import {{ spawnSync }} from "node:child_process";

export const DmintGuardPlugin = async (ctx: any) => {{
  return {{
    "tool.execute.before": async (input: any, output: any) => {{
      const payload = JSON.stringify({{
        tool_name: input?.tool ?? "",
        session_id: input?.sessionID ?? "opencode-session",
        call_id: input?.callID ?? "",
        workspace_roots: ctx?.directory ? [ctx.directory] : [],
        tool_input: output?.args ?? {{}},
      }});
      const res = spawnSync(
        "dmint",
        [
          "hook",
          "run",
          "--harness",
          "opencode",
          "--policy",
          {json.dumps(str(harness_policy_file))},
          "--db-path",
          {json.dumps(str(resolved_db))},
        ],
        {{ input: payload, encoding: "utf-8" }}
      );
      if (res.status !== 0) {{
        let reason = (res.stderr || res.stdout || "Blocked by Dmint policy").trim();
        try {{
          const parsed = JSON.parse(res.stdout);
          if (parsed && parsed.reason) reason = parsed.reason;
        }} catch {{}}
        throw new Error(reason);
      }}
    }},
  }};
}};

export default DmintGuardPlugin;
"""
            plural_file = plugins_plural_dir / "dmint-guard.ts"
            singular_file = plugin_singular_dir / "dmint-guard.ts"
            for plugin_file in (plural_file, singular_file):
                _write_hook_config(
                    plugin_file,
                    plugin_code,
                    marker="spawnSync(",
                    files_written=files_written,
                )
            installed["opencode"] = plural_file

        elif norm == "cursor":
            cursor_file = root_dir / ".cursor" / "hooks.json"
            cursor_file.parent.mkdir(parents=True, exist_ok=True)
            cursor_payload = {
                "version": 1,
                "hooks": {
                    "preToolUse": [
                        {
                            "command": hook_cmd,
                            "matcher": "*",
                            "failClosed": True,
                        }
                    ],
                    "beforeShellExecution": [
                        {
                            "command": hook_cmd,
                            "matcher": "*",
                            "failClosed": True,
                        }
                    ],
                    "beforeReadFile": [
                        {
                            "command": hook_cmd,
                            "failClosed": True,
                        }
                    ],
                    "beforeMCPExecution": [
                        {
                            "command": hook_cmd,
                            "failClosed": True,
                        }
                    ],
                    "subagentStart": [
                        {
                            "command": hook_cmd,
                            "matcher": "*",
                            "failClosed": True,
                        }
                    ],
                },
            }
            _write_hook_config(
                cursor_file,
                json.dumps(cursor_payload, indent=2) + "\n",
                marker=_HOOK_COMMAND_MARKER,
                files_written=files_written,
            )
            installed["cursor"] = cursor_file

        elif norm == "windsurf":
            ws_file = (
                (Path.home() / ".codeium" / "windsurf" / "hooks.json")
                if global_install
                else (root_dir / ".windsurf" / "hooks.json")
            )
            ws_file.parent.mkdir(parents=True, exist_ok=True)
            ws_entry = {
                "command": hook_cmd,
                "show_output": True,
            }
            ws_payload = {
                "hooks": {
                    "pre_run_command": [dict(ws_entry)],
                    "pre_read_code": [dict(ws_entry)],
                    "pre_write_code": [dict(ws_entry)],
                    "pre_mcp_tool_use": [dict(ws_entry)],
                }
            }
            _write_hook_config(
                ws_file,
                json.dumps(ws_payload, indent=2) + "\n",
                marker=_HOOK_COMMAND_MARKER,
                files_written=files_written,
            )
            installed["windsurf"] = ws_file

        elif norm == "cline":
            # 1. VS Code Extension executable hook: .clinerules/hooks/PreToolUse (no extension)
            ext_hook_dir = (
                (Path.home() / "Documents" / "Cline" / "Hooks")
                if global_install
                else (root_dir / ".clinerules" / "hooks")
            )
            ext_hook_dir.mkdir(parents=True, exist_ok=True)
            ext_script = ext_hook_dir / "PreToolUse"

            # 2. Cline CLI executable hook: .cline/hooks/PreToolUse.sh
            cli_hook_dir = (Path.home() / ".cline" / "hooks") if global_install else (root_dir / ".cline" / "hooks")
            cli_hook_dir.mkdir(parents=True, exist_ok=True)
            cli_script = cli_hook_dir / "PreToolUse.sh"

            script_body = (
                f"#!/usr/bin/env sh\n# Dmint PreToolUse Hook for Cline (VS Code Extension & CLI)\nexec {hook_cmd}\n"
            )
            for s_path in (ext_script, cli_script):
                _write_hook_config(
                    s_path,
                    script_body,
                    marker=_HOOK_COMMAND_MARKER,
                    files_written=files_written,
                    executable=True,
                )

            # 3. Also write .clinerules/hooks.json for Roo Code / declarative inspection
            cline_json_file = root_dir / ".clinerules" / "hooks.json"
            cline_json_file.parent.mkdir(parents=True, exist_ok=True)
            cline_payload = {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "command": hook_cmd,
                        }
                    ],
                    "preToolUse": [
                        {
                            "matcher": "*",
                            "command": hook_cmd,
                        }
                    ],
                }
            }
            _write_hook_config(
                cline_json_file,
                json.dumps(cline_payload, indent=2) + "\n",
                marker=_HOOK_COMMAND_MARKER,
                files_written=files_written,
            )
            installed["cline"] = ext_script

        if files_written:
            written_files[norm] = files_written

    if written_files:
        manifest = _load_hooks_manifest(base)
        for harness_name, entries in written_files.items():
            manifest["harnesses"][harness_name] = {"files": entries}
        _save_hooks_manifest(base, manifest)

    return installed


def uninstall_harness_hooks(
    harnesses: list[str] | None = None,
    *,
    workspace_dir: Path | None = None,
    global_install: bool = False,
) -> list[str]:
    """Remove installed Dmint hook configurations for the specified harnesses."""
    manifest_dir = (workspace_dir or Path.cwd()).resolve()
    base = Path.home() if global_install else manifest_dir
    targets = [normalize_harness_name(h) for h in harnesses] if harnesses else list(SUPPORTED_HARNESSES)
    removed: list[str] = []

    if "claude-code" in targets:
        s_file = base / ".claude" / "settings.json"
        if s_file.exists():
            try:
                data = json.loads(s_file.read_text(encoding="utf-8"))
                pre = data.get("hooks", {}).get("PreToolUse", [])
                filtered = [
                    entry
                    for entry in pre
                    if not any("dmint hook run" in str(hk.get("command", "")) for hk in entry.get("hooks", []))
                ]
                if len(filtered) != len(pre):
                    data["hooks"]["PreToolUse"] = filtered
                    s_file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
                    removed.append("claude-code")
            except Exception:
                pass

    for name, rel_paths in (
        ("codex", [Path(".codex/hooks.json"), Path(".codex/dmint-hook.sh")]),
        (
            "opencode",
            [
                Path(".opencode/plugins/dmint-guard.ts"),
                Path(".opencode/plugin/dmint-guard.ts"),
                Path(".config/opencode/plugins/dmint-guard.ts"),
                Path(".config/opencode/plugin/dmint-guard.ts"),
            ],
        ),
        ("cursor", [Path(".cursor/hooks.json")]),
        ("windsurf", [Path(".windsurf/hooks.json"), Path(".codeium/windsurf/hooks.json")]),
        (
            "cline",
            [
                Path(".clinerules/hooks/PreToolUse"),
                Path(".cline/hooks/PreToolUse.sh"),
                Path(".clinerules/hooks.json"),
                Path("Documents/Cline/Hooks/PreToolUse"),
                Path(".cline/hooks/PreToolUse"),
            ],
        ),
    ):
        if name in targets:
            for rp in rel_paths:
                fp = base / rp
                if fp.exists():
                    fp.unlink(missing_ok=True)
                    if name not in removed:
                        removed.append(name)

    manifest = _load_hooks_manifest(manifest_dir)
    manifest_changed = False
    for name in targets:
        if name in manifest["harnesses"]:
            del manifest["harnesses"][name]
            manifest_changed = True
    if manifest_changed:
        if manifest["harnesses"]:
            _save_hooks_manifest(manifest_dir, manifest)
        else:
            _hooks_manifest_path(manifest_dir).unlink(missing_ok=True)
    return removed


def get_harness_hook_status(workspace_dir: Path | None = None) -> dict[str, bool]:
    """Check which AI coding harnesses currently have Dmint hooks configured in workspace_dir."""
    base = (workspace_dir or Path.cwd()).resolve()
    status: dict[str, bool] = {
        "claude-code": False,
        "codex": (base / ".codex" / "hooks.json").exists(),
        "opencode": (
            (base / ".opencode" / "plugins" / "dmint-guard.ts").exists()
            or (base / ".opencode" / "plugin" / "dmint-guard.ts").exists()
        ),
        "cursor": (base / ".cursor" / "hooks.json").exists(),
        "windsurf": (base / ".windsurf" / "hooks.json").exists(),
        "cline": (
            (base / ".clinerules" / "hooks" / "PreToolUse").exists()
            or (base / ".cline" / "hooks" / "PreToolUse.sh").exists()
            or (base / ".clinerules" / "hooks.json").exists()
        ),
    }
    claude_settings = base / ".claude" / "settings.json"
    if claude_settings.exists():
        try:
            text = claude_settings.read_text(encoding="utf-8")
            status["claude-code"] = "dmint hook run" in text
        except Exception:
            pass
    return status


# ============================================================================
# CLI Entrypoints: main_hook, main_check, main_init
# ============================================================================


def main_hook(args: list[str] | None = None) -> int:
    """CLI entrypoint for `dmint hook <install|run|status|uninstall>`."""
    if args and args[0] == "list":
        args = ["status", *args[1:]]
    parser = argparse.ArgumentParser(
        prog="dmint hook",
        formatter_class=DmintHelpFormatter,
        description="Manage and execute Dmint pre-tool hooks for Claude Code, Codex, OpenCode, Cursor, Windsurf, and Cline.",
        epilog="""Examples:
  dmint hook install --harness all
  dmint hook install --harness claude-code,cursor --templates shell,filesystem,postgres
  dmint hook status
  dmint hook run --harness claude-code --input '{"tool_name":"Bash","tool_input":{"command":"git status"}}'
  dmint hook uninstall --harness all
""",
    )
    sub = parser.add_subparsers(dest="subcommand", help="Hook subcommand")

    # dmint hook install
    p_install = sub.add_parser(
        "install",
        formatter_class=DmintHelpFormatter,
        help="Install pre-tool hooks for one or more AI coding harnesses",
    )
    p_install.add_argument(
        "--harness",
        "--agent",
        default="all",
        help="Target harness: claude-code, codex, opencode, cursor, windsurf, cline, or 'all' (default: all)",
    )
    p_install.add_argument("--global", dest="global_install", action="store_true", help="Install into user home config")
    p_install.add_argument("--dir", default=None, help="Target workspace directory (default: current directory)")
    p_install.add_argument("--policy", default="policy.json", help="Path to shared policy.json (default: policy.json)")
    p_install.add_argument(
        "--db-path",
        default=None,
        help="Path to SQLite approval store (default: .dmint/approvals.sqlite3)",
    )
    p_install.add_argument(
        "--templates",
        default="shell,filesystem",
        help="Comma-separated built-in templates if creating starter policy.json (default: shell,filesystem)",
    )

    # dmint hook run
    p_run = sub.add_parser(
        "run", formatter_class=DmintHelpFormatter, help="Evaluate a pre-tool hook JSON payload from stdin or --input"
    )
    p_run.add_argument(
        "--harness",
        "--agent",
        default="claude-code",
        help="Harness protocol format: claude-code, codex, opencode, cursor, windsurf, cline, generic",
    )
    p_run.add_argument("--policy", default="policy.json", help="Path to policy.json")
    p_run.add_argument("--db-path", default=None, help="Path to SQLite approval store")
    p_run.add_argument("--agent-id", default=None, help="Override principal/agent ID")
    p_run.add_argument("--deployment-epoch", default=None, help="Deployment epoch (default: 'default')")
    p_run.add_argument("--input", dest="input_json", default=None, help="Inline JSON payload (defaults to stdin)")
    p_run.add_argument(
        "--block-on-approval",
        action="store_true",
        help="Exit with code 2 on APPROVAL_REQUIRED even for harnesses supporting interactive 'ask'",
    )
    p_run.add_argument(
        "--mode",
        choices=["enforce", "shadow"],
        default=None,
        help="Enforcement mode: enforce (default) or shadow (log would-be blocks to audit.jsonl without blocking)",
    )
    p_run.add_argument(
        "--log-level",
        default=None,
        help="Minimum audit log level: DEBUG, INFO, WARNING, ERROR, CRITICAL (or set DMINT_LOG_LEVEL)",
    )
    p_run.add_argument(
        "--audit-log",
        default=None,
        help="Path to audit.jsonl file (default: .dmint/audit.jsonl)",
    )

    # dmint hook status
    p_status = sub.add_parser(
        "status", formatter_class=DmintHelpFormatter, help="Show installed harness hooks in the current workspace"
    )
    p_status.add_argument("--dir", default=None, help="Target workspace directory (default: current directory)")
    p_status.add_argument("--json", dest="output_json", action="store_true", help="Output status as JSON")

    # dmint hook uninstall
    p_un = sub.add_parser(
        "uninstall", formatter_class=DmintHelpFormatter, help="Remove Dmint hooks from harness configuration files"
    )
    p_un.add_argument("--harness", "--agent", default="all", help="Harness to uninstall (default: all)")
    p_un.add_argument("--global", dest="global_install", action="store_true", help="Uninstall from user home config")
    p_un.add_argument("--dir", default=None, help="Target workspace directory (default: current directory)")

    try:
        parsed = parser.parse_args(args)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)

    if not parsed.subcommand:
        parser.print_help()
        return 0

    if parsed.subcommand == "install":
        raw_h = parsed.harness.strip().lower()
        if raw_h == "all":
            target_harnesses = ["claude-code", "codex", "opencode", "cursor", "windsurf", "cline"]
        else:
            target_harnesses = [x.strip() for x in raw_h.split(",") if x.strip()]
        raw_tpls = [t.strip() for t in parsed.templates.split(",") if t.strip()]
        tpl_list: list[str] = []
        for t_item in raw_tpls:
            if t_item.lower() == "all":
                for dt in ("shell", "filesystem", "postgres", "github", "stripe", "aws", "kubernetes"):
                    if dt not in tpl_list:
                        tpl_list.append(dt)
            elif t_item not in tpl_list:
                tpl_list.append(t_item)
        try:
            ws_dir = Path(parsed.dir).resolve() if parsed.dir else Path.cwd().resolve()
            p_file = (ws_dir / parsed.policy) if not Path(parsed.policy).is_absolute() else Path(parsed.policy)
            installed = install_harness_hooks(
                target_harnesses,
                workspace_dir=ws_dir,
                global_install=parsed.global_install,
                policy_path=p_file,
                db_path=Path(parsed.db_path) if parsed.db_path else None,
                templates=tpl_list,
            )
        except Exception as exc:
            print(f"Error installing hooks: {exc}", file=sys.stderr)
            return 1

        print("✓ Dmint Pre-Tool Execution Hooks Installed:")
        for h_name, h_path in installed.items():
            h_pol = get_harness_policy_path(ws_dir, h_name)
            print(f"  - {h_name:<12} -> {h_path} (policy: {h_pol})")
        return 0

    if parsed.subcommand == "status":
        ws_dir = Path(parsed.dir).resolve() if parsed.dir else Path.cwd().resolve()
        st = get_harness_hook_status(ws_dir)
        payload_out = {
            "workspace": str(ws_dir),
            "harnesses": {
                h_name: {
                    "installed": active,
                    "policy_path": str(get_harness_policy_path(ws_dir, h_name)),
                    "policy_exists": get_harness_policy_path(ws_dir, h_name).exists(),
                }
                for h_name, active in st.items()
            },
            "integrity": verify_hooks_manifest(ws_dir),
        }
        print(json.dumps(payload_out, indent=2))
        return 0

    if parsed.subcommand == "uninstall":
        raw_h = parsed.harness.strip().lower()
        targets = None if raw_h == "all" else [x.strip() for x in raw_h.split(",") if x.strip()]
        uninstall_ws_dir = Path(parsed.dir).resolve() if parsed.dir else None
        removed = uninstall_harness_hooks(targets, workspace_dir=uninstall_ws_dir, global_install=parsed.global_install)
        if removed:
            print(f"✓ Removed Dmint hooks for: {', '.join(removed)}")
        else:
            print("No Dmint hooks found to remove.")
        return 0

    if parsed.subcommand == "run":
        raw_input = parsed.input_json
        if raw_input is None:
            raw_input = sys.stdin.read()
        if not raw_input or not raw_input.strip():
            print("Error: Empty hook payload on stdin", file=sys.stderr)
            return 2

        try:
            payload = json.loads(raw_input)
            if not isinstance(payload, dict):
                raise ValueError("Hook payload must be a JSON object")
            result = evaluate_hook_request(
                payload,
                harness=parsed.harness,
                policy_path=parsed.policy,
                db_path=parsed.db_path,
                agent_id=parsed.agent_id,
                deployment_epoch=parsed.deployment_epoch,
                mode=parsed.mode,
                log_level=parsed.log_level,
                audit_log_path=parsed.audit_log,
            )
        except Exception as exc:
            # Fail closed on any malformed input or missing policy
            err_msg = f"Dmint fail-closed hook error: {exc}"
            print(err_msg, file=sys.stderr)
            print(
                json.dumps(
                    {
                        "decision": "deny",
                        "permission": "deny",
                        "cancel": True,
                        "errorMessage": err_msg,
                        "reason": err_msg,
                    }
                )
            )
            return 2

        print(json.dumps(result["harness_output"]))
        dec_str = result["decision"]
        norm_h = normalize_harness_name(parsed.harness)
        if dec_str == "ALLOW":
            return 0
        if dec_str == "APPROVAL_REQUIRED":
            print(result["reason"], file=sys.stderr)
            if norm_h == "claude-code" and not parsed.block_on_approval:
                # Claude Code reads permissionDecision: "ask" when exit code is 0
                return 0
            return 2
        # DENY
        print(result["reason"], file=sys.stderr)
        return 2

    return 1


def main_check(args: list[str] | None = None) -> int:
    """CLI entrypoint for `dmint check` / `dmint test-policy`."""
    parser = argparse.ArgumentParser(
        prog="dmint check",
        formatter_class=DmintHelpFormatter,
        description="Simulate and test a tool call against a Dmint policy.json from the terminal.",
        epilog="""Examples:
  dmint check -t shell.execute -r "git status"
  dmint check shell.execute -r "rm -rf /"
  dmint check -t filesystem.read_file -r ".env"
  dmint check -t postgres.select -a '{"sql":"SELECT * FROM users"}'
""",
    )
    parser.add_argument(
        "capability_pos", nargs="?", default=None, help="Optional positional '<tool>.<action>' (alternative to --tool)"
    )
    parser.add_argument("--policy", "-p", default="policy.json", help="Path to policy.json (default: policy.json)")
    parser.add_argument(
        "--tool",
        "-t",
        default=None,
        help="Tool and action (e.g. 'shell.execute' or 'filesystem') — if no dot, provide --action",
    )
    parser.add_argument("--action", "-a", default=None, help="Action name if --tool does not contain a dot")
    parser.add_argument("--resource", "-r", default=None, help="Target resource (e.g. 'git status', 'src/main.py')")
    parser.add_argument("--args", default="{}", help="JSON object of tool arguments (default: '{}')")
    parser.add_argument("--agent-id", default="cli-tester", help="Agent identity (default: cli-tester)")
    parser.add_argument("--context", default="{}", help="JSON object of trusted context (default: '{}')")
    parser.add_argument("--json", dest="output_json", action="store_true", help="Output result as JSON")
    parser.add_argument(
        "--fail-on-deny",
        action="store_true",
        help="Exit with non-zero status code when decision is DENY or APPROVAL_REQUIRED",
    )

    try:
        parsed = parser.parse_args(args)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)

    if not parsed.tool and parsed.capability_pos:
        parsed.tool = parsed.capability_pos
    if not parsed.tool:
        parser.print_usage(sys.stderr)
        print(
            "dmint check: error: the following arguments are required: --tool/-t (or positional <tool.action>)",
            file=sys.stderr,
        )
        return 2

    try:
        policy = Policy.from_file(parsed.policy)
        if "." in parsed.tool and parsed.action and parsed.action.strip().startswith("{") and parsed.args == "{}":
            parsed.args = parsed.action
            parsed.action = None
        if "." in parsed.tool and not parsed.action:
            tool_name, _, action_name = parsed.tool.partition(".")
        else:
            tool_name = parsed.tool
            action_name = parsed.action or "execute"

        call_args = json.loads(parsed.args)
        ctx_data = json.loads(parsed.context)
        res_val: str | NoResource = parsed.resource if parsed.resource is not None else NO_RESOURCE

        req = ToolRequest(
            request_id=new_request_id(),
            agent_id=parsed.agent_id,
            tool=tool_name,
            action=action_name,
            resource=res_val,
            arguments=call_args,
            context=TrustedContext(ctx_data),
        )
        decision: Decision = Decision.DENY
        code: str | None = "DMT_DEFAULT_DENY"
        if (tool_name == "shell" or tool_name.lower() in _SHELL_TOOL_NAMES) and isinstance(res_val, str):
            norm_tool = "shell" if tool_name.lower() in _SHELL_TOOL_NAMES else tool_name
            norm_action = "execute" if tool_name.lower() in _SHELL_TOOL_NAMES else action_name
            full_req = ToolRequest(
                request_id=req.request_id,
                agent_id=parsed.agent_id,
                tool=norm_tool,
                action=norm_action,
                resource=res_val,
                arguments=call_args,
                context=TrustedContext(ctx_data),
            )
            f_dec, f_code = _evaluate_dual_policy(policy, norm_req=full_req, native_tool_name=tool_name)
            if f_dec is Decision.DENY and f_code == "DMT_POLICY_DENIED":
                decision, code = f_dec, f_code
            else:
                segs = _split_compound_shell_commands(res_val)
                decision, code = Decision.ALLOW, "DMT_ALLOWED"
                for idx_s, seg in enumerate(segs):
                    seg_req = ToolRequest(
                        request_id=new_request_id(),
                        agent_id=parsed.agent_id,
                        tool=norm_tool,
                        action=norm_action,
                        resource=seg,
                        arguments=call_args,
                        context=TrustedContext(ctx_data),
                    )
                    s_dec, s_code = _evaluate_dual_policy(policy, norm_req=seg_req, native_tool_name=tool_name)
                    if idx_s == 0:
                        decision, code = s_dec, s_code
                    elif s_dec is Decision.DENY:
                        decision, code = s_dec, s_code
                        break
                    elif s_dec is Decision.APPROVAL_REQUIRED and decision is Decision.ALLOW:
                        decision, code = s_dec, s_code
            matched_rules = [
                idx + 1
                for idx, r in enumerate(policy.rules)
                if any(
                    r.matches_tool_action(
                        ToolRequest(
                            request_id=req.request_id,
                            agent_id=parsed.agent_id,
                            tool=t_cand,
                            action=a_cand,
                            resource=seg_cand,
                            arguments=call_args,
                            context=TrustedContext(ctx_data),
                        )
                    )
                    and r.matches(
                        ToolRequest(
                            request_id=req.request_id,
                            agent_id=parsed.agent_id,
                            tool=t_cand,
                            action=a_cand,
                            resource=seg_cand,
                            arguments=call_args,
                            context=TrustedContext(ctx_data),
                        )
                    )
                    for t_cand, a_cand in {(norm_tool, norm_action), (tool_name, action_name)}
                    for seg_cand in ([res_val] + _split_compound_shell_commands(res_val))
                )
            ]
        else:
            decision, code = policy.evaluate_detailed(req)
            matched_rules = [
                idx + 1 for idx, r in enumerate(policy.rules) if r.matches_tool_action(req) and r.matches(req)
            ]
    except Exception as exc:
        print(f"Error evaluating policy: {exc}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "verdict": decision.value,
                "decision": decision.value,
                "code": code,
                "tool": tool_name,
                "action": action_name,
                "resource": parsed.resource,
                "matched_rules": matched_rules,
            },
            indent=2,
        )
    )
    if decision is Decision.ALLOW:
        return 0
    if decision is Decision.APPROVAL_REQUIRED:
        return 1
    return 2


def main_init(args: list[str] | None = None) -> int:
    """CLI entrypoint for `dmint init`: zero-config 1-command project bootstrap."""
    parser = argparse.ArgumentParser(
        prog="dmint init",
        formatter_class=DmintHelpFormatter,
        description="Initialize Dmint in the current project (keys, per-harness policies, starter policy.json, and agent harness hooks).",
        epilog="""Examples:
  dmint init
  dmint init --harness all --templates all
  dmint init --harness claude-code,cursor --templates shell,filesystem,postgres
""",
    )
    parser.add_argument("--policy", "-o", default="policy.json", help="Output policy file (default: policy.json)")
    parser.add_argument(
        "--templates",
        "-t",
        default="shell,filesystem",
        help=f"Comma-separated starter templates ({', '.join(sorted(AVAILABLE_TEMPLATES.keys()))})",
    )
    parser.add_argument(
        "--harness",
        "--agent",
        default="all",
        help="Install pre-tool hooks for harnesses: claude-code, codex, opencode, cursor, windsurf, cline, all, or none",
    )
    parser.add_argument("--dir", default=None, help="Target workspace directory (default: current directory)")
    parser.add_argument("--force", "-f", action="store_true", help="Overwrite existing policy files")

    try:
        parsed = parser.parse_args(args)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)

    raw_tpls = [t.strip() for t in parsed.templates.split(",") if t.strip()]
    tpl_list: list[str] = []
    for t_item in raw_tpls:
        if t_item.lower() == "all":
            for dt in ("shell", "filesystem", "postgres", "github", "stripe", "aws", "kubernetes"):
                if dt not in tpl_list:
                    tpl_list.append(dt)
        elif t_item not in tpl_list:
            tpl_list.append(t_item)
    raw_h = parsed.harness.strip().lower()
    target_harnesses: list[str] = []
    if raw_h != "none":
        target_harnesses = (
            ["claude-code", "codex", "opencode", "cursor", "windsurf", "cline"]
            if raw_h == "all"
            else [x.strip() for x in raw_h.split(",") if x.strip()]
        )

    try:
        ws_dir = Path(parsed.dir).resolve() if parsed.dir else Path.cwd().resolve()
        p_path = (ws_dir / parsed.policy) if not Path(parsed.policy).is_absolute() else Path(parsed.policy)
        env_paths = ensure_local_dmint_environment(
            workspace_dir=ws_dir,
            policy_path=p_path,
            templates=tpl_list,
            harnesses=target_harnesses,
            force_policy=parsed.force,
        )
        installed: dict[str, Path] = {}
        if target_harnesses:
            installed = install_harness_hooks(
                target_harnesses,
                workspace_dir=ws_dir,
                policy_path=env_paths["policy_path"],
                db_path=env_paths["db_path"],
                templates=tpl_list,
            )
    except Exception as exc:
        print(f"Error initializing Dmint: {exc}", file=sys.stderr)
        return 1

    if env_paths["signing_key"].exists():
        priv = load_private_key_from_file(env_paths["signing_key"])
        pub_hex = public_key_hex(priv.public_key())
        key_summary_line = f"  - Signing key   : {env_paths['signing_key']} (0600, public_key_hex={pub_hex[:16]}...)"
    else:
        pub_map = load_trusted_issuers_from_public_sources(ws_dir)
        first_pub = next(iter(pub_map.values()), None)
        if isinstance(first_pub, tuple):
            first_pub = first_pub[0] if first_pub else None
        pub_hex = public_key_hex(first_pub) if first_pub is not None else "external"
        key_summary_line = f"  - Trusted key   : public-key-only (public_key_hex={pub_hex[:16]}...)"
    policy_obj = Policy.from_file(env_paths["policy_path"])

    print("✓ Dmint initialized in current workspace!")
    print(f"  - Shared policy : {env_paths['policy_path']} ({len(policy_obj.rules)} rules)")
    for h_name, h_pol_path in env_paths.get("harness_policies", {}).items():
        h_pol_obj = Policy.from_file(h_pol_path)
        print(f"  - {h_name:<13} : {h_pol_path} ({len(h_pol_obj.rules)} rules)")
    print(key_summary_line)
    print(f"  - Integrity key : {env_paths['integrity_key']} (0600)")
    print(f"  - Approval DB   : {env_paths['db_path']}")
    if installed:
        print(f"  - Agent hooks   : {', '.join(installed.keys())}")
    print("\nTry testing your policy right now:")
    print(f'  dmint check -p {parsed.policy} -t shell.execute -r "git status"          # -> ALLOW')
    print(f'  dmint check -p {parsed.policy} -t shell.execute -r "docker ps"           # -> APPROVAL_REQUIRED')
    print(f'  dmint check -p {parsed.policy} -t shell.execute -r "rm -rf /etc"         # -> DENY')
    return 0


def main_doctor(args: list[str] | None = None) -> int:
    """CLI entrypoint for `dmint doctor`: end-to-end workspace diagnostic and security self-test."""
    parser = argparse.ArgumentParser(
        prog="dmint doctor",
        formatter_class=DmintHelpFormatter,
        description="Verify Dmint keys, SQLite approval store, per-harness policies, hooks, and run a live 4-vector security self-test.",
        epilog="""Examples:
  dmint doctor
  dmint doctor --harness claude-code
  dmint doctor --json
""",
    )
    parser.add_argument("--dir", default=None, help="Target workspace directory (default: current directory)")
    parser.add_argument("--policy", default="policy.json", help="Path to policy.json (default: policy.json)")
    parser.add_argument(
        "--harness",
        "--agent",
        default=None,
        help="Optional harness name to verify (e.g. claude-code, codex, opencode, cursor, windsurf, cline)",
    )
    parser.add_argument("--json", dest="output_json", action="store_true", help="Output diagnostic report as JSON")

    try:
        parsed = parser.parse_args(args)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)

    ws_dir = Path(parsed.dir).resolve() if parsed.dir else Path.cwd().resolve()
    dmint_dir = ws_dir / ".dmint"
    signing_key = dmint_dir / "signing.key"
    integrity_key = dmint_dir / "integrity.key"
    db_path = dmint_dir / "approvals.sqlite3"
    policy_file = (ws_dir / parsed.policy) if not Path(parsed.policy).is_absolute() else Path(parsed.policy)

    checks: dict[str, dict[str, Any]] = {}
    all_ok = True

    # 1. Cryptographic engine & RFC 8785 self-test
    try:
        from dmint.core.canonicalize import canonicalize_bytes

        eph_priv = Ed25519PrivateKey.generate()
        msg = canonicalize_bytes({"b": 1, "a": [2, 3]})
        sig = eph_priv.sign(msg)
        eph_priv.public_key().verify(sig, msg)
        checks["crypto_engine"] = {"ok": True, "detail": "RFC 8785 (JCS) + Ed25519 sign/verify verified"}
    except Exception as exc:
        checks["crypto_engine"] = {"ok": False, "detail": str(exc)}
        all_ok = False

    # 2. Keys check
    if signing_key.exists() and integrity_key.exists():
        try:
            priv = load_private_key_from_file(signing_key)
            pub_hex = public_key_hex(priv.public_key())
            checks["keys"] = {
                "ok": True,
                "signing_key": str(signing_key),
                "integrity_key": str(integrity_key),
                "public_key_prefix": pub_hex[:16],
            }
        except Exception as exc:
            checks["keys"] = {"ok": False, "detail": str(exc)}
            all_ok = False
    else:
        checks["keys"] = {
            "ok": False,
            "detail": f"Missing keys in {dmint_dir} (run `dmint init` to generate)",
        }
        all_ok = False

    # 3. Policy & Per-Harness Policies check
    if policy_file.exists():
        try:
            pol = Policy.from_file(policy_file)
            harness_pol_counts: dict[str, int] = {}
            for h_name in ("claude-code", "codex", "opencode", "cursor", "windsurf", "cline"):
                hp = get_harness_policy_path(ws_dir, h_name)
                if hp.exists():
                    harness_pol_counts[h_name] = len(Policy.from_file(hp).rules)
            checks["policy"] = {
                "ok": True,
                "policy_path": str(policy_file),
                "rules": len(pol.rules),
                "digest": policy_digest(pol)[:16],
                "harness_policies": harness_pol_counts,
            }
        except Exception as exc:
            checks["policy"] = {"ok": False, "detail": str(exc)}
            all_ok = False
    else:
        checks["policy"] = {
            "ok": False,
            "detail": f"Missing policy file {policy_file} (run `dmint init` to generate)",
        }
        all_ok = False

    # 4. Harness Hooks status & config integrity
    hook_st = get_harness_hook_status(ws_dir)
    checks["hooks"] = {
        "ok": any(hook_st.values()),
        "installed": hook_st,
    }
    hook_integrity = verify_hooks_manifest(ws_dir)
    checks["hook_integrity"] = hook_integrity
    if not hook_integrity["ok"]:
        all_ok = False

    # 5. Live 4-Vector Security Self-Test
    if checks["policy"].get("ok") and checks["keys"].get("ok"):
        try:
            r_allow = evaluate_hook_request(
                {"tool_name": "Bash", "tool_input": {"command": "git status"}},
                harness="claude-code",
                policy_path=policy_file,
                db_path=db_path,
                workspace_dir=ws_dir,
            )
            r_deny_cmd = evaluate_hook_request(
                {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}},
                harness="claude-code",
                policy_path=policy_file,
                db_path=db_path,
                workspace_dir=ws_dir,
            )
            r_deny_smuggle = evaluate_hook_request(
                {"tool_name": "Bash", "tool_input": {"command": "ls -la && rm -rf /"}},
                harness="claude-code",
                policy_path=policy_file,
                db_path=db_path,
                workspace_dir=ws_dir,
            )
            r_deny_env = evaluate_hook_request(
                {"tool_name": "Read", "tool_input": {"file_path": ".env"}},
                harness="claude-code",
                policy_path=policy_file,
                db_path=db_path,
                workspace_dir=ws_dir,
            )
            vectors_ok = (
                r_allow["decision"] == "ALLOW"
                and r_deny_cmd["decision"] == "DENY"
                and r_deny_smuggle["decision"] == "DENY"
                and r_deny_env["decision"] == "DENY"
            )
            checks["self_test"] = {
                "ok": vectors_ok,
                "vectors": {
                    "allow_git_status": r_allow["decision"],
                    "deny_rm_rf_root": r_deny_cmd["decision"],
                    "deny_chained_smuggle": r_deny_smuggle["decision"],
                    "deny_read_dotenv": r_deny_env["decision"],
                },
            }
            if not vectors_ok:
                all_ok = False
        except Exception as exc:
            checks["self_test"] = {"ok": False, "detail": str(exc)}
            all_ok = False
    else:
        checks["self_test"] = {"ok": False, "detail": "Skipped (keys or policy missing)"}

    report = {
        "ok": all_ok,
        "workspace": str(ws_dir),
        "checks": checks,
    }
    if parsed.output_json:
        print(json.dumps(report, indent=2))
    else:
        status_banner = "PASS" if all_ok else "FAIL"
        print(f"Dmint Doctor Diagnostic Report [{status_banner}] ({ws_dir})")
        for name, info in checks.items():
            mark = "✓" if info.get("ok") else "✗"
            print(f"  {mark} {name:<15}: {json.dumps(info)}")
    return 0 if all_ok else 1
