#!/usr/bin/env python3
"""
Semgrep Guard — Claude Code PreToolUse hook for Edit/Write/MultiEdit.

Runs semgrep against the post-edit file content. On findings at-or-above
the configured block severity it exits 2 (BLOCK) and prints a structured
reminder to stderr, which the Claude Agent SDK feeds back to the model.
WARNING-severity findings below threshold are emitted as additionalContext
via stdout JSON (soft warn — the model decides whether the finding is real).

Default behaviour: enabled when installed; disable with SEMGREP_GUARD_ENABLED=0.

Configuration via env vars:
    SEMGREP_GUARD_ENABLED          1 (default) | 0 to disable
    SEMGREP_GUARD_BLOCK_SEVERITY   ERROR (default) | WARNING | INFO
    SEMGREP_GUARD_RULES            path to a directory of semgrep YAML rules
                                   (default: autodetect — /opt/semgrep-rules,
                                   ~/.semgrep-rules, or ./.semgrep-rules in
                                   that order; if none exist, the hook is a
                                   silent no-op)
    GUARD_EVENTS_FILE              optional path; if set, guard outcomes are
                                   appended as JSON lines for telemetry

Dedup: each (file_path, rule_id, snippet_hash) blocks at most once per
session — prevents infinite loops where the model retries with the same code.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def _autodetect_rules_root() -> Path | None:
    """Find a usable semgrep rules directory in standard locations."""
    candidates = [
        os.environ.get("SEMGREP_GUARD_RULES"),
        "/opt/semgrep-rules",
        os.path.expanduser("~/.semgrep-rules"),
        ".semgrep-rules",
    ]
    for c in candidates:
        if c and Path(c).is_dir():
            return Path(c)
    return None


RULES_ROOT = _autodetect_rules_root()

# Per-session dedup state directory
STATE_DIR = Path(os.path.expanduser("~/.claude"))

# Optional telemetry. When GUARD_EVENTS_FILE is set, guard outcomes are
# appended as JSON lines so a host (e.g. Winston) can collate metrics.
# Standalone users get a silent no-op.
EVENTS_FILE = Path(os.environ["GUARD_EVENTS_FILE"]) if os.environ.get("GUARD_EVENTS_FILE") else None
GUARD_NAME = "semgrep-guard"

# Per-tool-call timeout for semgrep (seconds). Keeps PreToolUse latency bounded.
SEMGREP_TIMEOUT_SECS = 15

# Severity ordering. Higher numeric = more severe.
SEVERITY_ORDER = {"INFO": 0, "WARNING": 1, "ERROR": 2}

# Extension → semgrep rules subdirectory inside RULES_ROOT.
# TS files get scanned with both typescript and javascript packs since most
# JS security rules apply to TS too (same runtime). C headers are scanned
# with C rules (same lexical patterns).
EXT_TO_RULES = {
    ".go": ["go"],
    ".py": ["python"],
    ".js": ["javascript"],
    ".jsx": ["javascript"],
    ".mjs": ["javascript"],
    ".cjs": ["javascript"],
    ".ts": ["typescript", "javascript"],
    ".tsx": ["typescript", "javascript"],
    ".sh": ["bash"],
    ".bash": ["bash"],
    ".yml": ["yaml"],
    ".yaml": ["yaml"],
    ".java": ["java"],
    ".c": ["c"],
    ".h": ["c"],
    ".rs": ["rust"],
    ".cs": ["csharp"],
}

# File names (without extension) that map to a specific ruleset
NAME_TO_RULES = {
    "Dockerfile": ["dockerfile"],
    "dockerfile": ["dockerfile"],
}


def is_enabled() -> bool:
    """Default-on. Disable by exporting SEMGREP_GUARD_ENABLED=0."""
    return os.environ.get("SEMGREP_GUARD_ENABLED", "1") != "0"


def state_file(session_id: str) -> Path:
    safe = session_id.replace("/", "_") or "default"
    return STATE_DIR / f"semgrep_guard_state_{safe}.json"


def load_state(session_id: str) -> set[str]:
    p = state_file(session_id)
    if not p.exists():
        return set()
    try:
        with p.open() as fh:
            return set(json.load(fh))
    except (json.JSONDecodeError, OSError):
        return set()


def save_state(session_id: str, seen: set[str]) -> None:
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        with state_file(session_id).open("w") as fh:
            json.dump(sorted(seen), fh)
    except OSError:
        pass  # never break the hook over state I/O


def pick_rules(file_path: str) -> list[Path] | None:
    p = Path(file_path)
    name_match = NAME_TO_RULES.get(p.name)
    if name_match:
        return [RULES_ROOT / sub for sub in name_match if (RULES_ROOT / sub).is_dir()]
    ext_match = EXT_TO_RULES.get(p.suffix.lower())
    if not ext_match:
        return None
    dirs = [RULES_ROOT / sub for sub in ext_match if (RULES_ROOT / sub).is_dir()]
    return dirs or None


def project_post_edit_content(tool_name: str, tool_input: dict) -> str | None:
    """Return what the file will look like AFTER the proposed edit.

    For Write: tool_input.content is the full new file.
    For Edit: read existing file, replace old_string with new_string (once
              unless replace_all is true).
    For MultiEdit: read existing file, apply each edit in order.
    Returns None when content cannot be determined (e.g. file vanished).
    """
    file_path = tool_input.get("file_path", "")
    if tool_name == "Write":
        return tool_input.get("content", "")

    try:
        existing = Path(file_path).read_text() if Path(file_path).exists() else ""
    except OSError:
        return None

    if tool_name == "Edit":
        old = tool_input.get("old_string", "")
        new = tool_input.get("new_string", "")
        if not old:
            # Edit with empty old_string is an error case for the SDK; let it through.
            return None
        if tool_input.get("replace_all"):
            return existing.replace(old, new)
        return existing.replace(old, new, 1)

    if tool_name == "MultiEdit":
        result = existing
        for edit in tool_input.get("edits", []) or []:
            old = edit.get("old_string", "")
            new = edit.get("new_string", "")
            if not old:
                continue
            if edit.get("replace_all"):
                result = result.replace(old, new)
            else:
                result = result.replace(old, new, 1)
        return result

    return None


def run_semgrep(content: str, file_path: str, rule_dirs: list[Path]) -> list[dict]:
    """Run semgrep on content; return parsed findings (semgrep JSON `results`)."""
    suffix = Path(file_path).suffix or ""
    # Preserve filename for rules that pattern-match on path (e.g. test_*.py)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=suffix, prefix="semgrep-guard-", delete=False
    ) as fh:
        fh.write(content)
        tmp_path = fh.name

    try:
        cmd = [
            "semgrep",
            "scan",
            "--json",
            "--quiet",
            "--metrics=off",
            "--no-git-ignore",
            "--timeout",
            str(SEMGREP_TIMEOUT_SECS),
        ]
        for rd in rule_dirs:
            cmd.extend(["--config", str(rd)])
        cmd.append(tmp_path)

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=SEMGREP_TIMEOUT_SECS + 5,
        )
        if not proc.stdout.strip():
            return []
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return []
        results = payload.get("results", [])
        # Rewrite the temp path back to the real path so the model sees something useful
        for r in results:
            if r.get("path") == tmp_path:
                r["path"] = file_path
        return results
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return []
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def severity_of(finding: dict) -> str:
    sev = (finding.get("extra", {}).get("severity") or "").upper()
    return sev or "INFO"


def _render_finding(index: int, f: dict) -> list[str]:
    """Render a single finding as a list of indented text lines."""
    rule = f.get("check_id", "<unknown-rule>")
    path = f.get("path", "<file>")
    start = f.get("start", {}) or {}
    line_no = start.get("line", "?")
    extra = f.get("extra", {}) or {}
    severity = (extra.get("severity") or "").upper() or "INFO"
    msg = (extra.get("message") or "").strip()
    snippet = (extra.get("lines") or "").strip()
    fix = extra.get("fix") or extra.get("rendered_fix")
    meta = extra.get("metadata", {}) or {}
    cwe = meta.get("cwe") or meta.get("cwe2022") or meta.get("cwe2021")
    owasp = meta.get("owasp")

    lines = [f"[{index}] {severity}: {rule}", f"    {path}:{line_no}"]
    if msg:
        lines.append(f"    {msg}")
    if snippet:
        for sline in snippet.splitlines():
            lines.append(f"      {sline}")
    if fix:
        lines.append(f"    Suggested fix: {fix}")
    if cwe:
        tag = ", ".join(cwe) if isinstance(cwe, list) else str(cwe)
        lines.append(f"    {tag}")
    if owasp:
        tag = ", ".join(owasp) if isinstance(owasp, list) else str(owasp)
        lines.append(f"    OWASP: {tag}")
    lines.append("")
    return lines


def format_block_message(tool_name: str, blocked: list[dict], threshold: str) -> str:
    n = len(blocked)
    plural = "finding" if n == 1 else "findings"
    out = [f"🛡️  Semgrep blocked this {tool_name} ({n} {plural} at-or-above {threshold}):", ""]
    for i, f in enumerate(blocked, 1):
        out.extend(_render_finding(i, f))
    out.append(
        "To bypass after manual review, lower SEMGREP_GUARD_BLOCK_SEVERITY "
        "or set SEMGREP_GUARD_ENABLED=0."
    )
    return "\n".join(out)


def format_warn_context(tool_name: str, warnings: list[dict]) -> str:
    n = len(warnings)
    plural = "finding" if n == 1 else "findings"
    out = [
        f"⚠️  semgrep-guard saw {n} WARNING {plural} on this {tool_name} (proceeding, "
        f"but consider whether they are real or false positives):",
        "",
    ]
    for i, f in enumerate(warnings, 1):
        out.extend(_render_finding(i, f))
    return "\n".join(out)


def _dedup_partition(
    findings: list[dict], file_path: str, kind: str, seen: set[str]
) -> tuple[list[dict], set[str]]:
    """Return (findings_not_yet_seen_in_session, new_keys_to_persist)."""
    fresh: list[dict] = []
    new_keys: set[str] = set()
    for f in findings:
        rule = f.get("check_id", "")
        snippet_hash = hashlib.sha256(
            (f.get("extra", {}).get("lines") or "").encode()
        ).hexdigest()[:12]
        key = f"{kind}::{file_path}::{rule}::{snippet_hash}"
        if key not in seen:
            new_keys.add(key)
            fresh.append(f)
    return fresh, new_keys


def parse_block_severity() -> str:
    raw = (os.environ.get("SEMGREP_GUARD_BLOCK_SEVERITY") or "ERROR").upper()
    if raw not in SEVERITY_ORDER:
        return "ERROR"
    return raw


def write_event(
    event_type: str,
    tool_name: str,
    findings: list[dict],
    tool_use_id: str,
) -> None:
    """Append a guard event to /workspace/ipc/events.jsonl. Best-effort:
    never raise — telemetry must not break the hook contract."""
    if not findings or EVENTS_FILE is None:
        return
    try:
        from datetime import datetime, timezone

        rules = [
            {
                "source": "semgrep",
                "id": f.get("check_id", ""),
                "severity": (f.get("extra", {}).get("severity") or "INFO").upper(),
            }
            for f in findings
        ]
        event = {
            "type": event_type,
            "guard": GUARD_NAME,
            "tool": tool_name,
            "rules": rules,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "toolUseId": tool_use_id or None,
        }
        EVENTS_FILE.parent.mkdir(parents=True, exist_ok=True)
        with EVENTS_FILE.open("a") as fh:
            fh.write(json.dumps(event) + "\n")
    except Exception:
        pass  # never break the hook over telemetry I/O


def main() -> None:
    if not is_enabled():
        sys.exit(0)
    # Doctor checks: silently no-op if dependencies are missing.
    # Surfacing an error would break every Edit/Write tool call for users
    # who installed the plugin without semgrep — fail open instead.
    if shutil.which("semgrep") is None:
        sys.exit(0)
    if RULES_ROOT is None or not RULES_ROOT.is_dir():
        sys.exit(0)

    try:
        payload = json.loads(sys.stdin.read())
    except json.JSONDecodeError:
        sys.exit(0)

    tool_name = payload.get("tool_name", "")
    tool_input = payload.get("tool_input", {}) or {}
    session_id = payload.get("session_id") or "default"
    tool_use_id = payload.get("tool_use_id") or ""
    file_path = tool_input.get("file_path", "")

    if tool_name not in {"Edit", "Write", "MultiEdit"}:
        sys.exit(0)
    if not file_path:
        sys.exit(0)

    rule_dirs = pick_rules(file_path)
    if not rule_dirs:
        sys.exit(0)  # unsupported language → don't slow things down

    content = project_post_edit_content(tool_name, tool_input)
    if content is None or not content.strip():
        sys.exit(0)

    findings = run_semgrep(content, file_path, rule_dirs)
    if not findings:
        sys.exit(0)

    threshold = parse_block_severity()
    threshold_rank = SEVERITY_ORDER[threshold]
    warning_rank = SEVERITY_ORDER["WARNING"]

    block_findings: list[dict] = []
    warn_findings: list[dict] = []
    for f in findings:
        rank = SEVERITY_ORDER.get(severity_of(f), 0)
        if rank >= threshold_rank:
            block_findings.append(f)
        elif rank >= warning_rank:
            warn_findings.append(f)
        # INFO findings below threshold → silent

    if not block_findings and not warn_findings:
        sys.exit(0)

    seen = load_state(session_id)

    if block_findings:
        fresh_block, new_keys = _dedup_partition(block_findings, file_path, "BLOCK", seen)
        if fresh_block:
            seen.update(new_keys)
            save_state(session_id, seen)
            write_event("guard_block", tool_name, fresh_block, tool_use_id)
            print(format_block_message(tool_name, fresh_block, threshold), file=sys.stderr)
            sys.exit(2)
        # All blocking findings already shown this session — fall through to maybe surface warnings.

    if warn_findings:
        fresh_warn, new_keys = _dedup_partition(warn_findings, file_path, "WARN", seen)
        if fresh_warn:
            seen.update(new_keys)
            save_state(session_id, seen)
            write_event("guard_warn", tool_name, fresh_warn, tool_use_id)
            output = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "additionalContext": format_warn_context(tool_name, fresh_warn),
                }
            }
            sys.stdout.write(json.dumps(output))

    sys.exit(0)


if __name__ == "__main__":
    main()
