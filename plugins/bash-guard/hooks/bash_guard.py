#!/usr/bin/env python3
"""
Bash Guard — Claude Code PreToolUse hook for the Bash tool.

Two-source detection:
  1. shellcheck on the proposed command (with --format=json, severity 'info')
  2. Regex layer for high-confidence dangerous patterns shellcheck does not
     model semantically (curl|sh, rm -rf /, force-push to main, etc.)

Findings are merged, then a 3-tier severity threshold is applied:
  ERROR  ≥ blockSeverity → exit 2 + stderr (hard block)
  WARNING below threshold → stdout JSON additionalContext (soft warn)
  INFO/style below threshold → silent

Default behaviour: enabled when installed; disable with BASH_GUARD_ENABLED=0.

Configuration via env vars:
    BASH_GUARD_ENABLED           1 (default) | 0 to disable
    BASH_GUARD_BLOCK_SEVERITY    ERROR (default) | WARNING | INFO
    GUARD_EVENTS_FILE            optional path; if set, guard outcomes are
                                 appended as JSON lines for telemetry

If `shellcheck` is not on PATH the regex layer still runs (it covers the
high-confidence catastrophic patterns). If neither produces findings the
hook is a silent no-op.

Dedup: each (command_hash, source, rule_id) surfaces at most once per session.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"INFO": 0, "WARNING": 1, "ERROR": 2}

STATE_DIR = Path(os.path.expanduser("~/.claude"))

SHELLCHECK_TIMEOUT_SECS = 10

# Optional telemetry. When GUARD_EVENTS_FILE is set, guard outcomes are
# appended as JSON lines so a host (e.g. Winston) can collate metrics.
# Standalone users get a silent no-op.
EVENTS_FILE = Path(os.environ["GUARD_EVENTS_FILE"]) if os.environ.get("GUARD_EVENTS_FILE") else None
GUARD_NAME = "bash-guard"

# Regex layer — high-confidence dangerous patterns. All match → ERROR severity.
# Keep this list short and unambiguous; semantic patterns shellcheck might
# parse syntactically but not flag as security.
DANGEROUS_PATTERNS: list[dict] = [
    {
        "id": "pipe-to-shell",
        "regex": re.compile(r"(?:curl|wget|fetch)\b[^|;&]*\|\s*(?:sh|bash|zsh)\b"),
        "message": "Piping a downloaded payload directly to a shell interpreter executes "
                   "untrusted code without verification. Save the script first, inspect it, then run.",
    },
    {
        "id": "rm-rf-root",
        "regex": re.compile(r"\brm\s+(?:-[A-Za-z]+\s+)*(?:-r|-R|-rf|-fr|--recursive)\b[^|;&\n]*\s+/(?:\s|$|\*|/)"),
        "message": "rm -rf targeting filesystem root recursively deletes everything reachable. "
                   "Use a specific path, never '/'.",
    },
    {
        "id": "rm-rf-home",
        "regex": re.compile(r"\brm\s+(?:-[A-Za-z]+\s+)*(?:-r|-R|-rf|-fr|--recursive)\b[^|;&\n]*\s+(?:\$HOME\b|~/?(?:\s|$))"),
        "message": "rm -rf $HOME / ~ wipes the user's home directory. Use a specific subpath instead.",
    },
    {
        "id": "force-push-protected",
        "regex": re.compile(r"\bgit\s+push\b[^|;&\n]*(?:--force\b|--force-with-lease\b|-f\b)[^|;&\n]*\b(?:main|master|prod(?:uction)?|release)\b"),
        "message": "Force-pushing to a protected branch (main/master/production/release) destroys upstream "
                   "history and is rarely the intended operation.",
    },
    {
        "id": "skip-verify",
        "regex": re.compile(r"(?:--no-verify\b|--no-gpg-sign\b)"),
        "message": "Bypassing pre-commit / pre-push hooks (--no-verify) or GPG signing (--no-gpg-sign) "
                   "skips the repository's intentional safety checks.",
    },
    {
        "id": "chmod-world-write",
        "regex": re.compile(r"\bchmod\s+(?:-R\s+)?(?:0?7[0-7]7|[0-7]?77|a\+w|o\+w)\b"),
        "message": "Granting world-write permission opens the file/directory to any user on the host.",
    },
    {
        "id": "eval-with-expansion",
        "regex": re.compile(r"\beval\s+[\"']?\$"),
        "message": "eval-ing a variable expansion turns its contents into shell code — a classic injection sink.",
    },
    {
        "id": "tls-skip",
        "regex": re.compile(r"\bcurl\b[^|;&\n]*(?:\s-k\b|\s--insecure\b)"),
        "message": "curl -k / --insecure disables TLS certificate verification, exposing the connection to MITM attackers.",
    },
    {
        "id": "dd-of-device",
        "regex": re.compile(r"\bdd\s+(?:[^|;&\n]*\s+)?of=/dev/(?:sd|nvme|disk|hd|mmcblk)\w*"),
        "message": "dd writing to a block device overwrites the disk irrecoverably.",
    },
    {
        "id": "crontab-remove-all",
        "regex": re.compile(r"\bcrontab\s+-r\b"),
        "message": "crontab -r removes ALL of the user's scheduled jobs without prompting.",
    },
]


# ---------------------------------------------------------------------------
# Env / state
# ---------------------------------------------------------------------------

def is_enabled() -> bool:
    """Default-on. Disable by exporting BASH_GUARD_ENABLED=0."""
    return os.environ.get("BASH_GUARD_ENABLED", "1") != "0"


def parse_block_severity() -> str:
    raw = (os.environ.get("BASH_GUARD_BLOCK_SEVERITY") or "ERROR").upper()
    return raw if raw in SEVERITY_ORDER else "ERROR"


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
                "source": f.get("source", ""),
                "id": f.get("id", ""),
                "severity": f.get("severity", "INFO"),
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


def state_file(session_id: str) -> Path:
    safe = session_id.replace("/", "_") or "default"
    return STATE_DIR / f"bash_guard_state_{safe}.json"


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
        pass


# ---------------------------------------------------------------------------
# Detection sources
# ---------------------------------------------------------------------------

def run_shellcheck(command: str) -> list[dict]:
    """Run shellcheck on the command; return normalised findings.
    Returns [] silently if shellcheck is not installed — the regex layer
    still provides coverage for the catastrophic patterns."""
    if shutil.which("shellcheck") is None:
        return []

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".sh", prefix="bash-guard-", delete=False
    ) as fh:
        fh.write("#!/usr/bin/env bash\n")
        fh.write(command)
        fh.write("\n")
        tmp = fh.name

    try:
        proc = subprocess.run(
            ["shellcheck", "--format=json", "-S", "info", tmp],
            capture_output=True,
            text=True,
            timeout=SHELLCHECK_TIMEOUT_SECS + 5,
        )
        if not proc.stdout.strip():
            return []
        try:
            raw = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return []

        result: list[dict] = []
        for f in raw:
            level = (f.get("level") or "").lower()
            severity = {
                "error": "ERROR",
                "warning": "WARNING",
                "info": "INFO",
                "style": "INFO",
            }.get(level, "INFO")
            code = f.get("code")
            result.append(
                {
                    "source": "shellcheck",
                    "id": f"SC{code}" if code is not None else "SC?",
                    "severity": severity,
                    "line": f.get("line"),
                    "message": (f.get("message") or "").strip(),
                    "snippet": "",
                }
            )
        return result
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return []
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def run_regex_layer(command: str) -> list[dict]:
    """Apply the curated dangerous-pattern regex list to the raw command."""
    findings: list[dict] = []
    for p in DANGEROUS_PATTERNS:
        m = p["regex"].search(command)
        if m:
            findings.append(
                {
                    "source": "regex",
                    "id": p["id"],
                    "severity": "ERROR",
                    "line": None,
                    "message": p["message"],
                    "snippet": m.group(0),
                }
            )
    return findings


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def _render_finding(idx: int, f: dict) -> list[str]:
    lines = [f"[{idx}] {f['severity']}: {f['source']}/{f['id']}"]
    if f.get("line"):
        lines.append(f"    line {f['line']}")
    if f.get("snippet"):
        lines.append(f"    snippet: {f['snippet']}")
    msg = f.get("message", "").strip()
    if msg:
        lines.append(f"    {msg}")
    lines.append("")
    return lines


def format_block_message(blocked: list[dict], threshold: str) -> str:
    n = len(blocked)
    plural = "finding" if n == 1 else "findings"
    out = [f"🛡️  bash-guard blocked this Bash command ({n} {plural} at-or-above {threshold}):", ""]
    for i, f in enumerate(blocked, 1):
        out.extend(_render_finding(i, f))
    out.append(
        "To bypass after manual review, lower BASH_GUARD_BLOCK_SEVERITY "
        "or set BASH_GUARD_ENABLED=0."
    )
    return "\n".join(out)


def format_warn_context(warnings: list[dict]) -> str:
    n = len(warnings)
    plural = "finding" if n == 1 else "findings"
    out = [
        f"⚠️  bash-guard saw {n} WARNING {plural} on this Bash command (proceeding, "
        f"but consider whether they are real or false positives):",
        "",
    ]
    for i, f in enumerate(warnings, 1):
        out.extend(_render_finding(i, f))
    return "\n".join(out)


def _dedup_partition(
    findings: list[dict], command_hash: str, kind: str, seen: set[str]
) -> tuple[list[dict], set[str]]:
    fresh: list[dict] = []
    new_keys: set[str] = set()
    for f in findings:
        key = f"{kind}::{command_hash}::{f['source']}::{f['id']}"
        if key not in seen:
            new_keys.add(key)
            fresh.append(f)
    return fresh, new_keys


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    if not is_enabled():
        sys.exit(0)

    try:
        payload = json.loads(sys.stdin.read())
    except json.JSONDecodeError:
        sys.exit(0)

    tool_name = payload.get("tool_name", "")
    tool_input = payload.get("tool_input", {}) or {}
    session_id = payload.get("session_id") or "default"
    tool_use_id = payload.get("tool_use_id") or ""
    command = (tool_input.get("command") or "").strip()

    if tool_name != "Bash" or not command:
        sys.exit(0)

    findings = run_shellcheck(command) + run_regex_layer(command)
    if not findings:
        sys.exit(0)

    threshold = parse_block_severity()
    threshold_rank = SEVERITY_ORDER[threshold]
    warning_rank = SEVERITY_ORDER["WARNING"]

    block: list[dict] = []
    warn: list[dict] = []
    for f in findings:
        rank = SEVERITY_ORDER.get(f["severity"], 0)
        if rank >= threshold_rank:
            block.append(f)
        elif rank >= warning_rank:
            warn.append(f)

    if not block and not warn:
        sys.exit(0)

    seen = load_state(session_id)
    command_hash = hashlib.sha256(command.encode()).hexdigest()[:12]

    if block:
        fresh, new_keys = _dedup_partition(block, command_hash, "BLOCK", seen)
        if fresh:
            seen.update(new_keys)
            save_state(session_id, seen)
            write_event("guard_block", tool_name, fresh, tool_use_id)
            print(format_block_message(fresh, threshold), file=sys.stderr)
            sys.exit(2)

    if warn:
        fresh, new_keys = _dedup_partition(warn, command_hash, "WARN", seen)
        if fresh:
            seen.update(new_keys)
            save_state(session_id, seen)
            write_event("guard_warn", tool_name, fresh, tool_use_id)
            output = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "additionalContext": format_warn_context(fresh),
                }
            }
            sys.stdout.write(json.dumps(output))

    sys.exit(0)


if __name__ == "__main__":
    main()
