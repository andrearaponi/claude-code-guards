# claude-code-guards

Two deterministic security guards for Claude Code, distributed as a single marketplace.

| Plugin | Mechanism | Tool matcher | Default |
|---|---|---|---|
| `semgrep-guard` | AST scanning via [semgrep](https://semgrep.dev/) | `Edit` / `Write` / `MultiEdit` | enabled, blocks at ERROR |
| `bash-guard` | `shellcheck` plus a curated regex layer | `Bash` | enabled, blocks at ERROR |

Both implement the same three-tier severity behaviour:

| Finding severity vs threshold | Hook action | Effect on the model |
|---|---|---|
| `≥ blockSeverity` | `exit 2` + structured stderr | Tool call denied, the SDK feeds the reminder back as a deny reason |
| `WARNING` (when below threshold) | `exit 0` + stdout JSON `additionalContext` | Tool call proceeds, the warning is injected into the model context (the model decides) |
| `INFO` (when below threshold) | `exit 0`, no output | Silent |

Per-session deduplication: each `(target, source, rule_id, snippet_hash)` surfaces at most once per Claude Code session.

---

## Install

```bash
/plugin marketplace add github:andrearaponi/claude-code-guards
/plugin install semgrep-guard@claude-code-guards
/plugin install bash-guard@claude-code-guards
```

Then verify in `/plugin` that both are enabled.

---

## Dependencies

| Plugin | Required | Optional |
|---|---|---|
| `semgrep-guard` | `semgrep` CLI on PATH; a directory of semgrep YAML rules | `GUARD_EVENTS_FILE` host (for telemetry) |
| `bash-guard` | `python3` (for the hook itself) | `shellcheck` on PATH (regex layer alone runs without it); `GUARD_EVENTS_FILE` |

Both plugins **fail open** when their dependencies are missing — a missing `semgrep` or rules directory makes the plugin a silent no-op rather than blocking every tool call. Trade-off: if you want a hard guarantee that the guard is active, install the deps and run a smoke test.

### Installing semgrep + rules

```bash
# semgrep CLI (macOS / Linux via Homebrew)
brew install semgrep

# Or via pip
pip install semgrep

# Then clone a rule set somewhere the plugin can find
git clone --depth 1 https://github.com/semgrep/semgrep-rules ~/.semgrep-rules
```

The plugin autodetects the rules directory in this order:

1. `$SEMGREP_GUARD_RULES` if set
2. `/opt/semgrep-rules`
3. `~/.semgrep-rules`
4. `./.semgrep-rules` (relative to current working directory)

If none of these exist, `semgrep-guard` is a silent no-op.

### Installing shellcheck

```bash
# macOS
brew install shellcheck

# Debian / Ubuntu
sudo apt-get install shellcheck
```

Without `shellcheck`, `bash-guard` still runs the regex layer and catches the catastrophic patterns (curl-pipe-shell, rm -rf /, etc.). You only lose the broader shellcheck quality findings.

---

## Configuration

Both plugins are configured exclusively via environment variables. There is no `~/.claude/plugins/<name>/config.json` to maintain.

### `semgrep-guard`

| Variable | Default | Values |
|---|---|---|
| `SEMGREP_GUARD_ENABLED` | `1` | `0` to disable without uninstalling |
| `SEMGREP_GUARD_BLOCK_SEVERITY` | `ERROR` | `INFO` / `WARNING` / `ERROR` (case-insensitive) |
| `SEMGREP_GUARD_RULES` | (autodetect) | path to a directory of semgrep YAML rules |
| `GUARD_EVENTS_FILE` | (unset) | path to a JSONL file that will receive `guard_block` / `guard_warn` events |

### `bash-guard`

| Variable | Default | Values |
|---|---|---|
| `BASH_GUARD_ENABLED` | `1` | `0` to disable without uninstalling |
| `BASH_GUARD_BLOCK_SEVERITY` | `ERROR` | `INFO` / `WARNING` / `ERROR` |
| `GUARD_EVENTS_FILE` | (unset) | shared with `semgrep-guard` |

---

## Telemetry

When `GUARD_EVENTS_FILE` is set to a writable path, each block / warn outcome is appended as a JSON line so a host process can collate metrics over time.

Schema:

```jsonc
{
  "type": "guard_block" | "guard_warn",
  "guard": "semgrep-guard" | "bash-guard",
  "tool":  "Edit" | "Write" | "MultiEdit" | "Bash",
  "rules": [
    { "source": "semgrep" | "shellcheck" | "regex", "id": "<rule-id>", "severity": "ERROR" | "WARNING" | "INFO" }
  ],
  "timestamp": "<ISO8601 UTC>",
  "toolUseId":  "<sdk_tool_use_id or null>"
}
```

Joinable with the SDK's `tool_start` / `tool_end` events via `toolUseId`. If the path is unset, telemetry is a silent no-op (no file is created).

---

## bash-guard regex layer

Patterns that the regex layer always escalates to ERROR, regardless of `BASH_GUARD_BLOCK_SEVERITY`:

| Rule id | Catches |
|---|---|
| `pipe-to-shell` | `(curl\|wget\|fetch) ... \| (sh\|bash\|zsh)` — executes downloaded code without verification |
| `rm-rf-root` | `rm -rf /`, `rm -rf /*` |
| `rm-rf-home` | `rm -rf $HOME`, `rm -rf ~` |
| `force-push-protected` | `git push --force ... main\|master\|prod\|release` |
| `skip-verify` | `--no-verify`, `--no-gpg-sign` |
| `chmod-world-write` | `chmod 777`, `a+w`, `o+w` |
| `eval-with-expansion` | `eval "$..."` |
| `tls-skip` | `curl -k`, `curl --insecure` |
| `dd-of-device` | `dd of=/dev/sd*`, `nvme*`, `disk*` |
| `crontab-remove-all` | `crontab -r` |

Edit `plugins/bash-guard/hooks/bash_guard.py` to add or remove patterns. Each entry is a dict with `id`, `regex`, `message`.

---

## False positives

If a finding fires on legitimate code, three escape hatches:

1. **Lower the severity threshold for that session** — `export SEMGREP_GUARD_BLOCK_SEVERITY=INFO` to demote everything to silent.
2. **Disable the plugin temporarily** — `export SEMGREP_GUARD_ENABLED=0` (or the bash equivalent).
3. **Per-rule suppression** — semgrep supports `# nosem: <rule-id>` comments inline in the source file. shellcheck supports `# shellcheck disable=SC2086`.

The hook's per-session dedup also means: re-attempting the same code after a block surfaces the message only once. The model can retry with safer code without being spammed.

---

## License

MIT — see [LICENSE](LICENSE).
