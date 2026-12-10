# agent-runtime-guard

**Pure-stdlib deterministic multi-agent governance hooks: multi-harness PreToolUse normalization (Canonical, Claude Code, Antigravity), `.git/commondir` worktree isolation, best-effort static shell guard, Zero-Media-Poisoning, JSONL compaction/turn-25 circuit breaker, and SHA-256 delta contract caching.**

[![CI](https://github.com/artiumgoltsman/agent-runtime-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/artiumgoltsman/agent-runtime-guard/actions/workflows/ci.yml)
[![Python 3.11-3.15](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14%20%7C%203.15-blue.svg)](pyproject.toml)
[![Checked with Ruff & ty](https://img.shields.io/badge/lint%20%26%20types-ruff%20%2B%20ty-261230.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> Reference implementation extracted from a multi-repository autonomous engineering runtime plane. Interactive hook policy simulator: **[artium-goltsman.pages.dev/#lab-agents](https://artium-goltsman.pages.dev/#lab-agents)**

---

## 1. The Problem (ADR Context)

Prompt-level rules fail deterministically in long-running autonomous coding sessions. Adding longer Markdown charters does not prevent four recurring production failures:

1. **Post-compaction amnesia:** Once an agent session crosses a context compaction boundary or runs past ~25 owner turns, soft instructions written in system prose silently decay.
2. **Git worktree blast-radius bleed:** Linked Git worktrees store a `.git` *file* (`gitdir: ...`) instead of a `.git/` directory. Naive path checks and subagent scripts misresolve roots, allowing edits or shell redirects to leak into sibling repositories.
3. **Media & binary context poisoning:** A single accidental `read_file` / `Read` on a rendered `.mp4`, `.wav`, MPEG-TS transport stream, or multi-megabyte `.glb`/`.bin` artifact floods the orchestrator's context window and triggers immediate compaction.
4. **Steady-turn contract bloat:** Re-injecting static governance contracts on every turn wastes context budget, while omitting re-injection after compaction leaves rules unloaded.

---

## 2. Mechanical Hook Architecture

```mermaid
flowchart TD
    EV["PreInvocation / PreToolUse JSON Event<br/>(Canonical · Claude Code · Antigravity)"] --> NORM["00 Harness Normalizer<br/>Maps tool_name/tool_input & toolCall.name/args"]
    NORM --> C1["01 DeltaContractCache (pre-invocation)<br/>SHA-256 keyed by (session_id, compaction_epoch)<br/>Atomic tempfile + os.replace persistence"]
    NORM --> C2["02 Zero-Media-Poisoning<br/>Blocks A/V extensions, MPEG-TS 0x47 magic bytes,<br/>and non-text binaries > 2 MB (allows TypeScript .ts)"]
    NORM --> C3["03 Worktree Isolation + Best-Effort Static Shell Guard<br/>Workspace-anchored realpath + .git/commondir walk<br/>Blocks sibling repos, .., symlinks & escaping shell writes"]
    NORM --> C4["04 Session Circuit Breaker<br/>Streams raw transcript_full.jsonl<br/>Filters async wakeups; locks mutations at compaction >= 1 or turn >= 25"]
    C2 --> OUT["Harness-Aware Output<br/>Claude Code: hookSpecificOutput + exit 2 on deny<br/>Antigravity / Canonical: JSON verdict"]
    C3 --> OUT
    C4 --> OUT
```

---

## 3. Trade-offs & Scope

| Decision | Benefit | Trade-off |
| --- | --- | --- |
| **Pure Python stdlib (zero dependencies)** | Fast cold-start inside `PreToolUse` hooks; runs under `python -I` isolated mode with zero third-party install fragility | No custom policy DSL; rules live in auditable, typed Python |
| **Multi-harness adapter (`--format auto\|canonical\|claude-code\|antigravity`)** | Accepts real Claude Code (`tool_name`/`tool_input` including `Bash` & `PowerShell`) and Antigravity (`toolCall.name`/`args`) payloads out of the box; in Claude Code mode emits silent `exit 0` on allow (preserving native user permission prompts) and `hookSpecificOutput.permissionDecision="deny"` + stderr + `exit 2` on deny so it never fails open | Unknown harness tool names stay preserved verbatim rather than being guessed as writes |
| **Best-effort static shell guard (`run_command` / `Bash` / `PowerShell`)** | Catches common accidental escapes (`>`, `>>`, `cd ../x && ...`, single `&` separators, `~` home-dir paths, `Set-Content`/`Out-File`, `rm`/`mv`/`cp`, `git -C ../...` mutations) targeting outside `workspace_root` while allowing read-only inspection (`git -C ../sibling status`) | **Best-effort static inspection, NOT a kernel/OS sandbox.** Command wrappers (`sudo`, `env`), parenthesized subshells `(cd ../x && ...)`, dynamic `$VAR` path expansion, or arbitrary inline scripts require OS-level sandboxing or containers for hard security isolation |
| **Direct `.git/commondir` walking** | Resolves linked worktrees, main repos, and submodules without spawning a `git` subprocess per tool call | Covers standard Git dirs, linked worktrees, and submodule `.git` files; custom `GIT_DIR` overrides require explicit config |
| **Magic-byte sniffing on `.ts`** | Allows UTF-8 TypeScript source files while blocking binary MPEG-2 Transport Stream (`.ts`) captures via `0x47` 188-byte packet sync cadence | Reads up to 4 KiB header on existing `.ts` files |

---

## 4. Quick Start & CLI Reference

Zero third-party dependencies. Tested in CI on Linux and Windows across Python `3.11` through `3.15`:

```bash
# Run the self-contained 5-scenario governance demo (spins up real temp git worktrees)
python -X utf8 -m agent_runtime_guard --demo

# Run the full unit test suite (pure stdlib, isolated mode, real git worktrees & submodules)
python -I -X utf8 -m unittest discover -s tests -t . -v
```

### Pipe Live `PreToolUse` Events via Stdin

```bash
# Canonical payload
echo '{"tool": "read_file", "path": "render_preview.mp4"}' | python -I -X utf8 -m agent_runtime_guard --workspace .

# Claude Code payload (auto-detected -> emits hookSpecificOutput + exit 2 on deny)
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf ../sibling/app.py"},"cwd":"."}' | python -I -X utf8 -m agent_runtime_guard --workspace .

# Allow explicit handoff files during compaction rotation
python -I -X utf8 -m agent_runtime_guard --workspace . --handoff-file SESSION_STATE.md --handoff-file ACTIVE_THREAD.txt
```

### Run `PreInvocation` SHA-256 Delta Contract Cache

```bash
python -I -X utf8 -m agent_runtime_guard pre-invocation \
  --delta-cache-file .cache/delta_state.json \
  --contract-file AGENTS.md \
  --session-id thread-42 \
  --transcript-path .logs/transcript_full.jsonl
```

### Claude Code `settings.json` Hook Wiring

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell|Task|Agent",
        "hooks": [
          {
            "type": "command",
            "command": "python -I -X utf8 -m agent_runtime_guard --workspace . --format claude-code --handoff-file SESSION_STATE.md"
          }
        ]
      }
    ]
  }
}
```

### Antigravity Hook Wiring

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "read_file|write_file|edit_file|delete_file|run_command|delegate_task",
        "command": "python -I -X utf8 -m agent_runtime_guard --workspace . --format antigravity --handoff-file CAREER_STATE.md --handoff-file ACTIVE_THREAD.txt"
      }
    ]
  }
}
```

---

## License

MIT License. Copyright (c) 2026 Artium Goltsman. See [LICENSE](LICENSE).
