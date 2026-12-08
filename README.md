# agent-runtime-guard

**Pure-stdlib deterministic multi-agent governance hooks: `.git/commondir` worktree isolation, Zero-Media-Poisoning, JSONL compaction/turn-25 circuit breaker, and SHA-256 delta contract caching.**

[![CI](https://github.com/artiumgoltsman/agent-runtime-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/artiumgoltsman/agent-runtime-guard/actions/workflows/ci.yml)
[![Python 3.11-3.15](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14%20%7C%203.15-blue.svg)](pyproject.toml)
[![Checked with Ruff & ty](https://img.shields.io/badge/lint%20%26%20types-ruff%20%2B%20ty-261230.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> Reference implementation extracted from a multi-repository autonomous engineering runtime plane. Interactive hook policy simulator: **[artium-goltsman.pages.dev/#lab-agents](https://artium-goltsman.pages.dev/#lab-agents)**

---

## 1. The Problem (ADR Context)

Prompt-level rules fail deterministically in long-running autonomous coding sessions. Adding longer Markdown charters does not prevent four recurring production failures:

1. **Post-compaction amnesia:** Once an agent session crosses a context compaction boundary or runs past ~25 owner turns, soft instructions written in system prose silently decay.
2. **Git worktree blast-radius bleed:** Linked Git worktrees store a `.git` *file* (`gitdir: ...`) instead of a `.git/` directory. Naive path checks and subagent scripts misresolve roots, allowing edits to leak into sibling repositories.
3. **Media & binary context poisoning:** A single accidental `read_file` on a rendered `.mp4`, `.wav`, MPEG-TS transport stream, or multi-megabyte `.glb`/`.bin` artifact floods the orchestrator's context window and triggers immediate compaction.
4. **Steady-turn contract bloat:** Re-injecting static governance contracts on every turn wastes thousands of tokens, while omitting re-injection after compaction leaves rules unloaded.

---

## 2. Mechanical Hook Architecture

```mermaid
flowchart TD
    EV["PreInvocation / PreToolUse JSON Event"] --> C1["01 DeltaContractCache<br/>SHA-256 keyed by (session_id, compaction_epoch)<br/>Atomic tempfile + os.replace persistence"]
    EV --> C2["02 Zero-Media-Poisoning<br/>Blocks A/V extensions, MPEG-TS 0x47 magic bytes,<br/>and non-text binaries > 2 MB (allows TypeScript .ts)"]
    EV --> C3["03 Worktree Isolation (Fail-Closed)<br/>Workspace-anchored realpath + .git/commondir walk<br/>Blocks sibling repos, submodules bleed, .. & symlinks"]
    EV --> C4["04 Session Circuit Breaker<br/>Streams raw transcript_full.jsonl<br/>Filters async wakeups; locks mutations at compaction >= 1 or turn >= 25"]
    C2 --> OUT["Deterministic JSON Verdict (allow / deny)"]
    C3 --> OUT
    C4 --> OUT
```

---

## 3. Trade-offs & Scope

| Decision | Benefit | Trade-off |
| --- | --- | --- |
| **Pure Python stdlib (zero dependencies)** | Instant cold-start inside `PreToolUse` hooks; works under `python -I` isolated runtimes with zero `pip` fragility | No custom policy DSL; rules are written directly in auditable, typed Python |
| **Direct `.git/commondir` walking** | Resolves linked worktrees, main repos, and submodules without spawning a `git` subprocess per tool call | Covers standard Git dirs, linked worktrees, and submodule `.git` files; custom `GIT_DIR` overrides require explicit config |
| **Magic-byte sniffing on `.ts`** | Allows UTF-8 TypeScript source files while still blocking binary MPEG-2 Transport Stream (`.ts`) captures via `0x47` 188-byte packet sync cadence | Reads up to 4 KiB header on existing `.ts` files |
| **Fail-closed on missing path / unreadable transcript** | Malformed or truncated hook payloads cannot silently bypass workspace locks or rotation breakers | Requires callers to pass valid `path` on write tools and readable `transcript_path` when supplied |

---

## 4. Quick Start & Hook Integration

Zero third-party dependencies. Tested in CI on Linux and Windows across Python `3.11` through `3.15`:

```bash
# Run the self-contained 5-scenario governance demo (spins up real temp git worktrees)
python -X utf8 -m agent_runtime_guard --demo

# Run the full unit test suite (pure stdlib, isolated mode, real git worktrees & submodules)
python -I -X utf8 -m unittest discover -s tests -t . -v
```

### Pipe a Live `PreToolUse` Hook Event via Stdin

```bash
echo '{"tool": "read_file", "path": "render_preview.mp4"}' | python -X utf8 -m agent_runtime_guard --workspace .
```

```json
{"decision": "deny", "rule": "zero_media_poisoning", "reason": "ZERO-MEDIA-POISONING: A/V file (.mp4) denied; route to isolated media watcher", "details": {"path": "/workspace/render_preview.mp4", "extension": ".mp4"}}
```

### Example Agent Harness `hooks.json` Wiring

Drop `agent-runtime-guard` behind any JSON-stdin `PreToolUse` hook runner (Claude Code, Antigravity, or custom orchestrators):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "read_file|write_file|edit_file|delete_file|run_command",
        "command": "python -I -X utf8 -m agent_runtime_guard --workspace . --fail-exit-code"
      }
    ]
  }
}
```

---

## License

MIT License. Copyright (c) 2026 Artium Goltsman. See [LICENSE](LICENSE).
