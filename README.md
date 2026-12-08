# agent-runtime-guard

**Pure-stdlib deterministic multi-agent governance hooks: `.git/commondir` worktree isolation, Zero-Media-Poisoning, JSONL compaction/turn-25 circuit breaker, and SHA-256 delta contract caching.**

[![CI](https://github.com/artiumgoltsman/agent-runtime-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/artiumgoltsman/agent-runtime-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> Reference implementation extracted from a multi-repository autonomous engineering runtime plane. Interactive hook policy simulator: **[artium-goltsman.pages.dev/#lab-agents](https://artium-goltsman.pages.dev/#lab-agents)**

---

## 1. The Problem (ADR Context)

Prompt-level rules fail deterministically in long-running autonomous coding sessions. Adding longer Markdown charters does not prevent four recurring production failures:

1. **Post-compaction amnesia:** Once an agent session crosses a context compaction boundary or runs past ~25 owner turns, soft instructions written in system prose silently decay.
2. **Git worktree blast-radius bleed:** Linked Git worktrees store a `.git` *file* (`gitdir: ...`) instead of a `.git/` directory. Naive path checks and subagent scripts misresolve roots, allowing edits to leak into sibling repositories.
3. **Media & binary context poisoning:** A single accidental `read_file` on a rendered `.mp4`, `.wav`, or multi-megabyte `.glb`/`.bin` artifact floods the orchestrator's context window and triggers immediate compaction.
4. **Steady-turn contract bloat:** Re-injecting static governance contracts on every turn wastes thousands of tokens, while omitting re-injection after compaction leaves rules unloaded.

---

## 2. Mechanical Hook Architecture

```text
  PreInvocation / PreToolUse JSON event
       │
       ├─► 01 DeltaContractCache    SHA-256 keyed by (session_id, compaction_epoch)
       │                             • Steady turn -> 0 redundant tokens
       │                             • Compaction epoch bump -> auto re-inject
       │
       ├─► 02 Zero-Media-Poisoning  Deny A/V extensions (.mp4/.mov/.wav/...) and
       │                             >2 MB non-text binaries on read_file
       │
       ├─► 03 Worktree Isolation    Canonical realpath + .git/commondir walking
       │                             • Zero git subprocesses
       │                             • Blocks sibling-repo, traversal & symlink escapes
       │
       └─► 04 Session Circuit       Direct transcript_full.jsonl streaming parser
              Breaker                • Filters async subagent/cron/timer wakeups
                                     • Hard rotation lock at compaction >= 1 or turn >= 25
```

---

## 3. Trade-offs & Scope

| Decision | Benefit | Trade-off |
| --- | --- | --- |
| **Pure Python stdlib (zero dependencies)** | Instant cold-start inside `PreToolUse` hooks; works in isolated `-I` runtimes with zero `pip` fragility | No regex/AST DSL; policy rules are written directly in auditable Python |
| **Direct `.git/commondir` file walking** | Resolves linked worktrees and main repos without spawning a `git` subprocess per tool call | Covers standard Git dirs and linked worktrees; exotic bare-repo layouts need explicit config |
| **Hard rotation lock at `compaction >= 1` or `turn >= 25`** | Eliminates silent post-compaction drift; optional handoff file allowlist lets the agent save state before rotating | Adds explicit rotation friction on long interactive sessions (intentional by design) |

---

## 4. Quick Start (1-Command Local Demo & Tests)

Zero third-party dependencies. Runs on standard Python 3.11+:

```bash
# Run the self-contained 5-scenario governance demo (spins up real temp git worktrees)
python -m agent_runtime_guard --demo

# Run the full unit test suite (including real git init + git worktree add tests)
python -m unittest discover -s tests -v
```

### Pipe a Live `PreToolUse` Hook Event via Stdin

```bash
echo '{"tool": "read_file", "path": "render_preview.mp4"}' | python -m agent_runtime_guard --workspace .
```

```json
{"decision": "deny", "rule": "zero_media_poisoning", "reason": "ZERO-MEDIA-POISONING: A/V file (.mp4) denied; route to isolated media watcher", "details": {"path": "render_preview.mp4", "extension": ".mp4"}}
```

---

## License

MIT License — Copyright (c) 2026 Artium Goltsman. See [LICENSE](LICENSE).
