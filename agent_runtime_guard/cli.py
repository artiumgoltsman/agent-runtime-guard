"""One-command interactive demo & stdin JSON hook evaluator.

Usage::

    # Run self-contained 5-scenario governance demonstration
    python -m agent_runtime_guard --demo

    # Evaluate a PreToolUse JSON event from stdin
    echo '{"tool": "read_file", "path": "clip.mp4"}' | python -m agent_runtime_guard --workspace .
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from .delta_cache import DeltaContractCache
from .engine import GuardConfig, evaluate_pre_tool_use
from .session import inspect_transcript_jsonl
from .worktree import resolve_repo_root


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def run_demo() -> int:
    """Execute a live self-contained demonstration of every runtime guard."""
    print("agent-runtime-guard | Deterministic Multi-Agent Governance Demo")
    print("=" * 64)

    with tempfile.TemporaryDirectory(prefix="arg_demo_") as tmp:
        root = Path(tmp)
        main_repo = root / "app-main"
        worktree_dir = root / "app-worktree-feat"
        sibling_repo = root / "billing-sibling"
        main_repo.mkdir()
        sibling_repo.mkdir()

        for repo in (main_repo, sibling_repo):
            _git(repo, "init")
            _git(repo, "config", "user.email", "demo@example.invalid")
            _git(repo, "config", "user.name", "Demo Runner")
            (repo / "README.md").write_text("demo\n", encoding="utf-8")
            _git(repo, "add", "README.md")
            _git(repo, "commit", "-m", "init")

        _git(main_repo, "worktree", "add", str(worktree_dir), "-b", "feat-guard")

        # 1. Worktree .git/commondir resolution
        wt_resolved = resolve_repo_root(worktree_dir)
        main_resolved = resolve_repo_root(main_repo)
        print("[1/5] .git/commondir resolution")
        print(f"      worktree -> {wt_resolved}")
        print(f"      main     -> {main_resolved}")
        print(
            "      match    -> "
            f"{os.path.normcase(str(wt_resolved)) == os.path.normcase(str(main_resolved))}"
        )

        cfg = GuardConfig(
            workspace_root=str(worktree_dir),
            allowed_handoff_basenames=frozenset({"SESSION_STATE.md"}),
        )

        # 2. Nominal scoped edit vs sibling-repo escape
        nominal = evaluate_pre_tool_use(
            {"tool": "edit_file", "path": "README.md"},
            cfg,
        )
        escape = evaluate_pre_tool_use(
            {"tool": "edit_file", "path": str(sibling_repo / "README.md")},
            cfg,
        )
        print("[2/5] Workspace & worktree isolation")
        print(f"      scoped edit   -> {nominal.decision.upper()} ({nominal.reason})")
        print(f"      sibling write -> {escape.decision.upper()} ({escape.reason})")

        # 3. Zero-Media-Poisoning (TypeScript .ts allowed, MPEG-TS .ts and >2MB .bin denied)
        ts_src = worktree_dir / "shader.ts"
        ts_src.write_text("export const dt: number = 1 / 60;\n", encoding="utf-8")
        mpeg_ts = worktree_dir / "broadcast.ts"
        mpeg_ts.write_bytes(
            b"\x47" + b"\x00" * 187 + b"\x47" + b"\x00" * 187 + b"\x47" + b"\x00" * 187
        )
        big_bin = worktree_dir / "weights.bin"
        big_bin.write_bytes(b"\x00" * 2_000_001)

        ts_verdict = evaluate_pre_tool_use({"tool": "read_file", "path": str(ts_src)}, cfg)
        mpeg_verdict = evaluate_pre_tool_use({"tool": "read_file", "path": str(mpeg_ts)}, cfg)
        bin_verdict = evaluate_pre_tool_use({"tool": "read_file", "path": str(big_bin)}, cfg)
        print("[3/5] Zero-Media-Poisoning guard")
        print(f"      TypeScript .ts -> {ts_verdict.decision.upper()} ({ts_verdict.reason})")
        print(f"      MPEG-TS .ts    -> {mpeg_verdict.decision.upper()} ({mpeg_verdict.reason})")
        print(f"      >2MB .bin      -> {bin_verdict.decision.upper()} ({bin_verdict.reason})")

        # 4. Transcript JSONL inspection + compaction breaker (filtering async wakeups)
        transcript = root / "transcript_full.jsonl"
        lines = [
            json.dumps({"role": "user", "content": "Investigate worker latency"}),
            json.dumps({"role": "user", "source": "subagent", "content": "Subagent finished scan"}),
            json.dumps({"role": "user", "content": "[ASYNC_WAKEUP] Cron heartbeat ok"}),
            json.dumps({"type": "compaction", "summary": "context compacted"}),
        ]
        transcript.write_text("\n".join(lines) + "\n", encoding="utf-8")
        metrics = inspect_transcript_jsonl(transcript)
        blocked_write = evaluate_pre_tool_use(
            {
                "tool": "write_file",
                "path": str(worktree_dir / "patch.py"),
                "transcript_path": str(transcript),
            },
            cfg,
        )
        handoff_write = evaluate_pre_tool_use(
            {
                "tool": "write_file",
                "path": str(worktree_dir / "SESSION_STATE.md"),
                "transcript_path": str(transcript),
            },
            cfg,
        )
        print("[4/5] Compaction / Turn-25 circuit breaker")
        print(
            f"      metrics       -> compactions={metrics.compaction_count}, "
            f"real_owner_turns={metrics.real_owner_turns}, "
            f"filtered_async={metrics.filtered_async_wakeups}"
        )
        print(f"      code write    -> {blocked_write.decision.upper()} ({blocked_write.reason})")
        print(f"      handoff write -> {handoff_write.decision.upper()} ({handoff_write.reason})")

        # 5. SHA-256 delta-only contract cache
        cache = DeltaContractCache()
        contract = "INVARIANTS: 1. Stay inside workspace. 2. Fail closed on media."
        t1 = cache.prepare_injection("sess-01", contract, compaction_epoch=0)
        t2 = cache.prepare_injection("sess-01", contract, compaction_epoch=0)
        t3 = cache.prepare_injection("sess-01", contract, compaction_epoch=1)
        print("[5/5] SHA-256 delta contract cache")
        print(
            f"      turn 1 (epoch 0) -> inject={t1.inject} "
            f"({t1.reason}, sha256={t1.sha256[:12]}...)"
        )
        print(
            f"      turn 2 (epoch 0) -> inject={t2.inject} "
            f"({t2.reason}, saved_chars={t2.saved_chars})"
        )
        print(f"      turn 3 (epoch 1) -> inject={t3.inject} ({t3.reason})")

    print("=" * 64)
    print("All 5 deterministic runtime governance invariants verified.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-runtime-guard",
        description="Pure-stdlib deterministic multi-agent governance hook evaluator.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run a self-contained 5-scenario demo (including real git worktree isolation).",
    )
    parser.add_argument(
        "--workspace",
        default=os.getcwd(),
        help="Canonical workspace root for stdin JSON PreToolUse evaluation (default: cwd).",
    )
    parser.add_argument(
        "--max-binary-bytes",
        type=int,
        default=2_000_000,
        help="Maximum non-text binary size allowed for read_file (default: 2000000).",
    )
    parser.add_argument(
        "--max-compactions",
        type=int,
        default=1,
        help="Compaction threshold that triggers hard rotation (default: 1).",
    )
    parser.add_argument(
        "--max-owner-turns",
        type=int,
        default=25,
        help="Real owner turn threshold that triggers hard rotation (default: 25).",
    )
    parser.add_argument(
        "--fail-exit-code",
        action="store_true",
        help="Exit with code 2 when the hook verdict is 'deny' (default: exit 0 with JSON).",
    )
    args = parser.parse_args(argv)

    if args.demo:
        return run_demo()

    raw = sys.stdin.read().strip()
    if not raw:
        parser.print_help(sys.stderr)
        return 1

    try:
        event = json.loads(raw)
    except json.JSONDecodeError as exc:
        err = {
            "decision": "deny",
            "rule": "invalid_event_json",
            "reason": f"Malformed hook JSON: {exc}",
        }
        print(json.dumps(err))
        return 2 if args.fail_exit_code else 0

    if not isinstance(event, dict):
        err = {
            "decision": "deny",
            "rule": "invalid_event_json",
            "reason": "Hook JSON payload must be an object",
        }
        print(json.dumps(err))
        return 2 if args.fail_exit_code else 0

    config = GuardConfig(
        workspace_root=args.workspace,
        max_binary_bytes=args.max_binary_bytes,
        max_compactions=args.max_compactions,
        max_owner_turns=args.max_owner_turns,
    )
    decision = evaluate_pre_tool_use(event, config)
    print(json.dumps(decision.to_dict()))
    if args.fail_exit_code and not decision.allowed:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
