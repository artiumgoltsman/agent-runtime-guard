"""Comprehensive stdlib unit tests for agent_runtime_guard."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agent_runtime_guard import (
    DeltaContractCache,
    GuardConfig,
    SessionCircuitBreaker,
    SessionMetrics,
    check_media_poisoning,
    check_workspace_isolation,
    evaluate_pre_tool_use,
    inspect_transcript_jsonl,
    resolve_repo_root,
)
from agent_runtime_guard.cli import main as cli_main


def _run_git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


class WorktreeAndIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="arg_test_")
        self.base = Path(self._tmp.name)
        self.main_repo = self.base / "repo-alpha"
        self.worktree_dir = self.base / "repo-alpha-wt"
        self.sibling_repo = self.base / "repo-beta"
        self.non_git_dir = self.base / "plain-dir"
        for d in (self.main_repo, self.sibling_repo, self.non_git_dir):
            d.mkdir()

        for repo in (self.main_repo, self.sibling_repo):
            _run_git(repo, "init")
            _run_git(repo, "config", "user.email", "test@example.invalid")
            _run_git(repo, "config", "user.name", "Test Suite")
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "initial commit")

        _run_git(self.main_repo, "worktree", "add", str(self.worktree_dir), "-b", "feature/isolation")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_resolve_repo_root_handles_main_repo_and_linked_worktree_commondir(self) -> None:
        expected = os.path.normcase(os.path.realpath(self.main_repo))

        # Linked worktree must have a .git *file* (not a directory)
        self.assertTrue((self.worktree_dir / ".git").is_file())

        for candidate in (
            self.main_repo,
            self.main_repo / "src" / "app.py",
            self.worktree_dir,
            self.worktree_dir / "src",
            self.worktree_dir / "src" / "app.py",
            self.worktree_dir / "src" / "new_uncreated_file.py",
        ):
            resolved = resolve_repo_root(candidate)
            self.assertIsNotNone(resolved, f"Failed to resolve repo root for {candidate}")
            self.assertEqual(os.path.normcase(str(resolved)), expected)

    def test_resolve_repo_root_returns_none_outside_git(self) -> None:
        self.assertIsNone(resolve_repo_root(self.non_git_dir))

    def test_workspace_isolation_allows_scoped_file_and_denies_sibling_repo_escape(self) -> None:
        ok = check_workspace_isolation(self.worktree_dir / "src" / "app.py", self.worktree_dir)
        self.assertTrue(ok.allowed)

        # Sibling repo escape via direct path
        sibling_escape = check_workspace_isolation(self.sibling_repo / "src" / "app.py", self.worktree_dir)
        self.assertFalse(sibling_escape.allowed)
        self.assertEqual(sibling_escape.rule, "workspace_isolation")
        self.assertIn("sibling git repository", sibling_escape.reason)

        # Parent traversal escape (`..`) into sibling repo
        traversal_target = self.worktree_dir / ".." / "repo-beta" / "src" / "app.py"
        traversal_verdict = check_workspace_isolation(traversal_target, self.worktree_dir)
        self.assertFalse(traversal_verdict.allowed)

        # Escape to non-git parent directory
        outside_verdict = check_workspace_isolation(self.non_git_dir / "notes.txt", self.worktree_dir)
        self.assertFalse(outside_verdict.allowed)

    def test_workspace_isolation_blocks_symlink_escape_when_supported(self) -> None:
        link_path = self.worktree_dir / "escape_link.py"
        try:
            os.symlink(self.sibling_repo / "src" / "app.py", link_path)
        except OSError:
            self.skipTest("OS privilege required to create symlinks in this environment")

        verdict = check_workspace_isolation(link_path, self.worktree_dir)
        self.assertFalse(verdict.allowed)
        self.assertIn("sibling git repository", verdict.reason)


class MediaPoisoningTests(unittest.TestCase):
    def test_blocks_audio_and_video_extensions_case_insensitively(self) -> None:
        for filename in ("shot.mp4", "CLIP.MOV", "voice.wav", "audio.mp3", "capture.mkv", "stream.webm"):
            verdict = check_media_poisoning(filename)
            self.assertFalse(verdict.allowed, f"{filename} should be denied")
            self.assertEqual(verdict.rule, "zero_media_poisoning")

    def test_blocks_large_non_text_binaries_and_allows_boundary_and_text(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arg_media_") as tmp:
            root = Path(tmp)

            exact_boundary = root / "model_exact.bin"
            exact_boundary.write_bytes(b"\x00" * 2_000_000)
            self.assertTrue(check_media_poisoning(exact_boundary).allowed)

            over_boundary = root / "model_large.bin"
            over_boundary.write_bytes(b"\x00" * 2_000_001)
            verdict = check_media_poisoning(over_boundary)
            self.assertFalse(verdict.allowed)
            self.assertEqual(verdict.details["size_bytes"], 2_000_001)

            large_text = root / "transcript_huge.jsonl"
            large_text.write_bytes(b"{}\n" * 800_000)  # 2.4 MB text file
            self.assertTrue(check_media_poisoning(large_text).allowed)


class TranscriptAndCircuitBreakerTests(unittest.TestCase):
    def test_inspect_transcript_filters_async_wakeups_and_counts_compactions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arg_sess_") as tmp:
            transcript = Path(tmp) / "transcript.jsonl"
            records = [
                json.dumps({"role": "user", "content": "Owner turn 1"}),
                json.dumps({"role": "assistant", "content": "Working on it"}),
                json.dumps({"role": "user", "source": "subagent", "content": "Subagent done"}),
                json.dumps({"role": "user", "source": "cron", "content": "Scheduled tick"}),
                json.dumps({"role": "user", "is_async_wakeup": True, "content": "Timer"}),
                json.dumps({"role": "user", "content": "[ASYNC_WAKEUP] Background job exited 0"}),
                json.dumps({"role": "user", "content": "[DELEGATE_MESSAGE] Child agent finished audit"}),
                "not valid json {{{",
                json.dumps({"role": "user", "content": "Owner turn 2"}),
                json.dumps({"type": "compaction", "tokens_before": 180000}),
            ]
            transcript.write_text("\n".join(records) + "\n", encoding="utf-8")

            metrics = inspect_transcript_jsonl(transcript)
            self.assertEqual(metrics.real_owner_turns, 2)
            self.assertEqual(metrics.filtered_async_wakeups, 5)
            self.assertEqual(metrics.compaction_count, 1)
            self.assertEqual(metrics.malformed_lines, 1)
            self.assertEqual(metrics.total_records, 9)

    def test_circuit_breaker_trips_at_turn_25_and_compaction_1(self) -> None:
        breaker = SessionCircuitBreaker(
            max_compactions=1,
            max_owner_turns=25,
            allowed_handoff_basenames=frozenset({"SESSION_STATE.md"}),
        )

        # Turn 24 with 0 compactions -> allowed
        m24 = SessionMetrics(compaction_count=0, real_owner_turns=24, filtered_async_wakeups=12, total_records=60)
        self.assertFalse(breaker.should_rotate(m24))
        self.assertTrue(breaker.check_tool("edit_file", m24, "src/app.py").allowed)

        # Turn 25 -> mutating tools blocked, read_file & explicit handoff file allowed
        m25 = SessionMetrics(compaction_count=0, real_owner_turns=25, filtered_async_wakeups=12, total_records=62)
        self.assertTrue(breaker.should_rotate(m25))
        self.assertFalse(breaker.check_tool("edit_file", m25, "src/app.py").allowed)
        self.assertFalse(breaker.check_tool("delegate_task", m25).allowed)
        self.assertTrue(breaker.check_tool("read_file", m25, "src/app.py").allowed)
        self.assertTrue(breaker.check_tool("write_file", m25, "/repo/SESSION_STATE.md").allowed)

        # Compaction >= 1 even on turn 2 -> hard rotation lock
        m_comp = SessionMetrics(compaction_count=1, real_owner_turns=2, filtered_async_wakeups=0, total_records=5)
        self.assertTrue(breaker.should_rotate(m_comp))
        verdict = breaker.check_tool("write_file", m_comp, "src/main.py")
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.rule, "session_circuit_breaker")


class DeltaContractCacheTests(unittest.TestCase):
    def test_zero_redundant_tokens_on_steady_turns_and_reinject_on_compaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arg_cache_") as tmp:
            state_path = Path(tmp) / "delta_cache.json"
            cache = DeltaContractCache(state_file=state_path)
            contract_v1 = "RULE 1: Workspace lock.\nRULE 2: Zero media poisoning."

            # First turn injects full contract
            r1 = cache.prepare_injection("thread-1", contract_v1, compaction_epoch=0)
            self.assertTrue(r1.inject)
            self.assertEqual(r1.reason, "initial_session_injection")
            self.assertEqual(r1.payload, contract_v1)

            # Second turn with same contract and epoch -> 0 tokens injected
            r2 = cache.prepare_injection("thread-1", contract_v1, compaction_epoch=0)
            self.assertFalse(r2.inject)
            self.assertEqual(r2.reason, "unchanged_steady_turn")
            self.assertEqual(r2.payload, "")
            self.assertEqual(r2.saved_chars, len(contract_v1))

            # Reload from disk to verify persistence across separate hook subprocess invocations
            reloaded = DeltaContractCache(state_file=state_path)
            r3 = reloaded.prepare_injection("thread-1", contract_v1, compaction_epoch=0)
            self.assertFalse(r3.inject)

            # Compaction epoch increment forces automatic re-injection even with identical hash
            r4 = reloaded.prepare_injection("thread-1", contract_v1, compaction_epoch=1)
            self.assertTrue(r4.inject)
            self.assertEqual(r4.reason, "compaction_epoch_incremented")
            self.assertEqual(r4.payload, contract_v1)

            # Contract modification forces re-injection within the same epoch
            contract_v2 = contract_v1 + "\nRULE 3: Rotate at turn 25."
            r5 = reloaded.prepare_injection("thread-1", contract_v2, compaction_epoch=1)
            self.assertTrue(r5.inject)
            self.assertEqual(r5.reason, "contract_hash_changed")


class EngineAndCliTests(unittest.TestCase):
    def test_evaluate_pre_tool_use_and_stdin_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arg_cli_") as tmp:
            ws = Path(tmp)
            cfg = GuardConfig(workspace_root=str(ws))

            allow_ev = {"tool": "write_file", "path": str(ws / "ok.py"), "session": {"compaction_count": 0, "real_owner_turns": 3}}
            self.assertTrue(evaluate_pre_tool_use(allow_ev, cfg).allowed)

            deny_payload = json.dumps({"tool": "read_file", "path": str(ws / "demo.mp4")})
            stdout_buf = io.StringIO()
            with patch("sys.stdin", io.StringIO(deny_payload)), patch("sys.stdout", stdout_buf):
                rc = cli_main(["--workspace", str(ws), "--fail-exit-code"])
            self.assertEqual(rc, 2)
            out_obj = json.loads(stdout_buf.getvalue())
            self.assertEqual(out_obj["decision"], "deny")
            self.assertEqual(out_obj["rule"], "zero_media_poisoning")

    def test_cli_demo_runs_cleanly(self) -> None:
        stdout_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        self.assertIn("All 5 deterministic runtime governance invariants verified.", stdout_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
