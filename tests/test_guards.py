"""Comprehensive stdlib unit tests for agent_runtime_guard."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from agent_runtime_guard import (
    AV_EXTENSIONS,
    TEXT_EXTENSIONS,
    DeltaContractCache,
    GuardConfig,
    SessionCircuitBreaker,
    SessionMetrics,
    check_media_poisoning,
    check_shell_command,
    check_workspace_isolation,
    detect_harness_format,
    evaluate_pre_tool_use,
    format_hook_output,
    inspect_transcript_jsonl,
    normalize_hook_event,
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

        _run_git(
            self.main_repo,
            "worktree",
            "add",
            str(self.worktree_dir),
            "-b",
            "feature/isolation",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_resolve_repo_root_handles_main_repo_and_linked_worktree_commondir(self) -> None:
        expected = os.path.normcase(os.path.realpath(self.main_repo))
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

    def test_resolve_repo_root_handles_submodule_gitfile_without_commondir(self) -> None:
        # Submodule layout: .git file points to parent/.git/modules/sub without a commondir file.
        sub_dir = self.main_repo / "vendor" / "submod"
        sub_dir.mkdir(parents=True)
        modules_gitdir = self.main_repo / ".git" / "modules" / "submod"
        modules_gitdir.mkdir(parents=True)
        (sub_dir / ".git").write_text(
            "gitdir: ../../.git/modules/submod\n",
            encoding="utf-8",
        )
        (sub_dir / "lib.py").write_text("x = 1\n", encoding="utf-8")

        resolved = resolve_repo_root(sub_dir / "lib.py")
        self.assertIsNotNone(resolved)
        self.assertEqual(
            os.path.normcase(str(resolved)),
            os.path.normcase(os.path.realpath(sub_dir)),
        )

    def test_resolve_repo_root_returns_none_outside_git(self) -> None:
        self.assertIsNone(resolve_repo_root(self.non_git_dir))

    def test_workspace_isolation_anchors_relative_paths_to_workspace_root(self) -> None:
        # Even when cwd differs, relative paths must anchor to workspace_root.
        orig_cwd = os.getcwd()
        try:
            os.chdir(self.non_git_dir)
            ok = check_workspace_isolation("src/app.py", self.worktree_dir)
            self.assertTrue(ok.allowed)

            escape = check_workspace_isolation("../repo-beta/src/app.py", self.worktree_dir)
            self.assertFalse(escape.allowed)
            self.assertIn("sibling git repository", escape.reason)
        finally:
            os.chdir(orig_cwd)

    def test_workspace_isolation_allows_scoped_file_and_denies_escapes(self) -> None:
        ok = check_workspace_isolation(self.worktree_dir / "src" / "app.py", self.worktree_dir)
        self.assertTrue(ok.allowed)

        empty = check_workspace_isolation("", self.worktree_dir)
        self.assertFalse(empty.allowed)
        self.assertEqual(empty.rule, "workspace_isolation")

        sibling_escape = check_workspace_isolation(
            self.sibling_repo / "src" / "app.py",
            self.worktree_dir,
        )
        self.assertFalse(sibling_escape.allowed)
        self.assertEqual(sibling_escape.rule, "workspace_isolation")
        self.assertIn("sibling git repository", sibling_escape.reason)

        traversal_target = self.worktree_dir / ".." / "repo-beta" / "src" / "app.py"
        self.assertFalse(check_workspace_isolation(traversal_target, self.worktree_dir).allowed)

        outside_verdict = check_workspace_isolation(
            self.non_git_dir / "notes.txt",
            self.worktree_dir,
        )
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
    def test_av_and_text_extensions_are_strictly_disjoint(self) -> None:
        overlap = AV_EXTENSIONS & TEXT_EXTENSIONS
        self.assertEqual(overlap, frozenset(), f"Extension overlap detected: {overlap}")

    def test_blocks_audio_and_video_extensions_case_insensitively(self) -> None:
        for filename in (
            "shot.mp4",
            "CLIP.MOV",
            "voice.wav",
            "audio.mp3",
            "capture.mkv",
            "stream.webm",
            "camera.m2ts",
        ):
            verdict = check_media_poisoning(filename)
            self.assertFalse(verdict.allowed, f"{filename} should be denied")
            self.assertEqual(verdict.rule, "zero_media_poisoning")

    def test_allows_typescript_ts_and_blocks_mpeg_ts_binary_via_magic_bytes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arg_ts_") as tmp:
            root = Path(tmp)

            # Non-existent or UTF-8 TypeScript source files must be allowed
            self.assertTrue(check_media_poisoning(root / "virtual_module.ts").allowed)

            ts_source = root / "physics.ts"
            ts_source.write_text(
                "export interface Vec3 { x: number; y: number; z: number; }\n",
                encoding="utf-8",
            )
            self.assertTrue(check_media_poisoning(ts_source).allowed)

            # 188-byte MPEG-2 Transport Stream sync cadence (0x47 at 0, 188, 376) must be denied
            mpeg_ts = root / "capture.ts"
            packet = b"\x47" + b"\x1f" * 187
            mpeg_ts.write_bytes(packet * 3)
            verdict = check_media_poisoning(mpeg_ts)
            self.assertFalse(verdict.allowed)
            self.assertEqual(verdict.rule, "zero_media_poisoning")
            self.assertEqual(verdict.details.get("detected"), "mpeg_ts_binary")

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
            large_text.write_bytes(b"{}\n" * 800_000)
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
                json.dumps({"role": "user", "content": "[DELEGATE_MESSAGE] Child finished audit"}),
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

    def test_circuit_breaker_trips_at_turn_25_and_blocks_shell_handoff_bypass(self) -> None:
        breaker = SessionCircuitBreaker(
            max_compactions=1,
            max_owner_turns=25,
            allowed_handoff_basenames=frozenset({"SESSION_STATE.md"}),
        )

        m24 = SessionMetrics(
            compaction_count=0,
            real_owner_turns=24,
            filtered_async_wakeups=12,
            total_records=60,
        )
        self.assertFalse(breaker.should_rotate(m24))
        self.assertTrue(breaker.check_tool("edit_file", m24, "src/app.py").allowed)

        m25 = SessionMetrics(
            compaction_count=0,
            real_owner_turns=25,
            filtered_async_wakeups=12,
            total_records=62,
        )
        self.assertTrue(breaker.should_rotate(m25))
        self.assertFalse(breaker.check_tool("edit_file", m25, "src/app.py").allowed)
        self.assertFalse(breaker.check_tool("delegate_task", m25).allowed)
        self.assertFalse(breaker.check_tool("run_command", m25, "/repo/SESSION_STATE.md").allowed)
        self.assertTrue(breaker.check_tool("read_file", m25, "src/app.py").allowed)
        self.assertTrue(breaker.check_tool("write_file", m25, "/repo/SESSION_STATE.md").allowed)

        m_comp = SessionMetrics(
            compaction_count=1,
            real_owner_turns=2,
            filtered_async_wakeups=0,
            total_records=5,
        )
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

            r1 = cache.prepare_injection("thread-1", contract_v1, compaction_epoch=0)
            self.assertTrue(r1.inject)
            self.assertEqual(r1.reason, "initial_session_injection")
            self.assertEqual(r1.payload, contract_v1)

            r2 = cache.prepare_injection("thread-1", contract_v1, compaction_epoch=0)
            self.assertFalse(r2.inject)
            self.assertEqual(r2.reason, "unchanged_steady_turn")
            self.assertEqual(r2.payload, "")
            self.assertEqual(r2.saved_chars, len(contract_v1))

            reloaded = DeltaContractCache(state_file=state_path)
            r3 = reloaded.prepare_injection("thread-1", contract_v1, compaction_epoch=0)
            self.assertFalse(r3.inject)

            r4 = reloaded.prepare_injection("thread-1", contract_v1, compaction_epoch=1)
            self.assertTrue(r4.inject)
            self.assertEqual(r4.reason, "compaction_epoch_incremented")
            self.assertEqual(r4.payload, contract_v1)

            contract_v2 = contract_v1 + "\nRULE 3: Rotate at turn 25."
            r5 = reloaded.prepare_injection("thread-1", contract_v2, compaction_epoch=1)
            self.assertTrue(r5.inject)
            self.assertEqual(r5.reason, "contract_hash_changed")

    def test_concurrent_atomic_persistence_is_race_free(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arg_race_") as tmp:
            state_path = Path(tmp) / "delta_cache.json"
            cache = DeltaContractCache(state_file=state_path)

            def worker(idx: int) -> bool:
                res1 = cache.prepare_injection(f"sess-{idx}", f"CONTRACT-{idx}", compaction_epoch=0)
                res2 = cache.prepare_injection(f"sess-{idx}", f"CONTRACT-{idx}", compaction_epoch=0)
                return res1.inject and (not res2.inject)

            with ThreadPoolExecutor(max_workers=8) as pool:
                outcomes = list(pool.map(worker, range(24)))

            self.assertTrue(all(outcomes))
            persisted = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(len(persisted), 24)
            # No leaked temporary files left in directory
            leftover = [p.name for p in Path(tmp).iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftover, [])


class EngineAndCliTests(unittest.TestCase):
    def test_fail_closed_on_missing_tool_missing_path_and_unreadable_transcript(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arg_fc_") as tmp:
            ws = Path(tmp) / "workspace"
            outside = Path(tmp) / "outside"
            ws.mkdir()
            outside.mkdir()
            cfg = GuardConfig(workspace_root=str(ws))

            # Missing tool -> deny
            self.assertFalse(evaluate_pre_tool_use({}, cfg).allowed)

            # Mutating tool without path -> deny (fail-closed)
            no_path = evaluate_pre_tool_use({"tool": "write_file"}, cfg)
            self.assertFalse(no_path.allowed)
            self.assertEqual(no_path.rule, "workspace_isolation")

            # Missing transcript_path -> deny (fail-closed)
            bad_tr = evaluate_pre_tool_use(
                {
                    "tool": "write_file",
                    "path": str(ws / "ok.py"),
                    "transcript_path": str(ws / "missing.jsonl"),
                },
                cfg,
            )
            self.assertFalse(bad_tr.allowed)
            self.assertEqual(bad_tr.rule, "session_circuit_breaker")

            # Malformed session metrics -> deny (fail-closed)
            bad_sess = evaluate_pre_tool_use(
                {
                    "tool": "write_file",
                    "path": str(ws / "ok.py"),
                    "session": {"compaction_count": "not-an-int"},
                },
                cfg,
            )
            self.assertFalse(bad_sess.allowed)
            self.assertEqual(bad_sess.rule, "invalid_session_metrics")

            # run_command targeting outside cwd -> deny
            bad_cwd = evaluate_pre_tool_use(
                {"tool": "run_command", "cwd": str(outside)},
                cfg,
            )
            self.assertFalse(bad_cwd.allowed)
            self.assertEqual(bad_cwd.rule, "workspace_isolation")

    def test_evaluate_pre_tool_use_and_stdin_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arg_cli_") as tmp:
            ws = Path(tmp)
            cfg = GuardConfig(workspace_root=str(ws))

            allow_ev = {
                "tool": "write_file",
                "path": "ok.py",
                "session": {"compaction_count": 0, "real_owner_turns": 3},
            }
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
        self.assertIn(
            "All 5 deterministic runtime governance invariants verified.",
            stdout_buf.getvalue(),
        )


class MultiHarnessAndShellGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="arg_v03_")
        self.base = Path(self._tmp.name)
        self.ws = self.base / "workspace"
        self.sibling = self.base / "sibling-repo"
        self.ws.mkdir()
        self.sibling.mkdir()
        for repo in (self.ws, self.sibling):
            _run_git(repo, "init")
            _run_git(repo, "config", "user.email", "test@example.invalid")
            _run_git(repo, "config", "user.name", "Test Suite")
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "init")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_claude_code_pretooluse_payloads_and_exit_2_contract(self) -> None:
        # Recorded official Claude Code PreToolUse payloads: Write, Edit, Read, Bash, unknown tool
        claude_write_escape = {
            "session_id": "cc-sess-01",
            "cwd": str(self.ws),
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {
                "file_path": str(self.sibling / "leak.py"),
                "content": "print('escape')\n",
            },
        }
        norm, fmt = normalize_hook_event(claude_write_escape)
        self.assertEqual(fmt, "claude-code")
        self.assertEqual(norm["tool"], "write_file")

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO(json.dumps(claude_write_escape))),
            patch("sys.stdout", stdout_buf),
            patch("sys.stderr", stderr_buf),
        ):
            rc = cli_main(["--workspace", str(self.ws)])
        # Claude Code deny MUST exit 2 + stderr + hookSpecificOutput.permissionDecision == "deny"
        self.assertEqual(rc, 2)
        out = json.loads(stdout_buf.getvalue())
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PreToolUse")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("sibling git repository", stderr_buf.getvalue())

        # Claude Code Read on .mp4 -> denied with exit 2
        claude_read_av = {
            "session_id": "cc-sess-01",
            "cwd": str(self.ws),
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": str(self.ws / "preview.mp4")},
        }
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO(json.dumps(claude_read_av))),
            patch("sys.stdout", stdout_buf),
            patch("sys.stderr", stderr_buf),
        ):
            rc = cli_main(["--workspace", str(self.ws)])
        self.assertEqual(rc, 2)
        self.assertEqual(
            json.loads(stdout_buf.getvalue())["hookSpecificOutput"]["permissionDecision"],
            "deny",
        )

        # Claude Code MultiEdit inside workspace -> silent exit 0 (never auto-approves!)
        claude_edit_ok = {
            "session_id": "cc-sess-01",
            "cwd": str(self.ws),
            "hook_event_name": "PreToolUse",
            "tool_name": "MultiEdit",
            "tool_input": {"file_path": str(self.ws / "app.py"), "edits": []},
        }
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO(json.dumps(claude_edit_ok))),
            patch("sys.stdout", stdout_buf),
            patch("sys.stderr", stderr_buf),
        ):
            rc = cli_main(["--workspace", str(self.ws)])
        self.assertEqual(rc, 0)
        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertEqual(stderr_buf.getvalue(), "")

        # Claude Code PowerShell tool escaping workspace -> denied with exit 2
        claude_ps_escape = {
            "session_id": "cc-sess-01",
            "cwd": str(self.ws),
            "hook_event_name": "PreToolUse",
            "tool_name": "PowerShell",
            "tool_input": {
                "command": f"Set-Content -Path '{self.sibling / 'leak.txt'}' -Value 'x'",
            },
        }
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO(json.dumps(claude_ps_escape))),
            patch("sys.stdout", stdout_buf),
            patch("sys.stderr", stderr_buf),
        ):
            rc = cli_main(["--workspace", str(self.ws)])
        self.assertEqual(rc, 2)
        self.assertEqual(
            json.loads(stdout_buf.getvalue())["hookSpecificOutput"]["permissionDecision"],
            "deny",
        )

        # Unknown Claude Code tool (e.g. WebFetch) keeps explicit name and safe allow default
        claude_unknown = {
            "session_id": "cc-sess-01",
            "cwd": str(self.ws),
            "hook_event_name": "PreToolUse",
            "tool_name": "WebFetch",
            "tool_input": {"url": "https://example.com"},
        }
        norm_u, fmt_u = normalize_hook_event(claude_unknown)
        self.assertEqual(fmt_u, "claude-code")
        self.assertEqual(norm_u["tool"], "WebFetch")
        self.assertTrue(evaluate_pre_tool_use(claude_unknown, GuardConfig(str(self.ws))).allowed)

    def test_antigravity_recorded_pretooluse_payloads_and_handoff_flags(self) -> None:
        transcript = self.base / "transcript_full.jsonl"
        transcript.write_text(
            json.dumps({"role": "user", "content": "Do task"})
            + "\n"
            + json.dumps({"type": "compaction", "summary": "compacted"})
            + "\n",
            encoding="utf-8",
        )

        # Recorded Antigravity PreToolUse payload (write_file blocked under compaction)
        ag_write_code = {
            "hookEventName": "PreToolUse",
            "transcriptPath": str(transcript),
            "toolCall": {
                "name": "write_file",
                "args": {"Path": str(self.ws / "app.py"), "Content": "x = 2\n"},
            },
        }
        self.assertEqual(detect_harness_format(ag_write_code), "antigravity")
        stdout_buf = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO(json.dumps(ag_write_code))),
            patch("sys.stdout", stdout_buf),
        ):
            rc = cli_main(
                [
                    "--workspace",
                    str(self.ws),
                    "--handoff-file",
                    "CAREER_STATE.md",
                    "--handoff-file",
                    "ACTIVE_THREAD.txt",
                ]
            )
        self.assertEqual(rc, 0)
        out = json.loads(stdout_buf.getvalue())
        self.assertEqual(out["decision"], "deny")
        self.assertIn("COMPACTION/TURN BREAKER", out["reason"])

        # Same compacted session writing allowed --handoff-file CAREER_STATE.md -> allow
        ag_write_handoff = {
            "hookEventName": "PreToolUse",
            "transcriptPath": str(transcript),
            "toolCall": {
                "name": "write_file",
                "args": {"Path": str(self.ws / "CAREER_STATE.md"), "Content": "state\n"},
            },
        }
        stdout_buf = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO(json.dumps(ag_write_handoff))),
            patch("sys.stdout", stdout_buf),
        ):
            rc = cli_main(
                [
                    "--workspace",
                    str(self.ws),
                    "--handoff-file",
                    "CAREER_STATE.md",
                    "--handoff-file",
                    "ACTIVE_THREAD.txt",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(stdout_buf.getvalue())["decision"], "allow")

    def test_best_effort_static_shell_guard_blocks_escapes_and_allows_reads(self) -> None:
        for bad_cmd in (
            f"echo leak > {self.sibling / 'out.txt'}",
            f"echo leak >> '{self.sibling / 'out.txt'}'",
            f"Set-Content -Path '{self.sibling / 'out.txt'}' -Value 'x'",
            f"Out-File -FilePath '{self.sibling / 'out.txt'}'",
            f"rm -rf {self.sibling / 'app.py'}",
            f"mv app.py {self.sibling / 'moved.py'}",
            f"cp app.py {self.sibling / 'copied.py'}",
            f"git -C '{self.sibling}' commit -m 'escape'",
            f"git -C '{self.sibling}' reset --hard HEAD",
            "echo x > ../sibling-repo/escape.txt",
            "cd ../sibling-repo && rm app.py",
            "cd ../sibling-repo; git commit -m 'escape'",
            "echo ok & rm ../sibling-repo/app.py",
            "echo leak > ~/outside_home_escape.txt",
            "rm ~/outside_home_escape.txt",
        ):
            verdict = check_shell_command(bad_cmd, str(self.ws))
            self.assertFalse(verdict.allowed, f"Expected shell guard to deny: {bad_cmd}")
            self.assertEqual(verdict.rule, "shell_workspace_guard")

        # Also verify via Claude Code Bash PreToolUse event end-to-end
        bash_escape = {
            "session_id": "cc-shell",
            "cwd": str(self.ws),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": f"git -C '{self.sibling}' add -A"},
        }
        res_bash = evaluate_pre_tool_use(bash_escape, GuardConfig(str(self.ws)))
        self.assertFalse(res_bash.allowed)
        self.assertEqual(res_bash.rule, "shell_workspace_guard")

        # Clean local writes and cross-repo read-only commands stay allowed
        for ok_cmd in (
            f"git -C '{self.sibling}' status -sb",
            f"git -C '{self.sibling}' log -n 5 --oneline",
            f"cat '{self.sibling / 'app.py'}'",
            "echo ok > local_artifact.txt",
            "pytest -q",
        ):
            verdict = check_shell_command(ok_cmd, str(self.ws))
            self.assertTrue(verdict.allowed, f"Expected shell guard to allow: {ok_cmd}")

    def test_cli_pre_invocation_delta_contract_cache(self) -> None:
        cache_file = self.base / "delta_cache.json"
        contract_file = self.ws / "AGENTS.md"
        contract_file.write_text("RULE 1: Workspace lock.\nRULE 2: Zero media.\n", encoding="utf-8")
        transcript = self.base / "tr.jsonl"
        first_line = json.dumps({"role": "user", "content": "hi"}) + "\n"
        transcript.write_text(first_line, encoding="utf-8")

        # Turn 1 -> inject=True
        out1 = io.StringIO()
        with patch("sys.stdout", out1):
            rc1 = cli_main(
                [
                    "pre-invocation",
                    "--delta-cache-file",
                    str(cache_file),
                    "--contract-file",
                    str(contract_file),
                    "--session-id",
                    "sess-cli-1",
                    "--transcript-path",
                    str(transcript),
                ]
            )
        self.assertEqual(rc1, 0)
        d1 = json.loads(out1.getvalue())
        self.assertTrue(d1["inject"])
        self.assertEqual(d1["reason"], "initial_session_injection")

        # Turn 2 unchanged -> inject=False (0 tokens)
        out2 = io.StringIO()
        with patch("sys.stdout", out2):
            rc2 = cli_main(
                [
                    "--delta-cache-file",
                    str(cache_file),
                    "--contract-file",
                    str(contract_file),
                    "--session-id",
                    "sess-cli-1",
                    "--transcript-path",
                    str(transcript),
                ]
            )
        self.assertEqual(rc2, 0)
        d2 = json.loads(out2.getvalue())
        self.assertFalse(d2["inject"])
        self.assertEqual(d2["reason"], "unchanged_steady_turn")
        self.assertGreater(d2["saved_chars"], 0)

        # Compaction occurs in transcript -> inject=True again
        with transcript.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "compaction"}) + "\n")
        out3 = io.StringIO()
        with patch("sys.stdout", out3):
            rc3 = cli_main(
                [
                    "pre-invocation",
                    "--delta-cache-file",
                    str(cache_file),
                    "--contract-file",
                    str(contract_file),
                    "--session-id",
                    "sess-cli-1",
                    "--transcript-path",
                    str(transcript),
                ]
            )
        self.assertEqual(rc3, 0)
        d3 = json.loads(out3.getvalue())
        self.assertTrue(d3["inject"])
        self.assertEqual(d3["reason"], "compaction_epoch_incremented")
        self.assertEqual(d3["compaction_epoch"], 1)

    def test_claude_code_nested_transcript_jsonl_turns_and_compact_boundary(self) -> None:
        tr = self.base / "claude_session.jsonl"
        lines = [
            json.dumps(
                {
                    "type": "user",
                    "uuid": "u1",
                    "message": {"role": "user", "content": "Fix the build"},
                }
            ),
            # Tool result inside type="user" must NOT count as a new owner turn
            json.dumps(
                {
                    "type": "user",
                    "uuid": "u2",
                    "message": {
                        "role": "user",
                        "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}],
                    },
                }
            ),
            # Sidechain / meta / compact summary must be filtered as non-owner turns
            json.dumps(
                {
                    "type": "user",
                    "isSidechain": True,
                    "message": {"role": "user", "content": "Subagent prompt"},
                }
            ),
            json.dumps(
                {
                    "type": "user",
                    "isMeta": True,
                    "message": {"role": "user", "content": "System hook note"},
                }
            ),
            # Harness-injected <system-reminder> user record must NOT count as owner turn
            json.dumps(
                {
                    "type": "user",
                    "uuid": "u-rem",
                    "message": {
                        "role": "user",
                        "content": "<system-reminder>\nContext refresh\n</system-reminder>",
                    },
                }
            ),
            json.dumps(
                {
                    "type": "user",
                    "uuid": "u3",
                    "message": {"role": "user", "content": [{"type": "text", "text": "Turn 2"}]},
                }
            ),
            json.dumps({"type": "system", "subtype": "compact_boundary", "tokensBefore": 190000}),
            json.dumps(
                {
                    "type": "user",
                    "isCompactSummary": True,
                    "message": {"role": "user", "content": "Summary of prior conversation"},
                }
            ),
        ]
        tr.write_text("\n".join(lines) + "\n", encoding="utf-8")

        metrics = inspect_transcript_jsonl(tr)
        self.assertEqual(metrics.real_owner_turns, 2)
        self.assertEqual(metrics.filtered_async_wakeups, 4)
        self.assertEqual(metrics.compaction_count, 1)

        # Verify Claude Code PreToolUse Write is blocked once compact_boundary occurred
        ev = {
            "session_id": "cc-compact",
            "cwd": str(self.ws),
            "hook_event_name": "PreToolUse",
            "transcript_path": str(tr),
            "tool_name": "Write",
            "tool_input": {"file_path": str(self.ws / "app.py"), "content": "x = 2\n"},
        }
        verdict = evaluate_pre_tool_use(ev, GuardConfig(str(self.ws)))
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.rule, "session_circuit_breaker")

    def test_format_hook_output_contracts(self) -> None:
        allow = {"decision": "allow", "rule": "ok", "reason": "allowed"}
        p_cc_ok, rc_cc_ok, err_cc_ok = format_hook_output(allow, "claude-code")
        self.assertIsNone(p_cc_ok)
        self.assertEqual(rc_cc_ok, 0)
        self.assertEqual(err_cc_ok, "")

        deny = {"decision": "deny", "rule": "r", "reason": "blocked"}
        p_cc, rc_cc, err_cc = format_hook_output(deny, "claude-code")
        self.assertEqual(rc_cc, 2)
        self.assertEqual(err_cc, "blocked")
        assert p_cc is not None
        self.assertEqual(p_cc["hookSpecificOutput"]["permissionDecision"], "deny")

        p_ag, rc_ag, err_ag = format_hook_output(deny, "antigravity")
        self.assertEqual(rc_ag, 0)
        self.assertEqual(err_ag, "")
        self.assertEqual(p_ag, {"decision": "deny", "reason": "blocked"})

        # Empty stdin in explicit claude-code format must fail closed with exit 2
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO("")),
            patch("sys.stdout", stdout_buf),
            patch("sys.stderr", stderr_buf),
        ):
            rc_empty = cli_main(["--workspace", str(self.ws), "--format", "claude-code"])
        self.assertEqual(rc_empty, 2)
        self.assertEqual(
            json.loads(stdout_buf.getvalue())["hookSpecificOutput"]["permissionDecision"],
            "deny",
        )


if __name__ == "__main__":
    unittest.main()
