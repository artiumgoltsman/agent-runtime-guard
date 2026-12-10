"""Unified PreToolUse hook evaluator combining workspace, media, and rotation guards."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from typing import Any

from .adapters import normalize_hook_event
from .media import DEFAULT_MAX_BINARY_BYTES, check_media_poisoning
from .models import HookDecision
from .session import (
    DEFAULT_MAX_COMPACTIONS,
    DEFAULT_MAX_OWNER_TURNS,
    SessionCircuitBreaker,
    SessionMetrics,
    inspect_transcript_jsonl,
)
from .shell_guard import check_shell_command
from .worktree import _canonical_path, check_workspace_isolation

WRITE_TOOLS: frozenset[str] = frozenset({"write_file", "edit_file", "delete_file"})


@dataclass(frozen=True)
class GuardConfig:
    """Configuration for ``evaluate_pre_tool_use``."""

    workspace_root: str
    max_binary_bytes: int = DEFAULT_MAX_BINARY_BYTES
    max_compactions: int = DEFAULT_MAX_COMPACTIONS
    max_owner_turns: int = DEFAULT_MAX_OWNER_TURNS
    allowed_handoff_basenames: frozenset[str] = field(default_factory=frozenset)


def _parse_int_metric(sess: dict[str, Any], key: str) -> int:
    raw = sess.get(key, 0)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"session.{key} must be an integer, got {raw!r}")
    return raw


def evaluate_pre_tool_use(event: dict[str, Any], config: GuardConfig) -> HookDecision:
    """Evaluate a canonical, Claude Code, or Antigravity PreToolUse event (fail-closed)."""
    norm_event, _ = normalize_hook_event(event)
    raw_tool = norm_event.get("tool")
    tool = raw_tool.strip() if isinstance(raw_tool, str) else ""
    if not tool:
        return HookDecision.deny(
            rule="invalid_event",
            reason="PRE-TOOL-USE: missing or empty 'tool' name denied (fail-closed)",
        )

    raw_path = norm_event.get("path")
    path_str = raw_path.strip() if isinstance(raw_path, str) else ""

    # 1. Media / large binary poisoning lock on read_file
    if tool == "read_file" and path_str:
        resolved_read = _canonical_path(path_str, base_root=config.workspace_root)
        media_verdict = check_media_poisoning(
            resolved_read,
            max_binary_bytes=config.max_binary_bytes,
        )
        if not media_verdict.allowed:
            return media_verdict

    # 2. Canonical realpath + .git/commondir worktree isolation on mutating tools (fail-closed)
    if tool in WRITE_TOOLS:
        if not path_str:
            return HookDecision.deny(
                rule="workspace_isolation",
                reason=f"WORKSPACE-ISOLATION: mutating tool '{tool}' missing 'path' (fail-closed)",
                tool=tool,
            )
        iso_verdict = check_workspace_isolation(path_str, config.workspace_root)
        if not iso_verdict.allowed:
            return iso_verdict

    if tool == "run_command":
        raw_cwd = norm_event.get("cwd") or norm_event.get("path")
        cwd_str = raw_cwd.strip() if isinstance(raw_cwd, str) else ""
        if cwd_str:
            cwd_verdict = check_workspace_isolation(cwd_str, config.workspace_root)
            if not cwd_verdict.allowed:
                return cwd_verdict

        raw_cmd = norm_event.get("command")
        cmd_str = raw_cmd.strip() if isinstance(raw_cmd, str) else ""
        if cmd_str:
            shell_verdict = check_shell_command(cmd_str, config.workspace_root)
            if not shell_verdict.allowed:
                return shell_verdict

    # 3. Transcript JSONL compaction & turn-25 breaker (fail-closed on unreadable transcript)
    metrics: SessionMetrics | None = None
    transcript_path = norm_event.get("transcript_path")
    if transcript_path is not None and str(transcript_path).strip():
        tpath = str(transcript_path).strip()
        if not os.path.isfile(tpath):
            return HookDecision.deny(
                rule="session_circuit_breaker",
                reason=(
                    f"COMPACTION/TURN BREAKER: transcript_path not found ({tpath}) (fail-closed)"
                ),
                transcript_path=tpath,
            )
        try:
            metrics = inspect_transcript_jsonl(tpath)
        except OSError as exc:
            return HookDecision.deny(
                rule="session_circuit_breaker",
                reason=(
                    f"COMPACTION/TURN BREAKER: unable to read transcript_path ({exc}) (fail-closed)"
                ),
                transcript_path=tpath,
            )
    elif "session" in norm_event and norm_event["session"] is not None:
        sess = norm_event["session"]
        if not isinstance(sess, dict):
            return HookDecision.deny(
                rule="invalid_session_metrics",
                reason="COMPACTION/TURN BREAKER: 'session' payload must be an object (fail-closed)",
            )
        try:
            metrics = SessionMetrics(
                compaction_count=_parse_int_metric(sess, "compaction_count"),
                real_owner_turns=_parse_int_metric(sess, "real_owner_turns"),
                filtered_async_wakeups=_parse_int_metric(sess, "filtered_async_wakeups"),
                total_records=_parse_int_metric(sess, "total_records"),
            )
        except ValueError as exc:
            return HookDecision.deny(
                rule="invalid_session_metrics",
                reason=f"COMPACTION/TURN BREAKER: invalid session metrics ({exc}) (fail-closed)",
            )

    if metrics is not None:
        breaker = SessionCircuitBreaker(
            max_compactions=config.max_compactions,
            max_owner_turns=config.max_owner_turns,
            allowed_handoff_basenames=config.allowed_handoff_basenames,
        )
        breaker_verdict = breaker.check_tool(tool, metrics, target_path=path_str or None)
        if not breaker_verdict.allowed:
            return breaker_verdict

    return HookDecision.allow(
        rule="pre_tool_use",
        reason=f"Tool '{tool}' passed all deterministic runtime guards",
    )
