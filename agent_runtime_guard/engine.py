"""Unified PreToolUse hook evaluator combining workspace, media, and rotation guards."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from typing import Any

from .media import DEFAULT_MAX_BINARY_BYTES, check_media_poisoning
from .models import HookDecision
from .session import (
    DEFAULT_MAX_COMPACTIONS,
    DEFAULT_MAX_OWNER_TURNS,
    SessionCircuitBreaker,
    SessionMetrics,
    inspect_transcript_jsonl,
)
from .worktree import check_workspace_isolation

WRITE_TOOLS: frozenset[str] = frozenset({"write_file", "edit_file", "delete_file"})


@dataclass(frozen=True)
class GuardConfig:
    """Configuration for ``evaluate_pre_tool_use``."""

    workspace_root: str
    max_binary_bytes: int = DEFAULT_MAX_BINARY_BYTES
    max_compactions: int = DEFAULT_MAX_COMPACTIONS
    max_owner_turns: int = DEFAULT_MAX_OWNER_TURNS
    allowed_handoff_basenames: frozenset[str] = field(default_factory=frozenset)


def evaluate_pre_tool_use(event: dict[str, Any], config: GuardConfig) -> HookDecision:
    """Evaluate a PreToolUse JSON event deterministically and fail-closed."""
    tool = str(event.get("tool") or "").strip()
    target_path = event.get("path")
    path_str = str(target_path) if target_path else ""

    # 1. Media / large binary poisoning lock on read_file
    if tool == "read_file" and path_str:
        media_verdict = check_media_poisoning(path_str, max_binary_bytes=config.max_binary_bytes)
        if not media_verdict.allowed:
            return media_verdict

    # 2. Canonical realpath + .git/commondir worktree isolation on mutating file tools
    if tool in WRITE_TOOLS and path_str:
        iso_verdict = check_workspace_isolation(path_str, config.workspace_root)
        if not iso_verdict.allowed:
            return iso_verdict

    # 3. Transcript JSONL compaction & turn-25 circuit breaker
    metrics: SessionMetrics | None = None
    transcript_path = event.get("transcript_path")
    if transcript_path and os.path.isfile(str(transcript_path)):
        metrics = inspect_transcript_jsonl(str(transcript_path))
    elif isinstance(event.get("session"), dict):
        sess = event["session"]
        metrics = SessionMetrics(
            compaction_count=int(sess.get("compaction_count", 0)),
            real_owner_turns=int(sess.get("real_owner_turns", 0)),
            filtered_async_wakeups=int(sess.get("filtered_async_wakeups", 0)),
            total_records=int(sess.get("total_records", 0)),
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
        reason=f"Tool '{tool or 'unknown'}' passed all deterministic runtime guards",
    )
