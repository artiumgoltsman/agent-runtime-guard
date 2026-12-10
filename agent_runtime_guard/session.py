"""Transcript JSONL inspection and hard session rotation circuit breaker.

Prompt-level rules degrade sharply after context compaction or long turns.
Instead of trusting self-reported session health, this module parses the raw
append-only transcript JSONL, filters out asynchronous delegate/cron wakeups,
and mechanically blocks mutating tools once ``compaction_count >= 1`` or
``real_owner_turns >= 25``.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from typing import Any

from .models import HookDecision

DEFAULT_MAX_COMPACTIONS: int = 1
DEFAULT_MAX_OWNER_TURNS: int = 25

_COMPACTION_TYPES: frozenset[str] = frozenset(
    {
        "compaction",
        "context_compaction",
        "compact_boundary",
        "checkpoint",
        "summary_checkpoint",
        "context_summary",
    }
)

_ASYNC_SOURCES: frozenset[str] = frozenset(
    {
        "subagent",
        "delegate",
        "cron",
        "scheduler",
        "background_task",
        "timer",
        "system",
        "hook",
        "watcher",
    }
)

_ASYNC_PREFIXES: tuple[str, ...] = (
    "[async_wakeup]",
    "[background_task]",
    "[subagent_notification]",
    "<system_notification>",
    "<system-reminder>",
    "[scheduled_trigger]",
    "[delegate_message]",
)

DEFAULT_BLOCKED_TOOLS: frozenset[str] = frozenset(
    {
        "write_file",
        "edit_file",
        "delete_file",
        "delegate_task",
        "run_command",
    }
)

HANDOFF_ELIGIBLE_TOOLS: frozenset[str] = frozenset({"write_file", "edit_file"})


@dataclass(frozen=True)
class SessionMetrics:
    """Deterministic telemetry extracted directly from transcript JSONL."""

    compaction_count: int
    real_owner_turns: int
    filtered_async_wakeups: int
    total_records: int
    malformed_lines: int = 0

    def __post_init__(self) -> None:
        for field_name in (
            "compaction_count",
            "real_owner_turns",
            "filtered_async_wakeups",
            "total_records",
            "malformed_lines",
        ):
            val = getattr(self, field_name)
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError(f"{field_name} must be a non-negative integer, got {val!r}")


def _extract_content_text(val: Any) -> str:
    if isinstance(val, str):
        return val.lstrip()
    if isinstance(val, list):
        parts: list[str] = []
        for item in val:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        if parts:
            return "".join(parts).lstrip()
    return ""


def _extract_text_preview(record: dict[str, Any]) -> str:
    msg = record.get("message")
    if isinstance(msg, dict):
        nested = _extract_content_text(msg.get("content"))
        if nested:
            return nested
    for key in ("content", "text", "message"):
        text = _extract_content_text(record.get(key))
        if text:
            return text
    return ""


def _is_compaction_record(record: dict[str, Any]) -> bool:
    if record.get("compacted") is True or record.get("is_compaction") is True:
        return True
    rec_type = str(record.get("type") or record.get("event") or "").strip().lower()
    if rec_type in _COMPACTION_TYPES:
        return True
    subtype = str(record.get("subtype") or "").strip().lower()
    return subtype in _COMPACTION_TYPES


def _is_tool_result_only(content: Any) -> bool:
    if not isinstance(content, list) or not content:
        return False
    return all(
        isinstance(item, dict) and str(item.get("type") or "").lower() == "tool_result"
        for item in content
    )


def _is_user_turn_record(record: dict[str, Any]) -> bool:
    msg = record.get("message")
    nested_role = ""
    nested_content: Any = None
    if isinstance(msg, dict):
        nested_role = str(msg.get("role") or "").strip().lower()
        nested_content = msg.get("content")

    role = str(record.get("role") or "").strip().lower()
    rec_type = str(record.get("type") or record.get("event") or "").strip().lower()
    is_user = (
        role == "user"
        or nested_role == "user"
        or rec_type in {"user", "user_message", "user_input", "owner_turn"}
    )
    if not is_user:
        return False
    # Claude Code records tool_result arrays inside type="user" / message.role="user" events;
    # these are tool responses, not new owner turns.
    return not (_is_tool_result_only(nested_content) or _is_tool_result_only(record.get("content")))


def _is_async_wakeup(record: dict[str, Any]) -> bool:
    if (
        record.get("is_async_wakeup") is True
        or record.get("synthetic") is True
        or record.get("isSidechain") is True
        or record.get("isMeta") is True
        or record.get("isCompactSummary") is True
    ):
        return True
    source = str(record.get("source") or record.get("origin") or "").strip().lower()
    if source in _ASYNC_SOURCES:
        return True
    preview = _extract_text_preview(record).lower()
    return any(preview.startswith(prefix) for prefix in _ASYNC_PREFIXES)


def inspect_transcript_jsonl(path: str | os.PathLike[str]) -> SessionMetrics:
    """Stream-parse a transcript JSONL file into compaction and real-owner-turn counts."""
    compactions = 0
    real_turns = 0
    filtered_async = 0
    total_records = 0
    malformed = 0

    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if not isinstance(record, dict):
                malformed += 1
                continue

            total_records += 1
            if _is_compaction_record(record):
                compactions += 1
                continue

            if _is_user_turn_record(record):
                if _is_async_wakeup(record):
                    filtered_async += 1
                else:
                    real_turns += 1

    return SessionMetrics(
        compaction_count=compactions,
        real_owner_turns=real_turns,
        filtered_async_wakeups=filtered_async,
        total_records=total_records,
        malformed_lines=malformed,
    )


class SessionCircuitBreaker:
    """Mechanical session rotation breaker enforced on PreToolUse."""

    def __init__(
        self,
        *,
        max_compactions: int = DEFAULT_MAX_COMPACTIONS,
        max_owner_turns: int = DEFAULT_MAX_OWNER_TURNS,
        blocked_tools: frozenset[str] = DEFAULT_BLOCKED_TOOLS,
        allowed_handoff_basenames: frozenset[str] = frozenset(),
        handoff_eligible_tools: frozenset[str] = HANDOFF_ELIGIBLE_TOOLS,
    ) -> None:
        if isinstance(max_compactions, bool) or max_compactions < 1:
            raise ValueError(f"max_compactions must be >= 1, got {max_compactions!r}")
        if isinstance(max_owner_turns, bool) or max_owner_turns < 1:
            raise ValueError(f"max_owner_turns must be >= 1, got {max_owner_turns!r}")

        self.max_compactions = max_compactions
        self.max_owner_turns = max_owner_turns
        self.blocked_tools = blocked_tools
        self.allowed_handoff_basenames = frozenset(
            name.lower() for name in allowed_handoff_basenames
        )
        self.handoff_eligible_tools = handoff_eligible_tools

    def should_rotate(self, metrics: SessionMetrics) -> bool:
        return (
            metrics.compaction_count >= self.max_compactions
            or metrics.real_owner_turns >= self.max_owner_turns
        )

    def check_tool(
        self,
        tool_name: str,
        metrics: SessionMetrics,
        target_path: str | None = None,
    ) -> HookDecision:
        if not self.should_rotate(metrics):
            return HookDecision.allow(
                rule="session_circuit_breaker",
                reason="Session within compaction and turn limits",
                compaction_count=metrics.compaction_count,
                real_owner_turns=metrics.real_owner_turns,
            )

        if tool_name not in self.blocked_tools:
            return HookDecision.allow(
                rule="session_circuit_breaker",
                reason="Read-only/non-blocked tool allowed during rotation window",
                rotation_due=True,
                compaction_count=metrics.compaction_count,
                real_owner_turns=metrics.real_owner_turns,
            )

        if (
            tool_name in self.handoff_eligible_tools
            and target_path
            and self.allowed_handoff_basenames
        ):
            base = os.path.basename(target_path).lower()
            if base in self.allowed_handoff_basenames:
                return HookDecision.allow(
                    rule="session_circuit_breaker",
                    reason=(
                        f"Explicit handoff state file ({os.path.basename(target_path)}) "
                        "allowed for rotation"
                    ),
                    rotation_due=True,
                )

        return HookDecision.deny(
            rule="session_circuit_breaker",
            reason=(
                "COMPACTION/TURN BREAKER: hard rotation required "
                f"(compaction={metrics.compaction_count}/{self.max_compactions}, "
                f"real_owner_turns={metrics.real_owner_turns}/{self.max_owner_turns})"
            ),
            tool=tool_name,
            compaction_count=metrics.compaction_count,
            real_owner_turns=metrics.real_owner_turns,
            filtered_async_wakeups=metrics.filtered_async_wakeups,
        )
