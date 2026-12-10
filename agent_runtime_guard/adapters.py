"""Multi-harness PreToolUse event normalization and output formatting.

Supports three hook wire formats:
- ``canonical``: ``{"tool": ..., "path": ..., "command": ..., "cwd": ..., "transcript_path": ...}``
- ``claude-code``: official Claude Code ``PreToolUse`` stdin/stdout JSON contract
  (``tool_name``, ``tool_input``; silent exit ``0`` on allow to preserve Claude Code's
  native permission prompts; ``hookSpecificOutput.permissionDecision == "deny"`` +
  ``stderr`` + exit code ``2`` on deny so it never fails open)
- ``antigravity``: Antigravity ``PreToolUse`` contract
  (``hookEventName``, ``transcriptPath``, ``toolCall.name``, ``toolCall.args``)
"""

from __future__ import annotations

from typing import Any, Literal

HarnessFormat = Literal["canonical", "claude-code", "antigravity"]

_CLAUDE_TOOL_MAP: dict[str, str] = {
    "read": "read_file",
    "write": "write_file",
    "edit": "edit_file",
    "multiedit": "edit_file",
    "notebookedit": "edit_file",
    "bash": "run_command",
    "powershell": "run_command",
    "task": "delegate_task",
    "agent": "delegate_task",
}

_ANTIGRAVITY_TOOL_MAP: dict[str, str] = {
    "read_file": "read_file",
    "write_file": "write_file",
    "edit_file": "edit_file",
    "delete_file": "delete_file",
    "run_command": "run_command",
    "delegate_task": "delegate_task",
    "invoke_subagent": "delegate_task",
}


def _first_str(mapping: dict[str, Any], *keys: str) -> str:
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def detect_harness_format(raw_event: dict[str, Any]) -> HarnessFormat:
    """Detect whether a hook JSON payload originates from Claude Code, Antigravity, or canonical."""
    if "tool_name" in raw_event or "tool_input" in raw_event or "hook_event_name" in raw_event:
        return "claude-code"
    if "toolCall" in raw_event or "hookEventName" in raw_event or "transcriptPath" in raw_event:
        return "antigravity"
    return "canonical"


def normalize_hook_event(raw_event: dict[str, Any]) -> tuple[dict[str, Any], HarnessFormat]:
    """Normalize a canonical, Claude Code, or Antigravity event into canonical form.

    Returns ``(normalized_event, detected_format)``. Unknown Claude Code or Antigravity
    tool names are preserved verbatim (never silently coerced to a privileged write or
    unvalidated pass-through).
    """
    fmt = detect_harness_format(raw_event)

    if fmt == "claude-code":
        raw_name = _first_str(raw_event, "tool_name")
        tool_input = raw_event.get("tool_input")
        args = tool_input if isinstance(tool_input, dict) else {}
        mapped_tool = _CLAUDE_TOOL_MAP.get(raw_name.lower(), raw_name)
        normalized: dict[str, Any] = {
            "tool": mapped_tool,
            "raw_tool": raw_name,
            "path": _first_str(args, "file_path", "notebook_path", "path"),
            "command": _first_str(args, "command", "script", "cmd"),
            "cwd": _first_str(raw_event, "cwd") or _first_str(args, "cwd"),
            "transcript_path": _first_str(raw_event, "transcript_path"),
            "session_id": _first_str(raw_event, "session_id"),
        }
        if "session" in raw_event:
            normalized["session"] = raw_event["session"]
        return normalized, fmt

    if fmt == "antigravity":
        tool_call = raw_event.get("toolCall")
        tc = tool_call if isinstance(tool_call, dict) else {}
        raw_name = _first_str(tc, "name")
        raw_args = tc.get("args")
        args = raw_args if isinstance(raw_args, dict) else {}
        mapped_tool = _ANTIGRAVITY_TOOL_MAP.get(raw_name.lower(), raw_name)
        normalized = {
            "tool": mapped_tool,
            "raw_tool": raw_name,
            "path": _first_str(args, "Path", "path", "FilePath", "file_path", "TargetFile"),
            "command": _first_str(args, "CommandLine", "command", "cmd"),
            "cwd": _first_str(args, "Cwd", "cwd") or _first_str(raw_event, "cwd"),
            "transcript_path": _first_str(raw_event, "transcriptPath", "transcript_path"),
            "session_id": _first_str(raw_event, "conversationId", "sessionId", "session_id"),
        }
        if "session" in raw_event:
            normalized["session"] = raw_event["session"]
        return normalized, fmt

    normalized = dict(raw_event)
    if "command" not in normalized and isinstance(raw_event.get("cmd"), str):
        normalized["command"] = raw_event["cmd"]
    return normalized, "canonical"


def format_hook_output(
    decision_dict: dict[str, Any],
    output_format: HarnessFormat,
) -> tuple[dict[str, Any] | None, int, str]:
    """Format a guard verdict for the target harness.

    Returns ``(json_payload_or_none, default_exit_code, stderr_message)``.
    In ``claude-code`` mode:
    - Allowed decisions return ``(None, 0, "")`` (silent pass-through) so Claude Code's
      native user permission prompts are never bypassed.
    - Denied decisions ALWAYS return exit code ``2``, structured
      ``hookSpecificOutput.permissionDecision == "deny"``, and a stderr feedback string
      so Claude Code never fails open.
    """
    decision = str(decision_dict.get("decision", "deny"))
    reason = str(decision_dict.get("reason", ""))
    allowed = decision == "allow"

    if output_format == "claude-code":
        if allowed:
            return None, 0, ""
        payload = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
        return payload, 2, reason

    if output_format == "antigravity":
        payload_ag: dict[str, Any] = {
            "decision": "allow" if allowed else "deny",
            "reason": reason,
        }
        return payload_ag, 0, ""

    return decision_dict, 0, ""
