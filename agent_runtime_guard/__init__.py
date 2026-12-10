"""Pure-stdlib deterministic multi-agent governance hooks.

Enforces invariants mechanically instead of relying on prompt prose:
- Worktree-aware canonical repository root resolution via ``.git/commondir``
- Workspace blast-radius isolation (blocking sibling-repo, traversal, and symlink escapes)
- Zero-Media-Poisoning (denying A/V files, MPEG-TS streams via magic bytes, and >2 MB binaries)
- Transcript JSONL compaction & turn-25 circuit breaker (filtering async wakeups)
- Concurrency-safe SHA-256 delta-only contract injection cache (0 redundant tokens on steady turns)
"""

from .adapters import (
    HarnessFormat,
    detect_harness_format,
    format_hook_output,
    normalize_hook_event,
)
from .delta_cache import DeltaContractCache, DeltaInjectionResult
from .engine import WRITE_TOOLS, GuardConfig, evaluate_pre_tool_use
from .media import (
    AMBIGUOUS_TS_EXTENSION,
    AV_EXTENSIONS,
    DEFAULT_MAX_BINARY_BYTES,
    TEXT_EXTENSIONS,
    check_media_poisoning,
)
from .models import Decision, HookDecision
from .session import (
    DEFAULT_BLOCKED_TOOLS,
    DEFAULT_MAX_COMPACTIONS,
    DEFAULT_MAX_OWNER_TURNS,
    HANDOFF_ELIGIBLE_TOOLS,
    SessionCircuitBreaker,
    SessionMetrics,
    inspect_transcript_jsonl,
)
from .shell_guard import check_shell_command
from .worktree import check_workspace_isolation, resolve_repo_root

__all__ = [
    "AMBIGUOUS_TS_EXTENSION",
    "AV_EXTENSIONS",
    "DEFAULT_BLOCKED_TOOLS",
    "DEFAULT_MAX_BINARY_BYTES",
    "DEFAULT_MAX_COMPACTIONS",
    "DEFAULT_MAX_OWNER_TURNS",
    "HANDOFF_ELIGIBLE_TOOLS",
    "TEXT_EXTENSIONS",
    "WRITE_TOOLS",
    "Decision",
    "DeltaContractCache",
    "DeltaInjectionResult",
    "GuardConfig",
    "HarnessFormat",
    "HookDecision",
    "SessionCircuitBreaker",
    "SessionMetrics",
    "check_media_poisoning",
    "check_shell_command",
    "check_workspace_isolation",
    "detect_harness_format",
    "evaluate_pre_tool_use",
    "format_hook_output",
    "inspect_transcript_jsonl",
    "normalize_hook_event",
    "resolve_repo_root",
]

__version__ = "0.3.0"
