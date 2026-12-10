"""Best-effort static shell guard for ``run_command`` / ``Bash`` tool invocations.

IMPORTANT SCOPE NOTE:
This module performs deterministic static pattern and token inspection on shell
command strings before execution. It is a defense-in-depth guardrail against
common accidental workspace escapes (shell redirects, ``Set-Content``/``Out-File``,
``rm``/``mv``/``cp``, and ``git -C ../...`` mutations), NOT a kernel or OS sandbox.
"""

from __future__ import annotations

import os
import re
import shlex

from .models import HookDecision
from .worktree import check_workspace_isolation

_REDIRECT_RE = re.compile(
    r"(?:(?<!\d)(?:>>?|1>>?|2>>?))\s*(?!&[12]\b)(?!\$null\b)(?!nul\b)(?!/dev/null\b)"
    r"(?:'([^']+)'|\"([^\"]+)\"|([^\s;|&<>'\"]+))",
    re.I,
)

_SEGMENT_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||[;\n|])\s*")

_PS_WRITE_CMDLETS: frozenset[str] = frozenset(
    {
        "set-content",
        "out-file",
        "add-content",
        "clear-content",
        "new-item",
        "remove-item",
        "copy-item",
        "move-item",
        "rename-item",
        "sc",
        "ac",
        "ni",
        "ri",
        "mi",
        "cpi",
    }
)

_POSIX_MUTATORS: frozenset[str] = frozenset(
    {
        "rm",
        "mv",
        "cp",
        "touch",
        "mkdir",
        "rmdir",
        "tee",
        "del",
        "erase",
    }
)

_GIT_MUTATING_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "add",
        "commit",
        "push",
        "checkout",
        "switch",
        "reset",
        "rebase",
        "merge",
        "clean",
        "cherry-pick",
        "stash",
        "tag",
        "restore",
        "rm",
        "mv",
        "branch",
    }
)

_PS_PATH_FLAGS: frozenset[str] = frozenset({"-path", "-literalpath", "-destination", "-filepath"})


def _split_tokens(segment: str) -> list[str]:
    try:
        return shlex.split(segment, posix=(os.name != "nt"))
    except ValueError:
        return [tok.strip("'\"") for tok in segment.split() if tok.strip("'\"")]


def _clean_token(tok: str) -> str:
    return tok.strip().strip("'\"")


def _check_target(
    raw_target: str,
    workspace_root: str,
    *,
    via: str,
) -> HookDecision | None:
    cleaned = _clean_token(raw_target)
    if not cleaned or cleaned in ("-", "$null", "nul", "/dev/null"):
        return None
    if cleaned.startswith("$"):
        return None
    verdict = check_workspace_isolation(cleaned, workspace_root)
    if not verdict.allowed:
        return HookDecision.deny(
            rule="shell_workspace_guard",
            reason=(
                f"SHELL-GUARD: {via} targets path outside workspace boundary "
                f"({cleaned}): {verdict.reason}"
            ),
            target_path=cleaned,
            via=via,
        )
    return None


def _inspect_git_segment(tokens: list[str], workspace_root: str) -> HookDecision | None:
    """Block ``git -C <outside> <mutating-subcmd>`` while allowing read-only inspection."""
    c_dirs: list[str] = []
    subcommand = ""
    i = 1
    while i < len(tokens):
        tok = _clean_token(tokens[i])
        if tok == "-C" and i + 1 < len(tokens):
            c_dirs.append(_clean_token(tokens[i + 1]))
            i += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            c_dirs.append(_clean_token(tok[2:]))
            i += 1
            continue
        if tok == "-c" and i + 1 < len(tokens):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        subcommand = tok.lower()
        break

    if not c_dirs or subcommand not in _GIT_MUTATING_SUBCOMMANDS:
        return None

    # Allow read-only `git branch` listing (no -d/-D/-m/-M or new branch arg)
    if subcommand == "branch":
        rest = [_clean_token(t) for t in tokens[i + 1 :]]
        ro_flags = ("-a", "-r", "--list", "-v", "-vv", "--show-current")
        if not rest or all(t in ro_flags for t in rest):
            return None

    for c_dir in c_dirs:
        hit = _check_target(c_dir, workspace_root, via=f"git -C ... {subcommand}")
        if hit is not None:
            return hit
    return None


def _inspect_ps_cmdlet(cmd: str, tokens: list[str], workspace_root: str) -> HookDecision | None:
    paths: list[str] = []
    i = 1
    while i < len(tokens):
        tok = _clean_token(tokens[i])
        low = tok.lower()
        if low in _PS_PATH_FLAGS and i + 1 < len(tokens):
            paths.append(_clean_token(tokens[i + 1]))
            i += 2
            continue
        if low.startswith("-"):
            # Skip known value-taking flags like -Value / -Encoding
            if low in ("-value", "-encoding", "-itemtype", "-filter", "-include", "-exclude"):
                i += 2
            else:
                i += 1
            continue
        paths.append(tok)
        i += 1

    # Copy-Item / Move-Item: check destination (and source for Move-Item)
    targets = paths
    if cmd in ("copy-item", "cpi") and len(paths) >= 2:
        targets = [paths[-1]]

    for target in targets:
        hit = _check_target(target, workspace_root, via=cmd)
        if hit is not None:
            return hit
    return None


def _inspect_posix_mutator(cmd: str, tokens: list[str], workspace_root: str) -> HookDecision | None:
    positional = [
        _clean_token(tok)
        for tok in tokens[1:]
        if _clean_token(tok) and not _clean_token(tok).startswith("-")
    ]
    if not positional:
        return None

    # For `cp src dst`, reading an outside source into workspace is allowed; writing outside is not.
    targets = [positional[-1]] if cmd == "cp" and len(positional) >= 2 else positional

    for target in targets:
        hit = _check_target(target, workspace_root, via=cmd)
        if hit is not None:
            return hit
    return None


def check_shell_command(command: str, workspace_root: str) -> HookDecision:
    """Best-effort static inspection of a shell command for workspace-escaping writes."""
    raw_cmd = command.strip()
    if not raw_cmd:
        return HookDecision.allow(rule="shell_workspace_guard", reason="Empty shell command")

    # 1. Shell output redirects (> / >> / 1> / 2>) targeting outside workspace_root
    for match in _REDIRECT_RE.finditer(raw_cmd):
        dest = match.group(1) or match.group(2) or match.group(3) or ""
        hit = _check_target(dest, workspace_root, via="shell redirect")
        if hit is not None:
            return hit

    # 2. Per-segment static inspection of git -C, PowerShell write cmdlets, and POSIX mutators
    for segment in _SEGMENT_SPLIT_RE.split(raw_cmd):
        # Strip redirects before tokenizing command arguments
        cleaned_seg = _REDIRECT_RE.sub("", segment).strip()
        if not cleaned_seg:
            continue
        tokens = _split_tokens(cleaned_seg)
        if not tokens:
            continue
        head = os.path.basename(_clean_token(tokens[0])).lower()
        if head.endswith(".exe"):
            head = head[:-4]

        if head == "git":
            hit = _inspect_git_segment(tokens, workspace_root)
            if hit is not None:
                return hit
        elif head in _PS_WRITE_CMDLETS:
            hit = _inspect_ps_cmdlet(head, tokens, workspace_root)
            if hit is not None:
                return hit
        elif head in _POSIX_MUTATORS:
            hit = _inspect_posix_mutator(head, tokens, workspace_root)
            if hit is not None:
                return hit

    return HookDecision.allow(
        rule="shell_workspace_guard",
        reason="Shell command passed best-effort static workspace checks",
    )
