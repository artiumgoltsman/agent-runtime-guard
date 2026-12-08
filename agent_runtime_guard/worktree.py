"""Worktree-aware canonical repository root resolution and workspace isolation.

Git linked worktrees store a ``.git`` *file* containing ``gitdir: <path>``
pointing into ``<main-repo>/.git/worktrees/<name>``, with a ``commondir`` file
referencing the shared ``.git`` directory. Walking ``commondir`` resolves the
canonical main repository root in pure stdlib without spawning ``git``, while
submodule ``.git`` files (which lack ``commondir``) resolve cleanly to their own
working tree root.
"""

from __future__ import annotations

import os
from pathlib import Path

from .models import HookDecision


def _canonical_path(
    path: str | os.PathLike[str],
    *,
    base_root: str | os.PathLike[str] | None = None,
) -> str:
    """Resolve symlinks even when the leaf file or directory does not yet exist.

    When ``path`` is relative and ``base_root`` is supplied, resolution is anchored
    to ``base_root`` rather than the hook subprocess's current working directory.
    """
    raw = os.path.expanduser(os.fspath(path))
    if base_root is not None and not os.path.isabs(raw):
        raw = os.path.join(os.fspath(base_root), raw)
    expanded = os.path.abspath(raw)
    if os.path.exists(expanded):
        return os.path.realpath(expanded)

    parts: list[str] = []
    cur = expanded
    while True:
        parent, tail = os.path.split(cur)
        if not tail or parent == cur:
            return os.path.realpath(expanded)
        parts.append(tail)
        cur = parent
        if os.path.exists(cur):
            base = os.path.realpath(cur)
            return os.path.normpath(os.path.join(base, *reversed(parts)))


def _is_within_directory(target_real: str, root_real: str) -> bool:
    t_norm = os.path.normcase(os.path.normpath(target_real))
    r_norm = os.path.normcase(os.path.normpath(root_real))
    try:
        common = os.path.commonpath([t_norm, r_norm])
    except ValueError:
        # Different drives on Windows
        return False
    return common == r_norm


def resolve_repo_root(start_path: str | os.PathLike[str]) -> str | None:
    """Resolve canonical repository root across standard ``.git`` dirs, worktrees, and submodules.

    Returns ``None`` if ``start_path`` is not inside any Git repository.
    """
    resolved = _canonical_path(start_path)
    cur = resolved if os.path.isdir(resolved) else os.path.dirname(resolved)

    while True:
        git_marker = os.path.join(cur, ".git")
        if os.path.isdir(git_marker):
            return os.path.realpath(cur)

        if os.path.isfile(git_marker):
            try:
                with open(git_marker, encoding="utf-8", errors="replace") as fh:
                    head = fh.read(4096).strip()
            except OSError:
                return None

            first_line = head.splitlines()[0].strip() if head else ""
            if not first_line.lower().startswith("gitdir:"):
                return None

            raw_gitdir = first_line[7:].strip()
            gitdir = (
                os.path.normpath(raw_gitdir)
                if os.path.isabs(raw_gitdir)
                else os.path.normpath(os.path.join(cur, raw_gitdir))
            )

            commondir_file = os.path.join(gitdir, "commondir")
            if os.path.isfile(commondir_file):
                try:
                    with open(commondir_file, encoding="utf-8", errors="replace") as fh:
                        raw_common = fh.read(4096).strip()
                except OSError:
                    return None
                common = (
                    os.path.normpath(raw_common)
                    if os.path.isabs(raw_common)
                    else os.path.normpath(os.path.join(gitdir, raw_common))
                )
                return os.path.realpath(os.path.dirname(common))

            # Submodule or separate-git-dir layout: the working tree root is `cur`.
            return os.path.realpath(cur)

        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent


def check_workspace_isolation(
    target_path: str | os.PathLike[str],
    workspace_root: str | os.PathLike[str],
) -> HookDecision:
    """Enforce canonical realpath and Git worktree repository boundaries (fail-closed).

    Denies:
    1. Empty target paths or empty workspace roots.
    2. Any target escaping ``workspace_root`` (including ``..`` traversal and symlinks).
    3. Any target resolving to a different canonical Git repository root than
       ``workspace_root`` (preventing sibling-repo and nested-repo blast-radius bleed).
    """
    raw_target = os.fspath(target_path).strip()
    raw_ws = os.fspath(workspace_root).strip()
    if not raw_ws:
        return HookDecision.deny(
            rule="workspace_isolation",
            reason="WORKSPACE-ISOLATION: empty workspace_root denied (fail-closed)",
        )
    if not raw_target:
        return HookDecision.deny(
            rule="workspace_isolation",
            reason="WORKSPACE-ISOLATION: empty target path denied (fail-closed)",
            workspace_root=raw_ws,
        )

    ws_real = _canonical_path(raw_ws)
    target_real = _canonical_path(raw_target, base_root=ws_real)

    ws_repo = resolve_repo_root(ws_real)
    target_repo = resolve_repo_root(target_real)

    same_repo = (
        ws_repo is not None
        and target_repo is not None
        and os.path.normcase(ws_repo) == os.path.normcase(target_repo)
    )

    if not _is_within_directory(target_real, ws_real):
        if ws_repo is not None and target_repo is not None and not same_repo:
            return HookDecision.deny(
                rule="workspace_isolation",
                reason=(
                    "WORKSPACE-ISOLATION: target escapes into sibling git repository "
                    f"({Path(target_repo).name} != {Path(ws_repo).name})"
                ),
                target_path=target_real,
                workspace_root=ws_real,
                workspace_repo=ws_repo,
                target_repo=target_repo,
            )
        return HookDecision.deny(
            rule="workspace_isolation",
            reason=f"WORKSPACE-ISOLATION: target path escapes workspace root ({ws_real})",
            target_path=target_real,
            workspace_root=ws_real,
            workspace_repo=ws_repo,
            target_repo=target_repo,
        )

    if ws_repo is not None and target_repo is not None and not same_repo:
        return HookDecision.deny(
            rule="workspace_isolation",
            reason=(
                "WORKSPACE-ISOLATION: nested/symlinked target resolves to a foreign git repository "
                f"({Path(target_repo).name} != {Path(ws_repo).name})"
            ),
            target_path=target_real,
            workspace_root=ws_real,
            workspace_repo=ws_repo,
            target_repo=target_repo,
        )

    return HookDecision.allow(
        rule="workspace_isolation",
        reason="Target resides within canonical workspace boundary",
        target_path=target_real,
        workspace_root=ws_real,
        workspace_repo=ws_repo,
    )
