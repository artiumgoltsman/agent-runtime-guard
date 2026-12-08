"""Zero-Media-Poisoning guard denying A/V files and large binaries from agent context."""

from __future__ import annotations

import os

from .models import HookDecision

DEFAULT_MAX_BINARY_BYTES: int = 2_000_000

AV_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".mp4",
        ".mov",
        ".mkv",
        ".avi",
        ".webm",
        ".m4v",
        ".wmv",
        ".flv",
        ".ts",
        ".mts",
        ".mp3",
        ".wav",
        ".flac",
        ".aac",
        ".ogg",
        ".m4a",
        ".opus",
        ".wma",
        ".aiff",
    }
)

TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".json",
        ".jsonl",
        ".md",
        ".markdown",
        ".txt",
        ".rst",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".csv",
        ".tsv",
        ".xml",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".sql",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".bat",
        ".cmd",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".rs",
        ".go",
        ".java",
        ".kt",
        ".rb",
        ".php",
        ".svg",
        ".log",
        ".env",
        ".gitignore",
    }
)


def check_media_poisoning(
    path: str | os.PathLike[str],
    max_binary_bytes: int = DEFAULT_MAX_BINARY_BYTES,
) -> HookDecision:
    """Deny A/V files and non-text binaries larger than ``max_binary_bytes`` from ``read_file``.

    Audio/video files are blocked unconditionally regardless of file size or
    existence on disk because reading media streams directly into orchestrator
    context exhausts token budgets and triggers premature compaction.
    """
    if max_binary_bytes < 0:
        raise ValueError(f"max_binary_bytes must be non-negative, got {max_binary_bytes!r}")

    raw_path = os.fspath(path)
    ext = os.path.splitext(raw_path)[1].lower()

    if ext in AV_EXTENSIONS:
        return HookDecision.deny(
            rule="zero_media_poisoning",
            reason=f"ZERO-MEDIA-POISONING: A/V file ({ext}) denied; route to isolated media watcher",
            path=raw_path,
            extension=ext,
        )

    if ext not in TEXT_EXTENSIONS and os.path.isfile(raw_path):
        size_bytes = os.path.getsize(raw_path)
        if size_bytes > max_binary_bytes:
            return HookDecision.deny(
                rule="zero_media_poisoning",
                reason=(
                    f"ZERO-MEDIA-POISONING: non-text binary ({size_bytes:,} B > "
                    f"{max_binary_bytes:,} B) denied; inspect metadata or delegate to watcher"
                ),
                path=raw_path,
                extension=ext,
                size_bytes=size_bytes,
                max_binary_bytes=max_binary_bytes,
            )

    return HookDecision.allow(
        rule="zero_media_poisoning",
        reason="File allowed for orchestrator context read",
        path=raw_path,
        extension=ext,
    )
