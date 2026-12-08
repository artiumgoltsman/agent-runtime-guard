"""Zero-Media-Poisoning guard denying A/V files and large binaries from agent context."""

from __future__ import annotations

import os

from .models import HookDecision

DEFAULT_MAX_BINARY_BYTES: int = 2_000_000
AMBIGUOUS_TS_EXTENSION: str = ".ts"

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
        ".mts",
        ".m2ts",
        ".3gp",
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


def _sniff_mpeg_ts_binary(path: str) -> bool:
    """Distinguish binary MPEG-2 Transport Stream (.ts) packets from TypeScript source files.

    MPEG-TS uses 188-byte packets starting with sync byte ``0x47`` (or 192-byte BDAV
    packets with sync byte at offset 4). Any NUL byte in the leading 4 KiB also
    identifies a binary stream rather than UTF-8 TypeScript source.
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False

    if not head:
        return False

    # Standard 188-byte MPEG-TS packet sync cadence (0, 188, 376)
    if len(head) >= 377 and head[0] == 0x47 and head[188] == 0x47 and head[376] == 0x47:
        return True

    # 192-byte timestamped M2TS packet sync cadence (4, 196, 388)
    if len(head) >= 389 and head[4] == 0x47 and head[196] == 0x47 and head[388] == 0x47:
        return True

    return b"\x00" in head


def check_media_poisoning(
    path: str | os.PathLike[str],
    max_binary_bytes: int = DEFAULT_MAX_BINARY_BYTES,
) -> HookDecision:
    """Deny A/V files and non-text binaries larger than ``max_binary_bytes`` from ``read_file``.

    Unambiguous audio/video extensions are blocked unconditionally regardless of file
    size or existence on disk. Ambiguous ``.ts`` files are sniffed for MPEG-2 Transport
    Stream packet sync bytes (``0x47``) or NUL bytes so TypeScript source files remain
    allowed while binary transport streams are blocked.
    """
    if isinstance(max_binary_bytes, bool) or max_binary_bytes < 0:
        raise ValueError(f"max_binary_bytes must be a non-negative int, got {max_binary_bytes!r}")

    raw_path = os.fspath(path)
    ext = os.path.splitext(raw_path)[1].lower()

    if ext in AV_EXTENSIONS:
        return HookDecision.deny(
            rule="zero_media_poisoning",
            reason=(
                f"ZERO-MEDIA-POISONING: A/V file ({ext}) denied; route to isolated media watcher"
            ),
            path=raw_path,
            extension=ext,
        )

    if (
        ext == AMBIGUOUS_TS_EXTENSION
        and os.path.isfile(raw_path)
        and _sniff_mpeg_ts_binary(raw_path)
    ):
        return HookDecision.deny(
            rule="zero_media_poisoning",
            reason=(
                "ZERO-MEDIA-POISONING: MPEG-TS binary stream (.ts) denied; "
                "route to isolated media watcher"
            ),
            path=raw_path,
            extension=ext,
            detected="mpeg_ts_binary",
        )

    if ext not in TEXT_EXTENSIONS and os.path.isfile(raw_path):
        try:
            size_bytes = os.path.getsize(raw_path)
        except OSError as exc:
            return HookDecision.deny(
                rule="zero_media_poisoning",
                reason=f"ZERO-MEDIA-POISONING: unable to stat binary file ({exc})",
                path=raw_path,
                extension=ext,
            )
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
