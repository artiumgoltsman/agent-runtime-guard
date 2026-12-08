"""SHA-256 delta-only contract injection cache with atomic persistence.

Re-injecting a 1,500-token system contract on every PreInvocation turn burns
context budget. ``DeltaContractCache`` hashes the contract text with SHA-256
keyed by ``(session_id, compaction_epoch)``:
- Steady turns with unchanged contract + unchanged compaction epoch -> 0 tokens injected.
- Contract edit (hash change) -> automatic delta re-injection.
- Compaction epoch increment (``0 -> 1``) -> automatic full re-injection to
  counter post-compaction amnesia even when the contract file itself did not change.
"""

from __future__ import annotations

from contextlib import suppress
from dataclasses import dataclass
import hashlib
import json
import os
import tempfile
import threading
import time
from typing import Any


@dataclass(frozen=True)
class DeltaInjectionResult:
    """Outcome of evaluating whether a contract payload needs injection."""

    inject: bool
    reason: str
    sha256: str
    compaction_epoch: int
    payload: str
    saved_chars: int


class DeltaContractCache:
    """Pure-stdlib, thread-safe SHA-256 cache for delta-only PreInvocation rule injection."""

    def __init__(self, state_file: str | os.PathLike[str] | None = None) -> None:
        self._state_file = os.fspath(state_file) if state_file is not None else None
        self._lock = threading.Lock()
        self._entries: dict[str, dict[str, Any]] = {}
        if self._state_file and os.path.isfile(self._state_file):
            self._load()

    def _load(self) -> None:
        assert self._state_file is not None
        try:
            with open(self._state_file, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                self._entries = data
        except (OSError, json.JSONDecodeError):
            self._entries = {}

    def _persist(self) -> None:
        if not self._state_file:
            return
        parent = os.path.dirname(os.path.abspath(self._state_file))
        os.makedirs(parent, exist_ok=True)
        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=parent,
                prefix=".arg_delta_",
                suffix=f".{os.getpid()}.tmp",
                delete=False,
            ) as fh:
                tmp_path = fh.name
                json.dump(self._entries, fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())

            assert tmp_path is not None
            src_path = tmp_path
            # Retry briefly on transient Windows sharing violations during concurrent swaps.
            for attempt in range(6):
                try:
                    os.replace(src_path, self._state_file)
                    tmp_path = None
                    return
                except PermissionError:
                    if attempt == 5:
                        raise
                    time.sleep(0.005 * (attempt + 1))
        finally:
            if tmp_path is not None and os.path.exists(tmp_path):
                with suppress(OSError):
                    os.unlink(tmp_path)

    @staticmethod
    def digest(contract_text: str) -> str:
        return hashlib.sha256(contract_text.encode("utf-8")).hexdigest()

    def prepare_injection(
        self,
        session_id: str,
        contract_text: str,
        *,
        compaction_epoch: int = 0,
    ) -> DeltaInjectionResult:
        """Return whether ``contract_text`` must be injected for ``session_id``."""
        if not session_id:
            raise ValueError("session_id must be a non-empty string")
        if isinstance(compaction_epoch, bool) or compaction_epoch < 0:
            raise ValueError(f"compaction_epoch must be non-negative, got {compaction_epoch!r}")

        current_hash = self.digest(contract_text)

        with self._lock:
            prev = self._entries.get(session_id)

            if prev is None:
                reason = "initial_session_injection"
            elif int(prev.get("compaction_epoch", -1)) != compaction_epoch:
                reason = "compaction_epoch_incremented"
            elif prev.get("sha256") != current_hash:
                reason = "contract_hash_changed"
            else:
                return DeltaInjectionResult(
                    inject=False,
                    reason="unchanged_steady_turn",
                    sha256=current_hash,
                    compaction_epoch=compaction_epoch,
                    payload="",
                    saved_chars=len(contract_text),
                )

            self._entries[session_id] = {
                "sha256": current_hash,
                "compaction_epoch": compaction_epoch,
            }
            self._persist()

        return DeltaInjectionResult(
            inject=True,
            reason=reason,
            sha256=current_hash,
            compaction_epoch=compaction_epoch,
            payload=contract_text,
            saved_chars=0,
        )

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            if session_id in self._entries:
                del self._entries[session_id]
                self._persist()
