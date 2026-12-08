"""Shared decision model for deterministic runtime hooks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Decision = Literal["allow", "deny"]


@dataclass(frozen=True)
class HookDecision:
    """Structured allow/deny verdict returned by runtime guard checks."""

    decision: Decision
    rule: str
    reason: str
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "decision": self.decision,
            "rule": self.rule,
            "reason": self.reason,
        }
        if self.details:
            payload["details"] = self.details
        return payload

    @classmethod
    def allow(cls, rule: str = "ok", reason: str = "allowed", **details: Any) -> HookDecision:
        return cls(decision="allow", rule=rule, reason=reason, details=details)

    @classmethod
    def deny(cls, rule: str, reason: str, **details: Any) -> HookDecision:
        return cls(decision="deny", rule=rule, reason=reason, details=details)
