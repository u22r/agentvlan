"""Session state: which tags the conversation has picked up, and the audit log."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .policy import Policy, Step


@dataclass(frozen=True)
class Decision:
    action: str
    tool: str
    tags: tuple[str, ...]
    steps: tuple[Step, ...]

    @property
    def reason(self) -> str:
        return "; ".join(
            f"{s.tag} -> {s.zone}: {s.rule}" for s in self.steps if s.action == self.action
        )


class Guard:
    """One Guard per agent conversation.

    Tags are only ever added. A model's context cannot be partly forgotten, so
    once untrusted text is in it, everything after it may be influenced.
    """

    def __init__(self, policy: Policy, audit: str | Path | None = None) -> None:
        self.policy = policy
        self.tags: set[str] = set()
        self._audit = Path(audit) if audit else None

    def check(self, tool: str, args: dict[str, Any] | None = None) -> Decision:
        args = args or {}
        action, steps = self.policy.evaluate(tool, self.tags, args)
        decision = Decision(action, tool, tuple(sorted(self.tags)), tuple(steps))
        # Argument names only: values may hold the very secrets being protected.
        self.log("decision", tool=tool, action=action, reason=decision.reason, args=sorted(args))
        return decision

    def observe(self, tool: str) -> set[str]:
        """Tag the session. Call before the tool's output (or error) reaches the model."""
        port = self.policy.interfaces.get(tool)
        new = (port.tags if port else set(self.policy.vlans)) - self.tags
        if new:
            self.tags |= new
            self.log("tagged", tool=tool, added=sorted(new))
        return new

    def log(self, event: str, **fields: Any) -> None:
        if self._audit is None:
            return
        now = round(time.time(), 3)
        record = {"time": now, "event": event, "tags": sorted(self.tags), **fields}
        with self._audit.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
