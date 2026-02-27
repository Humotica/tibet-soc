"""
TIBET provenance for SOC decisions.

Every ingest, every correlation, every playbook execution
is recorded as a TIBET token. The chain is the security audit trail.

Layers:
- ERIN: event/alert/decision details (what happened)
- ERAAN: correlated events, source tools, jis: identity (what it links to)
- EROMHEEN: SOC node, analyst, timestamp (where/when)
- ERACHTER: correlation pattern or playbook context (why)
"""

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


@dataclass
class SOCToken:
    """A single TIBET provenance token for a SOC decision."""

    token_id: str
    timestamp: str
    action: str  # ingest, correlate, execute_playbook
    event_id: str
    erin: dict = field(default_factory=dict)
    eraan: dict = field(default_factory=dict)
    eromheen: dict = field(default_factory=dict)
    erachter: dict = field(default_factory=dict)
    parent_id: Optional[str] = None
    content_hash: str = ""

    def to_dict(self) -> dict:
        return {
            "token_id": self.token_id,
            "timestamp": self.timestamp,
            "type": "soc_decision",
            "action": self.action,
            "event_id": self.event_id,
            "erin": self.erin,
            "eraan": self.eraan,
            "eromheen": self.eromheen,
            "erachter": self.erachter,
            "parent_id": self.parent_id,
            "content_hash": self.content_hash,
        }


class SOCProvenance:
    """
    TIBET provenance chain for SOC operations.

    Every ingest, correlation, and playbook execution gets
    a token in the chain. Immutable audit trail.
    """

    def __init__(self, actor: str = "tibet-soc") -> None:
        self.actor = actor
        self.tokens: list[SOCToken] = []
        self._last_id: str | None = None

    def create_token(
        self,
        action: str,
        event_id: str,
        details: dict | None = None,
    ) -> SOCToken:
        """
        Create a new provenance token for a SOC decision.

        Args:
            action: ingest, correlate, execute_playbook
            event_id: the event or alert ID this token covers
            details: additional context for the decision
        """
        now = datetime.now(timezone.utc).isoformat()
        details = details or {}

        # ERIN: what happened
        erin = {
            "action": action,
            "event_id": event_id,
            "details": details,
        }

        # ERAAN: what it connects to
        source_tools = []
        if "source" in details:
            source_tools.append(details["source"])
        if "pattern" in details:
            source_tools.append(f"correlation:{details['pattern']}")

        eraan = {
            "parent_token": self._last_id,
            "event_jis": f"jis:{event_id}",
            "source_tools": source_tools,
            "correlated_events": details.get("events", []),
        }

        # EROMHEEN: context
        eromheen = {
            "soc_node": os.uname().nodename,
            "analyst": self.actor,
            "timestamp": now,
        }

        # ERACHTER: why
        if action == "correlate":
            pattern = details.get("pattern", "unknown")
            intent = f"SOC correlation: {pattern}"
        elif action == "execute_playbook":
            playbook = details.get("playbook", "unknown")
            intent = f"Playbook execution: {playbook}"
        elif action == "ingest":
            source = details.get("source", "unknown")
            severity = details.get("severity", "INFO")
            intent = f"Event ingest from {source} [{severity}]"
        else:
            intent = f"SOC action: {action}"

        erachter = {
            "intent": intent,
            "security_critical": True,
            "decision": action.upper(),
        }

        # Token identity
        content = json.dumps({"erin": erin}, sort_keys=True)
        token_id = hashlib.sha256(
            f"{event_id}:{action}:{now}".encode()
        ).hexdigest()[:16]
        content_hash = hashlib.sha256(content.encode()).hexdigest()[:32]

        token = SOCToken(
            token_id=token_id,
            timestamp=now,
            action=action,
            event_id=event_id,
            erin=erin,
            eraan=eraan,
            eromheen=eromheen,
            erachter=erachter,
            parent_id=self._last_id,
            content_hash=content_hash,
        )
        self.tokens.append(token)
        self._last_id = token.token_id
        return token

    def chain(self) -> list[dict]:
        """Return the full provenance chain as dicts."""
        return [t.to_dict() for t in self.tokens]
