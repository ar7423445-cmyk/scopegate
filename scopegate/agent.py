"""ScopeGate agent: policy in -> zones -> gated plan -> audit log out.

The agent is deliberately boring about authority: it parses written scope,
refuses Red and unknown targets by default, and stops for human approval on
payment / publishing / KYC / contacting the program / sending a report.
"""
from __future__ import annotations

import json
import time

from .parser import parse_policy, Scope
from .gate import check, recon_plan
from .connector import get_connector


class ScopeGateAgent:
    def __init__(self, connector=None):
        self.connector = connector or get_connector()
        self.scope = None
        self.audit = []

    def _log(self, event, detail):
        self.audit.append({"ts": int(time.time()), "event": event, "detail": detail})

    # -- intake ---------------------------------------------------------
    def load_policy_text(self, text, program="unnamed-program"):
        self.scope = parse_policy(text, program)
        self._log("policy_parsed", self.scope.summary())
        return self.scope

    def load_policy_from_connector(self, document_name, program="unnamed-program"):
        """Fetch the policy from the connected service (e.g. Box). The API
        key stays in the Sprites connector, never on this machine."""
        doc = self.connector.call("get_document", {"name": document_name})
        self._log("policy_fetched_via_connector",
                  f"{self.connector.name}:{document_name}")
        return self.load_policy_text(doc["content"], program)

    def load_scope_json(self, data):
        self.scope = Scope.from_dict(data)
        return self.scope

    # -- gate ------------------------------------------------------------
    def check(self, target, action="passive-recon"):
        if self.scope is None:
            raise RuntimeError("no policy loaded")
        decision = check(self.scope, target, action)
        self._log("check", str(decision))
        return decision

    def check_many(self, targets, action="passive-recon"):
        return [self.check(t, action) for t in targets]

    def plan(self):
        if self.scope is None:
            raise RuntimeError("no policy loaded")
        steps = recon_plan(self.scope)
        self._log("plan", f"{len(steps)} steps")
        return steps

    # -- output ----------------------------------------------------------
    def active_scope_json(self):
        if self.scope is None:
            raise RuntimeError("no policy loaded")
        return json.dumps(self.scope.to_dict(), indent=2)

    def publish_summary(self):
        """Store the scope summary back through the connector (e.g. Box),
        so the human sees exactly what the agent believes the scope is."""
        result = self.connector.call("put_document", {
            "name": f"active_scope-{self.scope.program}.json",
            "content": self.active_scope_json()})
        self._log("summary_published_via_connector", str(result))
        return result
