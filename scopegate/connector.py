"""Sprites-connector-ready client.

On Fly.io Sprites, a connector holds the service API key OUTSIDE the Sprite;
the agent calls the Sprites gateway and the key is injected there, so code
running on the Sprite (or a prompt injection) can never read/leak the key.

ScopeGate therefore never stores a service key. It only knows:
  SPRITES_GATEWAY_URL   gateway endpoint provided by the Sprite runtime
  SPRITES_CONNECTOR     connector name, e.g. "box" (policy docs live in Box)

Locally (no gateway env), a mock connector records calls so the full agent
flow is testable offline with zero credentials.
"""
from __future__ import annotations

import json
import os
import urllib.request


class MockConnector:
    """Offline stand-in: records calls, serves seeded documents."""
    name = "mock"

    def __init__(self, documents=None):
        self.documents = documents or {}
        self.calls = []

    def call(self, action, payload=None):
        self.calls.append((action, payload or {}))
        if action == "get_document":
            name = (payload or {}).get("name", "")
            if name not in self.documents:
                raise KeyError(f"no such document in mock connector: {name}")
            return {"name": name, "content": self.documents[name]}
        return {"ok": True, "action": action, "stored": True}


class SpritesGatewayConnector:
    """Calls a Sprites connector through the gateway. No key on the Sprite."""
    def __init__(self, gateway_url=None, connector=None, timeout=15):
        self.gateway_url = gateway_url or os.environ.get("SPRITES_GATEWAY_URL", "")
        self.name = connector or os.environ.get("SPRITES_CONNECTOR", "")
        self.timeout = timeout
        if not self.gateway_url or not self.name:
            raise RuntimeError(
                "SPRITES_GATEWAY_URL / SPRITES_CONNECTOR not set; "
                "run on a Sprite with a connector attached, or use --mock")

    def call(self, action, payload=None):
        body = json.dumps({"connector": self.name, "action": action,
                           "payload": payload or {}}).encode()
        req = urllib.request.Request(
            self.gateway_url, data=body, method="POST",
            headers={"Content-Type": "application/json"})
        # Deliberately no Authorization header: the gateway injects the key.
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode())


def get_connector(mock=False, documents=None):
    if mock or not os.environ.get("SPRITES_GATEWAY_URL"):
        return MockConnector(documents)
    return SpritesGatewayConnector()
