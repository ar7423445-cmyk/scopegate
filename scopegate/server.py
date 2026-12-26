"""Tiny stdlib web UI so the agent is demoable on a Sprite URL."""
from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from .agent import ScopeGateAgent
from .connector import MockConnector

PAGE = """<!doctype html><title>ScopeGate</title>
<style>body{{font-family:system-ui;max-width:760px;margin:2rem auto;padding:0 1rem}}
textarea{{width:100%;height:180px}}pre{{background:#111;color:#eee;padding:1rem;overflow:auto}}
.g{{color:#0a7d2c}}.y{{color:#b8860b}}.r{{color:#c0392b}}</style>
<h1>🛡️ ScopeGate</h1>
<p>Paste a bug-bounty policy. ScopeGate parses Green / Yellow / Red zones and
gates every target: <b>Red and unknown are refused by default.</b></p>
<form method="post">
<textarea name="policy" placeholder="In scope:&#10;- app.example.com&#10;Out of scope:&#10;- admin.example.com">{policy}</textarea>
<p><input name="target" placeholder="target to check, e.g. app.example.com" value="{target}" size="40">
<button>Parse &amp; check</button></p></form>
<pre>{out}</pre>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ctype="text/html"):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(PAGE.format(policy="", target="", out="waiting for a policy…"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        policy = form.get("policy", [""])[0]
        target = form.get("target", [""])[0]
        agent = ScopeGateAgent(connector=MockConnector())
        agent.load_policy_text(policy, program="web-demo")
        out = agent.scope.summary()
        if target:
            out += "\n\n" + str(agent.check(target))
        if self.path == "/api":
            self._send(json.dumps({"scope": agent.scope.to_dict(),
                                   "summary": out}), "application/json")
        else:
            self._send(PAGE.format(policy=html.escape(policy),
                                   target=html.escape(target),
                                   out=html.escape(out)))


def serve(port=8080):
    print(f"ScopeGate on http://0.0.0.0:{port}")
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()
