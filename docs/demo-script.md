# ScopeGate — demo script (~2 minutes)

**Hook (0:00–0:15)** — "AI agents love to test. They are terrible at knowing
where they're *allowed* to test. One hallucinated subdomain and research
becomes unauthorized access. ScopeGate is the gatekeeper that lives on my
Sprite."

**Parse (0:15–0:45)** — Show `examples/target_policy.txt`, then:
`python3 -m scopegate parse examples/target_policy.txt --out active_scope.json`
Point at Green/Yellow/Red, extracted rules, report address. "Every asset
keeps its source line — the parse is auditable, not vibes."

**Gate (0:45–1:20)** — Run:
`python3 -m scopegate check examples/target_policy.txt app.acme.example staging.acme.example admin.acme.example evil.example`
- app → ALLOW (Green)
- staging → CAUTION (Yellow beats the Green wildcard)
- admin → REFUSE (Red wins over the Green wildcard)
- evil.example → REFUSE (not in written scope — default deny)
"Exit code 1 on any refusal, so it gates CI and other agents too."

**Connector (1:20–1:45)** — "The policy lives in Box. ScopeGate fetches it
through a Sprites connector — the API key never enters the Sprite, so my
agent, or a prompt injection, can't leak it. The scope summary is written
back through the same connector, so I see exactly what the agent believes."

**Plan + close (1:45–2:00)** — `python3 -m scopegate plan examples/target_policy.txt`
"Passive recon for Green only. Yellow waits for me. Red gets a refusal, not
a plan. ScopeGate: agents that know where the fence is. 🎄 @flydotio"
