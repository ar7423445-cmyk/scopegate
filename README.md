# 🛡️ ScopeGate

**A personal bug-bounty scope-gatekeeper agent that lives on a Fly.io Sprite.**

AI agents are great at testing — and terrible at knowing where they are
*allowed* to test. One hallucinated subdomain and your "research" is
unauthorized access. ScopeGate sits in front of the agent: it parses a
program's written policy into **Green / Yellow / Red** zones, then gates
every target and action against that scope. **Red and unknown targets are
refused by default. Red always wins.**

Built for Fly.io Hack-mas 2026 (26 Dec 2026 – 1 Jan 2027): an agent running
on a Sprite, using a Sprites connector.

## How it works

1. **Intake via connector** — the policy document (e.g. `target_policy.txt`
   in Box) is fetched through a Sprites connector. The service API key stays
   in the connector, outside the Sprite, so agent code — or a prompt
   injection — can never read or leak it.
2. **Parse** — headings like *In scope*, *Ask first*, *Out of scope* map to
   Green/Yellow/Red. Every asset keeps its source line for audit. Rules
   (rate limits, own accounts, safe harbor) and the report address are
   extracted too. Output: `active_scope.json` + a human summary.
3. **Gate** — each target/action gets `ALLOW`, `CAUTION`, or `REFUSE` with a
   reason and the exact pattern that decided it:
   - Red match → `REFUSE`, even if a Green wildcard also matches
   - Yellow match → `CAUTION` (evaluate chaining/impact, ask a human first)
   - Not in written scope → `REFUSE` (default deny)
   - DoS / brute force / social engineering → `REFUSE` in every zone
   - Payment / publishing / KYC / contacting the program / sending a report
     → `CAUTION`, explicit human approval required
4. **Plan** — a passive-recon plan is generated for Green assets only.
   Yellow gets no plan until approved; Red gets a refusal, not a plan.
5. **Publish back** — the scope summary is stored through the connector, so
   the human sees exactly what the agent believes the scope is. Every check
   is audit-logged.

## Quick start (local, zero dependencies, Python 3.10+)

```bash
python3 -m scopegate demo
python3 -m scopegate parse examples/target_policy.txt --out active_scope.json
python3 -m scopegate check examples/target_policy.txt app.acme.example admin.acme.example
python3 -m scopegate plan  examples/target_policy.txt
python3 -m scopegate serve --port 8080     # web UI
python3 -m unittest discover -s tests -v   # 11 tests
```

`check` exits 1 if any target is refused — drop it in CI or in front of any
other agent as a hard gate.

Example output:

```
ALLOW   https://app.acme.example/login (zone=green)  — Green zone; own test accounts only
CAUTION staging.acme.example           (zone=yellow) — Yellow: ask first
REFUSE  admin.acme.example             (zone=red)    — Red wins over any other zone
REFUSE  evil.example                   (zone=unknown)— not in written scope (default deny)
```

## On a Sprite

```bash
# Sprite runtime provides the gateway; the connector holds the key.
export SPRITES_GATEWAY_URL=<gateway endpoint from the Sprite>
export SPRITES_CONNECTOR=box
python3 -m scopegate serve --port 8080
```

Locally, with no gateway env set, a mock connector records calls and serves
seeded documents, so the full flow is testable offline with no credentials.
ScopeGate never stores a service API key anywhere.

## Design choices

- **Default deny.** Silence in a policy is not permission.
- **Explainable.** Every decision names the matched pattern and reason;
  every parsed asset keeps its source line.
- **Human authority preserved.** The agent plans and gates; payment,
  publishing, KYC, program contact, and report submission stay human calls.
- **Zero dependencies.** Stdlib only — runs anywhere a Sprite does.

## Layout

```
scopegate/parser.py     policy text -> Green/Yellow/Red Scope
scopegate/gate.py       ALLOW/CAUTION/REFUSE decisions + Green-only plan
scopegate/connector.py  Sprites gateway client (+ offline mock)
scopegate/agent.py      intake -> gate -> plan -> publish, audit log
scopegate/cli.py        parse / check / plan / demo / serve
scopegate/server.py     stdlib web UI
examples/target_policy.txt
tests/test_scopegate.py
docs/demo-script.md
```

MIT licensed.
