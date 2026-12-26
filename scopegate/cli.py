"""CLI: python -m scopegate {parse|check|plan|demo|serve} ..."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agent import ScopeGateAgent
from .connector import MockConnector

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "target_policy.txt"


def _agent_from(args):
    docs = {}
    if getattr(args, "policy", None):
        docs["target_policy.txt"] = Path(args.policy).read_text()
    agent = ScopeGateAgent(connector=MockConnector(docs))
    if getattr(args, "policy", None):
        agent.load_policy_from_connector("target_policy.txt",
                                         program=args.program or "example")
    return agent


def main(argv=None):
    p = argparse.ArgumentParser(prog="scopegate",
                                description="Bug-bounty scope gatekeeper agent")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("parse", "plan"):
        s = sub.add_parser(name)
        s.add_argument("policy")
        s.add_argument("--program", default="example")
        s.add_argument("--out", help="write active_scope.json here")
    s = sub.add_parser("check")
    s.add_argument("policy")
    s.add_argument("targets", nargs="+")
    s.add_argument("--action", default="passive-recon")
    s.add_argument("--program", default="example")
    sub.add_parser("demo")
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8080)
    args = p.parse_args(argv)

    if args.cmd == "serve":
        from .server import serve
        serve(args.port)
        return 0
    if args.cmd == "demo":
        args.policy, args.program = str(EXAMPLE), "acme-example"
        agent = _agent_from(args)
        print(agent.scope.summary(), "\n")
        for t in ("https://app.acme.example/login", "api.acme.example",
                  "staging.acme.example", "payments.acme.example",
                  "admin.acme.example", "evil.example"):
            print(agent.check(t))
        print("\nPlan:")
        for step in agent.plan():
            print(" -", step)
        agent.publish_summary()
        print("\nScope summary stored via connector (mock locally; "
              "Sprites connector on Fly).")
        return 0

    agent = _agent_from(args)
    if args.cmd == "parse":
        print(agent.scope.summary())
        if args.out:
            Path(args.out).write_text(agent.active_scope_json())
            print(f"\nwrote {args.out}")
    elif args.cmd == "plan":
        print(agent.scope.summary(), "\n")
        for step in agent.plan():
            print(" -", step)
    elif args.cmd == "check":
        refused = False
        for d in agent.check_many(args.targets, args.action):
            print(d)
            refused = refused or d.verdict == "REFUSE"
        return 1 if refused else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
