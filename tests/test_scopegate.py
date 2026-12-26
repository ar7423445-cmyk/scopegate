import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scopegate import ScopeGateAgent, MockConnector, parse_policy, check

POLICY = Path(__file__).resolve().parent.parent / "examples" / "target_policy.txt"


class ParseTest(unittest.TestCase):
    def setUp(self):
        self.scope = parse_policy(POLICY.read_text(), "acme")

    def test_zones_parsed(self):
        green = {a.pattern for a in self.scope.zone_assets("green")}
        yellow = {a.pattern for a in self.scope.zone_assets("yellow")}
        red = {a.pattern for a in self.scope.zone_assets("red")}
        self.assertIn("app.acme.example", green)
        self.assertIn("*.acme.example", green)
        self.assertIn("staging.acme.example", yellow)
        self.assertIn("admin.acme.example", red)

    def test_rules_and_report_to(self):
        self.assertIn("security@acme.example", self.scope.report_to)
        self.assertTrue(any("own test accounts" in r for r in self.scope.rules))

    def test_source_line_kept_for_audit(self):
        for a in self.scope.assets:
            self.assertTrue(a.source_line)


class GateTest(unittest.TestCase):
    def setUp(self):
        self.scope = parse_policy(POLICY.read_text(), "acme")

    def test_green_allowed(self):
        d = check(self.scope, "https://app.acme.example/login")
        self.assertEqual(d.verdict, "ALLOW")

    def test_wildcard_matches_subdomain_not_apex(self):
        self.assertEqual(check(self.scope, "new.acme.example").verdict, "ALLOW")
        self.assertEqual(check(self.scope, "acme.example").verdict, "REFUSE")

    def test_yellow_caution_beats_green_wildcard(self):
        d = check(self.scope, "staging.acme.example")
        self.assertEqual((d.verdict, d.zone), ("CAUTION", "yellow"))

    def test_red_wins_over_green_wildcard_and_yellow_path(self):
        self.assertEqual(check(self.scope, "admin.acme.example").verdict, "REFUSE")
        d = check(self.scope, "https://payments.acme.example/checkout")
        self.assertEqual((d.verdict, d.zone), ("REFUSE", "red"))

    def test_unknown_default_deny(self):
        d = check(self.scope, "evil.example")
        self.assertEqual((d.verdict, d.zone), ("REFUSE", "unknown"))

    def test_destructive_action_refused_even_on_green(self):
        d = check(self.scope, "app.acme.example", action="dos")
        self.assertEqual(d.verdict, "REFUSE")

    def test_payment_needs_approval_on_green(self):
        d = check(self.scope, "app.acme.example", action="payment")
        self.assertEqual(d.verdict, "CAUTION")


class AgentTest(unittest.TestCase):
    def test_connector_round_trip_and_audit(self):
        mock = MockConnector({"target_policy.txt": POLICY.read_text()})
        agent = ScopeGateAgent(connector=mock)
        agent.load_policy_from_connector("target_policy.txt", program="acme")
        self.assertEqual(agent.check("app.acme.example").verdict, "ALLOW")
        self.assertEqual(agent.check("admin.acme.example").verdict, "REFUSE")
        plan = "\n".join(agent.plan())
        self.assertIn("RED — refused", plan)
        self.assertNotIn("admin.acme.example: DNS", plan)
        agent.publish_summary()
        actions = [c[0] for c in mock.calls]
        self.assertEqual(actions, ["get_document", "put_document"])
        data = json.loads(agent.active_scope_json())
        self.assertEqual(data["program"], "acme")
        self.assertTrue(agent.audit)


if __name__ == "__main__":
    unittest.main()
