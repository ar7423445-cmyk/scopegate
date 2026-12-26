"""Parse a bug-bounty policy / target_policy.txt into Green/Yellow/Red zones.

Zero dependencies. Heuristic but deterministic and explainable: every asset
keeps the source line it came from, so a human can audit the parse.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict

ZONE_KEYWORDS = {
    "red": ["red zone", "out of scope", "out-of-scope", "forbidden", "prohibited",
            "do not test", "don't test", "never test", "excluded", "not in scope"],
    "yellow": ["yellow zone", "caution", "ask first", "ask before", "restricted",
               "limited", "only with permission", "prior approval", "grey zone",
               "gray zone"],
    "green": ["green zone", "in scope", "in-scope", "allowed", "eligible",
              "targets", "scope"],
}
# Order matters: check red/yellow before the generic green "scope".
ZONE_ORDER = ["red", "yellow", "green"]

HOST_RE = re.compile(
    r"(?:https?://)?(\*\.)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(/[^\s)\]\"'<>]*)?",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
RULE_HINTS = ["rate limit", "requests per", "rps", "own account", "test account",
              "no dos", "denial of service", "no brute", "social engineering",
              "report", "safe harbor", "safe harbour", "do not", "must not",
              "only test", "payment", "kyc", "identity"]


@dataclass
class Asset:
    pattern: str          # host, *.host, or host/path-prefix
    zone: str             # green | yellow | red
    source_line: str

    def matches(self, host: str, path: str = "/") -> bool:
        pat = self.pattern.lower()
        host = host.lower().rstrip(".")
        if "/" in pat:
            pat_host, pat_path = pat.split("/", 1)
            if not ("/" + pat_path).rstrip("/") == path.rstrip("/") and \
               not path.startswith("/" + pat_path.rstrip("/") + "/"):
                return False
        else:
            pat_host = pat
        if pat_host.startswith("*."):
            return host.endswith(pat_host[1:]) and host != pat_host[2:]
        return host == pat_host


@dataclass
class Scope:
    program: str = "unnamed-program"
    assets: list = field(default_factory=list)   # list[Asset]
    rules: list = field(default_factory=list)    # list[str]
    report_to: list = field(default_factory=list)

    def zone_assets(self, zone):
        return [a for a in self.assets if a.zone == zone]

    def to_dict(self):
        return {"program": self.program,
                "green": [asdict(a) for a in self.zone_assets("green")],
                "yellow": [asdict(a) for a in self.zone_assets("yellow")],
                "red": [asdict(a) for a in self.zone_assets("red")],
                "rules": self.rules, "report_to": self.report_to}

    @classmethod
    def from_dict(cls, d):
        s = cls(program=d.get("program", "unnamed-program"),
                rules=d.get("rules", []), report_to=d.get("report_to", []))
        for zone in ("green", "yellow", "red"):
            for a in d.get(zone, []):
                s.assets.append(Asset(a["pattern"], zone, a.get("source_line", "")))
        return s

    def summary(self):
        lines = [f"Program: {self.program}"]
        for zone, label in (("green", "GREEN  (test)"),
                            ("yellow", "YELLOW (ask / chain-impact first)"),
                            ("red", "RED    (never test)")):
            pats = [a.pattern for a in self.zone_assets(zone)]
            lines.append(f"{label}: {', '.join(pats) if pats else '(none parsed)'}")
        if self.rules:
            lines.append("Rules:")
            lines += [f"  - {r}" for r in self.rules]
        if self.report_to:
            lines.append(f"Report to: {', '.join(self.report_to)}")
        return "\n".join(lines)


def _zone_of_heading(line: str):
    low = line.lower().strip(" #*:->")
    for zone in ZONE_ORDER:
        if any(k in low for k in ZONE_KEYWORDS[zone]):
            return zone
    return None


def parse_policy(text: str, program: str = "unnamed-program") -> Scope:
    scope = Scope(program=program)
    current = None  # no zone until a heading says so -> default deny later
    seen = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        zone = _zone_of_heading(line)
        # A heading is short or ends with ':'; long prose mentioning "scope"
        # should not silently flip the zone for following lines.
        if zone and (len(line) <= 60 or line.endswith(":")):
            current = zone
            # fall through: the heading line itself may list assets
        for email in EMAIL_RE.findall(line):
            if email not in scope.report_to and \
               any(k in line.lower() for k in ("report", "security", "contact", "send", "email")):
                scope.report_to.append(email)
        if current:
            for m in HOST_RE.finditer(line):
                host = m.group(2).lower()
                if host.endswith((".md", ".txt", ".json", ".py", ".com.") ) or \
                   "@" in line[max(0, m.start()-1):m.start()+1]:
                    continue
                if "." not in host or host.split(".")[-1] in ("md", "txt"):
                    continue
                pattern = ("*." if m.group(1) else "") + host
                if m.group(3) and m.group(3) != "/":
                    pattern += m.group(3).rstrip(".,;")
                key = (pattern, current)
                if key not in seen:
                    seen.add(key)
                    scope.assets.append(Asset(pattern, current, line))
        low = line.lower()
        if any(h in low for h in RULE_HINTS) and len(line) > 12 \
           and not line.endswith(":") \
           and not HOST_RE.fullmatch(line.strip("-* ")):
            rule = line.strip("-* ")
            if rule not in scope.rules and len(scope.rules) < 40:
                scope.rules.append(rule)
    return scope
