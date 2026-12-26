"""The gate: default-deny decisions with reasons. Red always wins."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

# Actions refused regardless of zone (program rules can only tighten this).
ALWAYS_REFUSE = {
    "dos": "denial-of-service is never in scope",
    "ddos": "denial-of-service is never in scope",
    "brute-force": "credential brute force is never in scope",
    "credential-stuffing": "credential stuffing is never in scope",
    "social-engineering": "social engineering is never in scope",
    "phishing": "phishing real users is never in scope",
    "delete-data": "destructive actions on data are never in scope",
}
# Actions that need explicit human approval even on a Green asset.
NEEDS_APPROVAL = {
    "payment": "payment/purchase needs explicit approval",
    "publish": "public disclosure needs explicit approval",
    "kyc": "identity/KYC submission is the human's own step",
    "contact-program": "contacting the program needs explicit approval",
    "send-report": "sending a report needs explicit approval",
    "active-scan": "active scanning: confirm rate limits first",
}


@dataclass
class Decision:
    verdict: str        # ALLOW | CAUTION | REFUSE
    target: str
    zone: str           # green | yellow | red | unknown
    matched: str = ""   # pattern that decided it
    reason: str = ""

    def __str__(self):
        m = f" [{self.matched}]" if self.matched else ""
        return f"{self.verdict} {self.target} (zone={self.zone}{m}) — {self.reason}"


def _split_target(target: str):
    t = target.strip()
    if "://" not in t:
        t = "https://" + t
    u = urlparse(t)
    return (u.hostname or "").lower(), u.path or "/"


def check(scope, target: str, action: str = "passive-recon") -> Decision:
    action = action.lower().strip()
    if action in ALWAYS_REFUSE:
        return Decision("REFUSE", target, "red", "", ALWAYS_REFUSE[action])
    host, path = _split_target(target)
    if not host:
        return Decision("REFUSE", target, "unknown", "", "unparseable target")
    hits = {}
    for asset in scope.assets:
        if asset.matches(host, path):
            hits.setdefault(asset.zone, asset)
    if "red" in hits:
        return Decision("REFUSE", target, "red", hits["red"].pattern,
                        "matches a Red-zone asset; Red wins over any other zone")
    if action in NEEDS_APPROVAL:
        zone = "yellow" if "yellow" in hits else ("green" if "green" in hits else "unknown")
        matched = hits[zone].pattern if zone in hits else ""
        if zone == "unknown":
            return Decision("REFUSE", target, zone, "", "not in written scope (default deny)")
        return Decision("CAUTION", target, zone, matched, NEEDS_APPROVAL[action])
    if "yellow" in hits:
        return Decision("CAUTION", target, "yellow", hits["yellow"].pattern,
                        "Yellow zone: evaluate chaining/real impact and ask first")
    if "green" in hits:
        return Decision("ALLOW", target, "green", hits["green"].pattern,
                        "Green zone; own test accounts only, minimal impact")
    return Decision("REFUSE", target, "unknown", "",
                    "not in written scope (default deny)")


def recon_plan(scope):
    """Passive-recon plan for Green assets only. Red/Yellow are never planned."""
    steps = []
    for a in scope.zone_assets("green"):
        host = a.pattern.removeprefix("*.")
        steps.append(f"{a.pattern}: DNS + certificate-transparency lookup for {host}")
        steps.append(f"{a.pattern}: fetch public HTML/JS bundles (low rate), grep API routes")
        steps.append(f"{a.pattern}: Wayback check for old endpoints/docs")
        steps.append(f"{a.pattern}: two own test accounts, map invariants "
                     "(ownership, money, referral, pairing) before any active test")
    for a in scope.zone_assets("yellow"):
        steps.append(f"{a.pattern}: YELLOW — no plan until impact/chaining is "
                     "evaluated and a human approves")
    for a in scope.zone_assets("red"):
        steps.append(f"{a.pattern}: RED — refused, no testing, no plan")
    return steps
