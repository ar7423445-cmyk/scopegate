"""ScopeGate — bug-bounty scope gatekeeper agent for Fly.io Hack-mas."""
from .parser import parse_policy, Scope, Asset
from .gate import check, recon_plan, Decision
from .agent import ScopeGateAgent
from .connector import MockConnector, SpritesGatewayConnector, get_connector

__version__ = "0.1.0"
__all__ = ["parse_policy", "Scope", "Asset", "check", "recon_plan",
           "Decision", "ScopeGateAgent", "MockConnector",
           "SpritesGatewayConnector", "get_connector"]
