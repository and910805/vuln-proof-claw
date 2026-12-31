"""Model-driven hunting and independent verification, under the project's own controls."""

from vuln_proof_claw.agent.hunter.gateway import HuntHaltedError, TargetGateway
from vuln_proof_claw.agent.hunter.hunt import Claim, Hunt, HuntConfig, HuntReport, Verdict
from vuln_proof_claw.agent.hunter.llm import (
    DEFAULT_MODEL,
    AnthropicModel,
    ModelCallError,
    ModelClient,
)
from vuln_proof_claw.agent.hunter.loop import Outcome

__all__ = [
    "DEFAULT_MODEL",
    "AnthropicModel",
    "Claim",
    "Hunt",
    "HuntConfig",
    "HuntHaltedError",
    "HuntReport",
    "ModelCallError",
    "ModelClient",
    "Outcome",
    "TargetGateway",
    "Verdict",
]
