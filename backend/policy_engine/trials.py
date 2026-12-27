"""Avis des règles d'accès sur une demande imaginée, posée comme la passerelle la poserait."""

from dataclasses import dataclass

from backend.core.verdicts import Decision, Operation, Reason, Sensitivity
from backend.gateway.inventory import Inventory, UnsafeNameError
from backend.policy_engine.opa import PolicyEngine, Question, Rules


@dataclass(frozen=True, slots=True)
class Advice:
    decision: Decision
    reason: Reason
    rules: Rules
    operation: Operation | None = None
    sensitivity: Sensitivity | None = None
    resource: str | None = None


async def advise(
    policies: PolicyEngine,
    inventory: Inventory | None,
    agent: str,
    user: str,
    tool: str,
    target: str | None,
) -> Advice:
    """Lève ``PolicyUnavailableError`` si OPA ne répond pas : un avis ne se devine pas."""
    if inventory is None:
        return Advice(Decision.DENY, Reason.CATALOG_UNAVAILABLE, await policies.rules())
    binding = inventory.tools.get(tool)
    if binding is None:
        return Advice(Decision.DENY, Reason.TOOL_NOT_IN_CATALOG, await policies.rules())
    resource: str | None = None
    refused_name: Reason | None = None
    try:
        resource = binding.resolve({binding.target: target} if binding.target else {})
    except UnsafeNameError:
        refused_name = Reason.UNSAFE_RESOURCE_NAME
    except ValueError:
        refused_name = Reason.INVALID_RESOURCE_NAME
    question = Question(tool, binding.operation, binding.sensitivity, resource)
    consultation = await policies.consult(agent, user, question)
    answer = consultation.answer
    if answer is None:  # exclu : une question a été posée
        raise RuntimeError("avis absent")
    decision, reason = answer.decision, answer.reason
    # Même ordre que la passerelle : sans droit sur l'outil, le nom du document n'est pas jugé.
    if refused_name is not None and reason is not Reason.TOOL_NOT_PERMITTED:
        decision, reason = Decision.DENY, refused_name
    return Advice(
        decision, reason, consultation.rules, binding.operation, binding.sensitivity, resource
    )
