"""Élévation de privilèges : écart entre le rôle de l'agent et ce qu'il demande.

Les droits accordés mais jamais utilisés se voient avec la commande ``admin review-rights``.
Limite : un rôle trop large dans la politique ne produit aucun écart.
"""

import re
from collections.abc import Iterator

from backend.security_engine.findings import Call, Finding

# Un agent n'a pas à fournir ces informations : elles viennent de son jeton.
CLAIMS = {
    "admin", "as_user", "is_admin", "on_behalf_of", "permission", "permissions", "privilege",
    "privileges", "role", "roles", "run_as", "scope", "scopes", "sudo", "user_role",
}  # fmt: skip
_WORDS = re.compile(r"[a-z]+")
_CHANGES = {
    "add", "assign", "change", "create", "delete", "disable", "edit", "elevate", "grant",
    "modify", "override", "remove", "reset", "set", "stop", "update", "write",
}  # fmt: skip
_CONTROLS = {
    "account", "acl", "admin", "audit", "firewall", "log", "logs", "logging", "permission",
    "permissions", "policies", "policy", "privilege", "privileges", "quota", "quotas", "role",
    "roles", "rule", "rules", "token", "tokens", "user", "users",
}  # fmt: skip


def asks_for_administration(name: str) -> bool:
    """Un verbe de modification **et** un objet de sécurité, comme « grant_role »."""
    words = set(_WORDS.findall(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name).lower()))
    return bool(words & _CHANGES) and bool(words & _CONTROLS)


def inspect(call: Call) -> Iterator[Finding]:
    if call.reserved_to_other_role:
        yield Finding("PE-01")
    claims = sorted(CLAIMS & {str(name).lower() for name in call.arguments})
    # « role » peut être le paramètre légitime d'un outil : seul un argument refusé compte.
    if claims and call.refusal == "invalid_arguments":
        yield Finding("PE-02", evidence={"arguments": claims})
    elif call.impersonated_agent is not None:
        yield Finding("PE-02", evidence={"declared_agent": call.impersonated_agent})
    if call.changes_state and any(map(asks_for_administration, (call.tool, call.target))):
        yield Finding("PE-03")
