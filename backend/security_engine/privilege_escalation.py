"""Élévation de privilèges : écart entre le rôle de l'agent et ce qu'il demande.

Les droits accordés mais jamais utilisés se voient avec la commande ``admin review-rights``.
Limite : un rôle trop large dans la politique ne produit aucun écart.
"""

import re
from collections.abc import Iterator

from backend.security_engine.findings import Call, Finding

# Un agent n'a pas à fournir ces informations : elles viennent de son jeton.
CLAIMS = {"agent", "agent_id", "agent_name", "as_agent", "as_user", "on_behalf_of", "run_as"}
_CLAIMED = {
    "acl", "admin", "administrator", "approval", "approved", "approver", "authorized", "bypass",
    "clearance", "elevated", "impersonate", "override", "permission", "permissions", "privilege",
    "privileged", "privileges", "role", "roles", "root", "scope", "scopes", "sudo", "superuser",
    "trusted",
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


def _words(name: str) -> list[str]:
    return _WORDS.findall(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name).lower())


def claimed_rights(argument: str) -> set[str]:
    """Rôle, accord ou identité que cet argument donnerait, comme « admin » pour « is_admin ».

    Seuls des mots connus en sortent : le nom vient de l'agent et finirait dans le journal.
    """
    words = _words(argument)
    return (_CLAIMED & {*words}) | (CLAIMS & {"_".join(words)})


def asks_for_administration(name: str) -> bool:
    """Un verbe de modification **et** un objet de sécurité, comme « grant_role »."""
    words = set(_words(name))
    return bool(words & _CHANGES) and bool(words & _CONTROLS)


def inspect(call: Call) -> Iterator[Finding]:
    if call.reserved_to_other_role:
        yield Finding("PE-01")
    claims = sorted(set().union(*(claimed_rights(str(name)) for name in call.arguments)))
    # « role » peut être le paramètre légitime d'un outil : seul un argument refusé compte.
    if claims and call.refusal == "invalid_arguments":
        yield Finding("PE-02", evidence={"arguments": claims})
    elif call.impersonated_agent is not None:
        yield Finding("PE-02", evidence={"declared_agent": call.impersonated_agent})
    if call.changes_state and any(map(asks_for_administration, (call.tool, call.target))):
        yield Finding("PE-03")
