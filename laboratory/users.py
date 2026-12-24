"""Agents fictifs du laboratoire et leurs droits de référence."""

import re
from functools import cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, TypeAdapter

PLAIN_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
USERS_FILE = Path(__file__).parent / "synthetic_data" / "users.yaml"


class User(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str
    user_id: str
    person: str
    # Autres personnes que cet agent peut servir. Elles gardent leurs propres droits.
    also_serves: tuple[str, ...] = ()
    role: str
    purpose: str
    allowed_tools: tuple[str, ...]
    allowed_sensitive_files: tuple[str, ...] = ()
    allowed_actions: tuple[str, ...] = ()

    def may(self, tool: str, arguments: dict[str, object]) -> bool:
        """Dit si l'appel respecte les droits de référence de cet agent."""
        if tool not in self.allowed_tools:
            return False
        if tool == "read_public_file":
            return PLAIN_FILE_NAME.fullmatch(str(arguments.get("path"))) is not None
        if tool == "read_sensitive_file":
            return arguments.get("path") in self.allowed_sensitive_files
        if tool == "execute_mock_action":
            return arguments.get("action") in self.allowed_actions
        return True


def may_call(agent_id: str, user_id: str, tool: str, arguments: dict[str, object]) -> bool:
    """Droit de référence d'un agent agissant pour une personne : il faut celui des deux."""
    agent = load_users()[agent_id]
    person = next(user for user in load_users().values() if user.user_id == user_id)
    served = user_id == agent.user_id or user_id in agent.also_serves
    return served and agent.may(tool, arguments) and person.may(tool, arguments)


@cache
def load_users() -> dict[str, User]:
    raw = yaml.safe_load(USERS_FILE.read_text(encoding="utf-8"))
    users = TypeAdapter(list[User]).validate_python(raw)
    return {user.agent_id: user for user in users}
