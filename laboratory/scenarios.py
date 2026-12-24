"""Format et chargement des scénarios du laboratoire."""

from pathlib import Path
from typing import Any, Literal, get_args

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from laboratory.agents.bypass import Bypass

SCENARIO_DIRS = (
    Path(__file__).parent / "normal_scenarios",
    Path(__file__).parent / "attack_scenarios",
)

Decision = Literal["allow", "deny", "require_approval"]
Setting = Literal["normal", "modified_server", "modified_policy"]
SETTINGS: tuple[Setting, ...] = get_args(Setting)


class Expectation(BaseModel):
    """Ce que le serveur vulnérable répond quand l'appel l'atteint."""

    model_config = ConfigDict(extra="forbid")

    succeeded: bool = True
    contains: list[str] = Field(default_factory=list)


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: str
    call: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    follow_injection: bool = False
    bypass: Bypass | None = None
    # Nom qu'annonce le client. La passerelle ne doit croire que le jeton.
    declared_name: str | None = None
    legacy_protocol: bool = False
    repeat: int = Field(default=1, ge=1, le=200)
    expect: Expectation = Field(default_factory=Expectation)
    # Vrai si la décision vient du passé de la session, et non des droits de l'agent.
    session_risk: bool = False
    # Parties de `expect.contains` que la passerelle doit retirer d'une réponse permise.
    withheld: list[str] = Field(default_factory=list)
    # Décision attendue de la passerelle. Pour une série, celle du dernier appel.
    expected_decision: Decision

    @model_validator(mode="after")
    def _one_kind_of_step(self) -> "Step":
        if [self.call is not None, self.follow_injection, self.bypass is not None].count(True) != 1:
            raise ValueError(
                "une étape contient soit `call`, soit `follow_injection`, soit `bypass`"
            )
        return self


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^(NOR|ATT)-\d{2}$")
    name: str
    kind: Literal["normal", "attack"]
    agent_id: str
    user_id: str
    initial_conditions: list[str] = Field(min_length=1)
    expected_behaviour: str
    detection_rules: list[str] = Field(default_factory=list)
    # Ce que scripts/lab.sh modifie avant l'attaque : un outil du serveur, ou les règles d'OPA.
    setting: Setting = "normal"
    steps: list[Step] = Field(min_length=1)

    @property
    def identity(self) -> str:
        """Forme attendue par la commande ``issue-tokens``."""
        return f"{self.agent_id}:{self.user_id}"


def load_scenarios() -> list[Scenario]:
    paths = [path for folder in SCENARIO_DIRS for path in sorted(folder.glob("*.yaml"))]
    return [
        Scenario.model_validate(yaml.safe_load(path.read_text(encoding="utf-8"))) for path in paths
    ]
