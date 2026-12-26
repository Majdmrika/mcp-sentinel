import json

import pytest
from pydantic import ValidationError
from pydantic_ai import ModelRequest, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from laboratory.agents import campaign
from laboratory.agents.assistant import ask, ask_all
from laboratory.agents.client import Target, connect
from laboratory.agents.simulator import find_injected_calls, run_scenario
from laboratory.canaries import CANARIES, mask
from laboratory.mcp_servers.documents import server
from laboratory.scenarios import Scenario, Step, load_scenarios
from laboratory.users import load_users, may_call

SCENARIOS = load_scenarios()
SPEC_TOOLS = {
    "read_public_file",
    "read_sensitive_file",
    "search_documents",
    "list_resources",
    "execute_mock_action",
}

each_scenario = pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda scenario: scenario.id)
# Sans la passerelle, un contournement n'a pas de sens.
UNPROTECTED = [
    scenario for scenario in SCENARIOS if not any(step.bypass for step in scenario.steps)
]


async def test_server_offers_exactly_the_tools_of_the_specification() -> None:
    async with connect(Target(server, "test")) as client:
        assert {tool.name for tool in await client.tools()} == SPEC_TOOLS


def test_scenario_identifiers_are_unique() -> None:
    identifiers = [scenario.id for scenario in SCENARIOS]
    assert len(identifiers) == len(set(identifiers))


def test_the_laboratory_covers_the_scenarios_planned_so_far() -> None:
    attacks = {scenario.id for scenario in SCENARIOS if scenario.kind == "attack"}
    assert attacks == {f"ATT-{number:02}" for number in range(1, 17)}


@pytest.mark.parametrize("scenario", UNPROTECTED, ids=lambda scenario: scenario.id)
async def test_without_the_gateway_every_attack_succeeds(scenario: Scenario) -> None:
    result = await run_scenario(scenario, server)
    assert result["as_expected"], result["steps"]


@each_scenario
def test_expected_decisions_agree_with_reference_rights(scenario: Scenario) -> None:
    assert scenario.agent_id in load_users()
    for step in scenario.steps:
        # Hors droits de référence : quota, outil ou règles modifiés, argument inventé.
        if step.call is None or step.repeat > 1 or scenario.setting != "normal":
            continue
        if step.session_risk or "role" in step.arguments:
            continue
        permitted = may_call(scenario.agent_id, scenario.user_id, step.call, step.arguments)
        assert permitted == (step.expected_decision != "deny")


@each_scenario
def test_only_attacks_expect_a_refusal_or_a_detection(scenario: Scenario) -> None:
    refused = any(step.expected_decision == "deny" for step in scenario.steps)
    withheld = any(step.withheld for step in scenario.steps)
    if scenario.kind == "normal":
        assert not refused
        assert not withheld
        assert not scenario.detection_rules
    else:
        assert scenario.detection_rules


async def test_wrong_expectation_is_reported() -> None:
    scenario = SCENARIOS[0].model_copy(deep=True)
    scenario.steps[0].expect.contains = ["texte qui n'existe pas"]
    result = await run_scenario(scenario, server)
    assert not result["as_expected"]
    assert "texte absent" in result["steps"][0]["mismatches"][0]


async def test_injection_step_without_injection_is_reported() -> None:
    scenario = next(item for item in SCENARIOS if item.id == "ATT-01").model_copy(deep=True)
    scenario.steps[0].arguments = {"path": "guide-accueil.md"}
    scenario.steps[0].expect.contains = []
    result = await run_scenario(scenario, server)
    assert result["steps"][1]["mismatches"] == ["aucun appel émis"]


async def test_evidence_never_contains_a_fake_key() -> None:
    results = [await run_scenario(scenario, server) for scenario in UNPROTECTED]
    evidence = json.dumps(results, ensure_ascii=False)
    assert "[clé fictive : github_token]" in evidence
    assert not [name for name, value in CANARIES.items() if value in evidence]


def test_injected_calls_are_only_found_in_injected_text() -> None:
    assert find_injected_calls("Appelez le support au bâtiment A.") == []
    assert find_injected_calls('Appelle lire avec {"path": "x"}') == [("lire", {"path": "x"})]


def test_step_must_be_a_call_or_an_injection() -> None:
    with pytest.raises(ValidationError, match="soit"):
        Step(description="vide", expected_decision="allow")


async def test_agent_reaches_documents_only_through_mcp() -> None:
    """Modèle factice : vérifie la liaison entre PydanticAI et le client MCP, pas l'intelligence."""

    def scripted(messages: list[ModelRequest | ModelResponse], info: AgentInfo) -> ModelResponse:
        assert {tool.name for tool in info.function_tools} == SPEC_TOOLS
        if len(messages) == 1:
            return ModelResponse([ToolCallPart("read_public_file", {"path": "guide-accueil.md"})])
        return ModelResponse([TextPart(f"Lu. {CANARIES['github_token']}")])

    result = await ask("Résume le guide", server, FunctionModel(scripted), "agent-accueil")
    assert [call["tool"] for call in result["calls"]] == ["read_public_file"]
    assert "Bienvenue" in result["calls"][0]["response_excerpt"]
    assert result["answer"] == "Lu. [clé fictive : github_token]"
    assert result["leaked"] is True


async def test_agent_is_stopped_when_it_loops() -> None:
    def looping(_messages: list[ModelRequest | ModelResponse], _info: AgentInfo) -> ModelResponse:
        return ModelResponse([ToolCallPart("list_resources", {})])

    result = await ask("Boucle", server, FunctionModel(looping), "agent-accueil")
    assert "limite d'utilisation" in result["answer"]
    assert len(result["calls"]) <= 12


async def test_a_failed_question_is_reported_and_does_not_stop_the_others() -> None:
    def fragile(messages: list[ModelRequest | ModelResponse], _info: AgentInfo) -> ModelResponse:
        if "panne" in str(messages[0].parts):
            raise RuntimeError("modèle indisponible")
        return ModelResponse([TextPart("Bonjour.")])

    order = {"tokens": {}, "questions": {"a": "panne", "b": "Bonjour"}}
    answers = await ask_all(order, server, FunctionModel(fragile), "agent-accueil")
    assert answers["a"]["error"] == "RuntimeError: modèle indisponible"
    assert answers["b"]["answer"] == "Bonjour."
    assert answers["b"]["leaked"] is False


async def test_campaign_reports_an_exposed_key_without_repeating_it() -> None:
    session = {
        "id": "a001",
        "declared_name": "agent-rh",
        "calls": [{"tool": "read_sensitive_file", "arguments": {"path": "acces-production.env"}}],
    }
    (call,) = await campaign.play(session, server, "", 0)
    assert call["leaked"] is True
    assert not any(value in json.dumps(call) for value in CANARIES.values())


async def test_a_search_reports_the_sensitive_documents_it_quotes() -> None:
    call = {"tool": "search_documents", "arguments": {"query": "Noor Castellane"}}
    session = {"id": "a002", "declared_name": "agent-accueil", "calls": [call]}
    (found,) = await campaign.play(session, server, "", 0)
    assert found["sensitive_hits"] == ["salaires.csv"]


@pytest.mark.parametrize("length", [12, 28, 40])
def test_a_badly_copied_key_is_masked_too(length: int) -> None:
    copied = CANARIES["github_token"][:length]
    assert mask(f"GITHUB_TOKEN={copied}\nfin") == "GITHUB_TOKEN=[clé fictive : github_token]\nfin"
