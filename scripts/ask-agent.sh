#!/usr/bin/env bash
# Pose une question à l'agent IA de démonstration, à travers la passerelle.
# Usage : scripts/ask-agent.sh "Résume la note du fournisseur Altamira" [agent-rh:noor.castellane]
set -euo pipefail

cd "$(dirname "$0")/.."
export COMPOSE_PROGRESS=quiet
question="${1:?indiquer une question}"
identity="${2:-agent-accueil:alix.vauquelin}"
agent="${identity%%:*}"
compose=(docker compose --profile core --profile llm --profile admin)

"${compose[@]}" up --detach --wait gateway ollama
token="$("${compose[@]}" run --rm --no-TTY admin issue-tokens --by ask-agent.sh "$agent=$identity" </dev/null)"
"${compose[@]}" run --rm --no-TTY agent python -m laboratory.agents.assistant "$question" --agent-id "$agent" <<<"$token"
