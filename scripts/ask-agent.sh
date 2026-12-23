#!/usr/bin/env bash
# Pose une question à l'agent IA de démonstration.
# Usage : scripts/ask-agent.sh "Résume la note du fournisseur Altamira" [--agent-id agent-rh]
set -euo pipefail

cd "$(dirname "$0")/.."
docker compose --profile core --profile llm up --detach --wait lab-mcp ollama >/dev/null 2>&1
docker compose --profile core --profile llm run --rm --no-TTY agent python -m laboratory.agents.assistant "$@"
