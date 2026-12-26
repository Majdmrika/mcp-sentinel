#!/usr/bin/env bash
# Mesure la protection de bout en bout, Splunk démarré. Rapports : reports/validation/.
# Usage : scripts/validate.sh campaign    erreurs de décision et d'alerte, délai de blocage (5 min)
#         scripts/validate.sh delays      délai de détection, au rythme réel de Splunk (15 min)
#         scripts/validate.sh agent       agent IA attaqué, sans puis avec MCP Sentinel (15 min)
#         scripts/validate.sh guardrails  comparaison avec NeMo Guardrails (3 min)
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/env.sh
. scripts/env.sh

measure="${1:-}"
case "$measure" in
    campaign | delays | agent | guardrails) ;;
    *) sed -n '2,6s/^# //p' "$0" >&2; exit 2 ;;
esac
shift
container="$(docker compose --profile core --profile siem ps --quiet splunk)"
[[ -n "$container" ]] || { echo "Splunk n'est pas démarré." >&2; exit 1; }
TEST_SPLUNK_ADDRESS="$(docker inspect "$container" \
    --format '{{(index .NetworkSettings.Networks "mcp-sentinel_siem").IPAddress}}')"
secrets="$(sed -n 's/^SENTINEL_SECRETS_DIR=//p' .env)"
export TEST_SPLUNK_ADDRESS
export COMPOSE_FILE=docker-compose.yml:tests/splunk/laboratory.compose.yml
if [[ "$measure" == agent || "$measure" == guardrails ]]; then
    # Le modèle de l'installation, sans accès à Internet. Arrêté à la fin s'il ne tournait pas.
    running="$(docker compose --profile core --profile llm ps --quiet ollama)"
    [[ -n "$running" ]] || trap 'docker compose --project-name mcp-sentinel --file docker-compose.yml \
        --profile core --profile llm stop ollama' EXIT
    docker compose --file docker-compose.yml --profile core --profile llm up --detach --wait --no-deps ollama
    TEST_OLLAMA_ADDRESS="$(docker inspect "$(docker compose --profile core --profile llm ps --quiet ollama)" \
        --format '{{(index .NetworkSettings.Networks "mcp-sentinel_llm").IPAddress}}')"
    export TEST_OLLAMA_ADDRESS
    export COMPOSE_FILE="$COMPOSE_FILE:tests/validation/agent.compose.yml"
fi
if [[ "$measure" == guardrails && ! -x "$HOME/.venvs/nemo/bin/python" ]]; then
    # Isolé du projet : MCP Sentinel n'en dépend pas.
    uv venv --quiet --python 3.12 "$HOME/.venvs/nemo"
    uv pip sync --quiet --python "$HOME/.venvs/nemo/bin/python" --require-hashes tools/requirements/nemo.txt
fi
export COMPOSE_PROJECT_NAME="mcp-sentinel-validation-$measure"
# Les événements de la campagne n'apparaissent ni dans les alertes ni dans les tableaux de bord.
[[ "$measure" == delays ]] || export SENTINEL_ENVIRONMENT=test
uv run --locked python -m "tests.validation.$measure" --secrets "$secrets" "$@"
