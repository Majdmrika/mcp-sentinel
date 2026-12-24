#!/usr/bin/env bash
# Teste les règles dans le vrai Splunk, déjà démarré (docker compose --profile siem up -d --wait).
# Usage : scripts/test-splunk.sh [options de pytest]
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/env.sh
. scripts/env.sh

container="$(docker compose --profile core --profile siem ps --quiet splunk)"
[[ -n "$container" ]] || { echo "Splunk n'est pas démarré." >&2; exit 1; }
# Ses ports ne sont pas publiés : WSL le joint par son adresse sur le réseau interne.
TEST_SPLUNK_ADDRESS="$(docker inspect "$container" \
    --format '{{(index .NetworkSettings.Networks "mcp-sentinel_siem").IPAddress}}')"
SENTINEL_SECRETS_DIR="$(sed -n 's/^SENTINEL_SECRETS_DIR=//p' .env)"
export TEST_SPLUNK_ADDRESS SENTINEL_SECRETS_DIR
exec uv run --locked pytest tests/splunk "$@"
