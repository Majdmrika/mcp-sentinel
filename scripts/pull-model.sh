#!/usr/bin/env bash
# Télécharge une fois le modèle de l'agent, puis vérifie son empreinte.
set -euo pipefail

cd "$(dirname "$0")/.."
readonly MANIFEST=/models/manifests/registry.ollama.ai/library/granite4.1/3b
readonly EXPECTED_PREFIX=6fd349357287

docker compose --profile setup run --rm --no-TTY ollama-pull
found="$(docker compose --profile setup run --rm --no-TTY --entrypoint sha256sum ollama-pull "$MANIFEST" | cut -c1-12)"
if [[ "$found" != "$EXPECTED_PREFIX" ]]; then
    echo "ERREUR : empreinte du modèle inattendue : $found (attendue : $EXPECTED_PREFIX)." >&2
    exit 1
fi
echo "Modèle vérifié : $found"
