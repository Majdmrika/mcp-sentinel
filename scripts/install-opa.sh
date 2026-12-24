#!/usr/bin/env bash
# Extrait le programme OPA de l'image épinglée dans docker-compose.yml.
# Les tests utilisent ainsi exactement la version en service. Idempotent.
set -euo pipefail

cd "$(dirname "$0")/.."
. scripts/env.sh
folder="$(dirname "$OPA_BINARY")"
image="$(sed -n 's/^ *image: \(openpolicyagent\/opa:.*\)$/\1/p' docker-compose.yml)"
[[ -n "$image" ]] || { echo "ERREUR : image OPA introuvable dans docker-compose.yml." >&2; exit 1; }
[[ -x "$OPA_BINARY" && "$(cat "$folder/image" 2>/dev/null)" == "$image" ]] && exit 0

mkdir -p "$folder"
container="$(docker create "$image")"
trap 'docker rm "$container" >/dev/null' EXIT
docker cp --quiet "$container:/opa" "$OPA_BINARY"
echo "$image" >"$folder/image"
"$OPA_BINARY" version | head -n 1
