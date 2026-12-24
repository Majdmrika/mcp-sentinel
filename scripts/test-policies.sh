#!/usr/bin/env bash
# Vérifie les règles d'accès : écriture stricte, mise en forme, tests, couverture.
set -euo pipefail

cd "$(dirname "$0")/.."
. scripts/env.sh
bash scripts/install-opa.sh
opa="$OPA_BINARY"

"$opa" check --strict --bundle policies/rego
unformatted="$("$opa" fmt --list policies/rego policies/tests)"
[[ -z "$unformatted" ]] || { echo "À remettre en forme avec « $opa fmt --write » : $unformatted" >&2; exit 1; }
"$opa" test policies/rego policies/tests
# Une règle que rien ne teste serait une règle dont personne ne connaît l'effet.
"$opa" test --coverage --threshold 95 policies/rego policies/tests >/dev/null
