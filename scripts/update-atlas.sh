#!/usr/bin/env bash
# Renouvelle le catalogue MITRE ATLAS utilisé par Splunk et par le récepteur d'alertes.
# Usage : scripts/update-atlas.sh                     refait le catalogue de la version actuelle
#         scripts/update-atlas.sh 2026.12 EMPREINTE   passe à une autre version
# L'empreinte SHA-256 est affichée à côté de ATLAS-….yaml sur la page de la version :
# https://github.com/mitre-atlas/atlas-data/releases
set -euo pipefail
cd "$(dirname "$0")/.."

. scripts/env.sh
uv run --locked python -m backend.integrations.atlas.build "$@"
