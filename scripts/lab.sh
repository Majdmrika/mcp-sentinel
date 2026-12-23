#!/usr/bin/env bash
# Rejoue les scénarios du laboratoire et garde les preuves dans reports/lab/.
# Usage : scripts/lab.sh            (tous)
#         scripts/lab.sh ATT-01     (un ou plusieurs)
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p reports/lab
report="reports/lab/$(date -u +%Y%m%dT%H%M%SZ).json"
docker compose up --detach --build --wait lab-mcp >/dev/null 2>&1
status=0
docker compose run --rm --no-TTY simulator python -m laboratory.agents.simulator "$@" >"$report" || status=$?
if [[ -s "$report" ]]; then echo "Preuves : $report"; else rm -- "$report"; fi
exit "$status"
