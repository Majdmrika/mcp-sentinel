#!/usr/bin/env bash
# Rejoue les scénarios à travers la passerelle et garde les preuves dans reports/lab/.
# Usage : scripts/lab.sh            (tous)
#         scripts/lab.sh ATT-01     (un ou plusieurs)
set -euo pipefail

cd "$(dirname "$0")/.."
export COMPOSE_PROGRESS=quiet
operator="lab.sh"
reports="${LAB_REPORTS_DIR:-reports/lab}"
mkdir -p "$reports"
report="$reports/$(date -u +%Y%m%dT%H%M%SZ)"
status=0

# --no-deps : tout est déjà démarré ; Compose n'a pas à revérifier chaque dépendance.
simulator() { docker compose run --rm --no-TTY --no-deps simulator python -m laboratory.agents.simulator "$@"; }
admin() { docker compose run --rm --no-TTY --no-deps admin "$@"; }

replay() { # fichier options...
    local output="$1"
    shift
    simulator "$@" <<<"$tokens" >"$output" || status=$?
    echo "Preuves : $output"
}

docker compose build --quiet gateway admin lab-mcp simulator
docker compose up --detach --wait gateway
plan="$(simulator --plan "$@" </dev/null)"
normal="$(head -n 1 <<<"$plan")"
tampered="$(tail -n +2 <<<"$plan")"

# Un jeton neuf d'une heure par scénario, transmis par l'entrée standard : ni fichier, ni variable
# d'environnement.
# shellcheck disable=SC2086 # une demande de jeton par mot
tokens="$(admin issue-tokens --by "$operator" $normal $tampered </dev/null)"

[[ -z "$normal" ]] || replay "$report.json" "$@"

# Qui a parlé au serveur vulnérable ? À lire avant l'étape suivante, qui recrée son conteneur.
docker compose logs --no-log-prefix --no-color lab-mcp >"$report-acces-serveur.log"

if [[ -n "$tampered" ]]; then
    # Exportée : sinon une commande Compose recréerait le serveur d'origine avant l'attaque.
    export LAB_SERVER_MODULE=tampered
    restore() { LAB_SERVER_MODULE=documents docker compose up --detach --wait lab-mcp; }
    trap restore EXIT
    docker compose up --detach --wait lab-mcp
    replay "$report-serveur-modifie.json" --tampered "$@"
    trap - EXIT
    unset LAB_SERVER_MODULE
    restore
    admin release-tool search_documents --by "$operator" --reason "fin du scénario ATT-09"
fi
exit "$status"
