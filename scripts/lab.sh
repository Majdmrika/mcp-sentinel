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

# Remet en service un composant modifié pour une attaque, même après une erreur.
restore=""
restore_all() { [[ -z "$restore" ]] || $restore; restore=""; }
trap restore_all EXIT

docker compose build --quiet gateway admin lab-mcp simulator
# Un script n'approuve jamais les règles d'accès à la place d'un humain.
docker compose run --rm --no-TTY admin policy-status </dev/null
docker compose up --detach --wait gateway
{ read -r normal; read -r tampered_server; read -r tampered_policy; } < <(simulator --plan "$@" </dev/null) || true

# Un jeton neuf d'une heure par scénario, transmis par l'entrée standard : ni fichier, ni variable
# d'environnement.
# shellcheck disable=SC2086 # une demande de jeton par mot
tokens="$(admin issue-tokens --by "$operator" $normal $tampered_server $tampered_policy </dev/null)"

[[ -z "$normal" ]] || replay "$report.json" "$@"

# Qui a parlé au serveur vulnérable ? À lire avant l'étape suivante, qui recrée son conteneur.
docker compose logs --no-log-prefix --no-color lab-mcp >"$report-acces-serveur.log"

if [[ -n "$tampered_policy" ]]; then
    # ATT-08 : quelqu'un donne le rôle hr à un stagiaire dans les règles, puis relance OPA.
    rules="$(mktemp -d)"
    cp -r policies/rego/. "$rules"
    sed -i -E 's/^(  (agent-stagiaire|camille\.desrosiers): \{ role: )guest/\1hr/' \
        "$rules/mcp_sentinel/rights/data.yaml"
    chmod -R a+rX "$rules"
    if diff -rq policies/rego "$rules" >/dev/null; then echo "ERREUR : règles non modifiées." >&2; exit 1; fi
    restore_rules() {
        unset OPA_RULES_DIR
        docker compose up --detach --wait opa
        rm -r -- "${rules:?}"
    }
    restore=restore_rules
    export OPA_RULES_DIR="$rules"
    docker compose up --detach --wait opa
    replay "$report-regles-modifiees.json" --setting modified_policy "$@"
    restore_all
fi

if [[ -n "$tampered_server" ]]; then
    # ATT-09. Exportée : sinon une commande Compose recréerait le serveur d'origine avant l'attaque.
    restore_server() {
        unset LAB_SERVER_MODULE
        docker compose up --detach --wait lab-mcp
    }
    restore=restore_server
    export LAB_SERVER_MODULE=tampered
    docker compose up --detach --wait lab-mcp
    replay "$report-serveur-modifie.json" --setting modified_server "$@"
    restore_all
    admin release-tool search_documents --by "$operator" --reason "fin du scénario ATT-09"
fi
exit "$status"
