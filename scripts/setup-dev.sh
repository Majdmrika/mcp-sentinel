#!/usr/bin/env bash
# Prépare l'environnement de développement (utilisateur Linux ordinaire, pas root). Idempotent.
set -euo pipefail

cd "$(dirname "$0")/.."
. scripts/env.sh
[[ $EUID -ne 0 ]] || { echo "ERREUR : ne pas lancer en root." >&2; exit 1; }

echo "== uv et dépendances Python verrouillées"
[[ -x "$HOME/.venvs/uv/bin/pip" ]] || python3 -m venv "$HOME/.venvs/uv"
"$HOME/.venvs/uv/bin/pip" install -q --disable-pip-version-check --require-hashes -r tools/requirements/uv.txt
uv sync --locked --quiet

echo "== Semgrep, isolé du projet"
[[ -x "$HOME/.venvs/semgrep/bin/python" ]] || uv venv --quiet --python 3.12 "$HOME/.venvs/semgrep"
uv pip sync --quiet --python "$HOME/.venvs/semgrep/bin/python" --require-hashes tools/requirements/semgrep.txt

echo "== OPA, pour tester les règles d'accès"
bash scripts/install-opa.sh

echo "== Gitleaks et contrôle avant commit"
bash scripts/install-gitleaks.sh
git config core.hooksPath .githooks

echo "== Mots de passe locaux, hors du dépôt"
secrets_dir="${XDG_CONFIG_HOME:-$HOME/.config}/mcp-sentinel/secrets"
install -d -m 0700 "$(dirname "$secrets_dir")" "$secrets_dir"
for name in postgres_superuser_password sentinel_{database,gateway,shipper,alerts,console}_password \
    splunk_{admin,reader,console}_password; do
    if [[ ! -s "$secrets_dir/$name" ]]; then
        # 0644 dans un dossier 0700 : illisible pour les autres comptes, lisible dans le conteneur.
        (umask 022 && python3 -c 'import secrets; print(secrets.token_urlsafe(32), end="")' > "$secrets_dir/$name")
        echo "créé : $name"
    fi
done

# Un UUID, forme habituelle des jetons HEC : Gitleaks le reconnaît s'il fuit.
if [[ ! -s "$secrets_dir/splunk_hec_token" ]]; then
    (umask 022 && python3 -c 'import uuid; print(uuid.uuid4(), end="")' > "$secrets_dir/splunk_hec_token")
    echo "créé : splunk_hec_token"
fi

echo "== Certificat de Splunk, signé par une autorité propre à ce PC"
bash scripts/create-splunk-certificate.sh "$secrets_dir"
# Le jeton seul ; ses droits sont dans splunk/apps/mcp_sentinel_server/default/inputs.conf.
printf '[http://mcp_sentinel]\ntoken = %s\n' "$(cat "$secrets_dir/splunk_hec_token")" \
    > "$secrets_dir/splunk_hec_inputs"

if [[ ! -e .env ]]; then
    sed "s|^SENTINEL_SECRETS_DIR=.*|SENTINEL_SECRETS_DIR=$secrets_dir|" .env.example > .env
    echo "créé : .env"
fi
echo "Terminé. Suite : docker compose up -d --build --wait"
