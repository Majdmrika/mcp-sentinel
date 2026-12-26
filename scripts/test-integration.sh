#!/usr/bin/env bash
# Lance les tests d'intégration sur un PostgreSQL jetable, sans toucher à la base de développement.
set -euo pipefail

cd "$(dirname "$0")/.."
. scripts/env.sh

image="$(uv run --locked python -c 'import yaml; print(yaml.safe_load(open("docker-compose.yml"))["services"]["postgres"]["image"])')"
work="$(mktemp -d)"
container=""
cleanup() {
    [[ -z "$container" ]] || docker rm --force --volumes "$container" >/dev/null
    rm -r -- "${work:?}"
}
trap cleanup EXIT

chmod 0755 "$work"
for name in postgres_superuser_password sentinel_{database,gateway,shipper,alerts,console}_password; do
    python3 -c 'import secrets; print(secrets.token_urlsafe(32), end="")' > "$work/$name"
done

container="$(docker run --detach --publish 127.0.0.1::5432 --tmpfs /var/lib/postgresql \
    --volume "$work:/run/secrets:ro" \
    --volume "$PWD/infrastructure/postgres/init:/docker-entrypoint-initdb.d:ro" \
    --env POSTGRES_PASSWORD_FILE=/run/secrets/postgres_superuser_password \
    --env POSTGRES_INITDB_ARGS=--auth=scram-sha-256 \
    --env SENTINEL_DATABASE_NAME=sentinel_test \
    "$image")"

for _ in $(seq 60); do
    if docker exec "$container" pg_isready -q -h 127.0.0.1 -U sentinel -d sentinel_test; then ready=1; break; fi
    sleep 0.5
done
[[ -n "${ready:-}" ]] || { docker logs "$container" >&2; echo "ERREUR : PostgreSQL n'a pas démarré." >&2; exit 1; }

port="$(docker port "$container" 5432/tcp | head -n 1)"
export SENTINEL_ENVIRONMENT=test
export SENTINEL_DATABASE_HOST=127.0.0.1
export SENTINEL_DATABASE_PORT="${port##*:}"
export SENTINEL_DATABASE_NAME=sentinel_test
SENTINEL_DATABASE_PASSWORD="$(cat "$work/sentinel_database_password")"
export SENTINEL_DATABASE_PASSWORD
TEST_GATEWAY_PASSWORD="$(cat "$work/sentinel_gateway_password")"
export TEST_GATEWAY_PASSWORD
TEST_SHIPPER_PASSWORD="$(cat "$work/sentinel_shipper_password")"
export TEST_SHIPPER_PASSWORD
TEST_ALERTS_PASSWORD="$(cat "$work/sentinel_alerts_password")"
export TEST_ALERTS_PASSWORD
TEST_CONSOLE_PASSWORD="$(cat "$work/sentinel_console_password")"
export TEST_CONSOLE_PASSWORD

uv run --locked pytest tests/integration "$@"
