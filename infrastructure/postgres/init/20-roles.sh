#!/bin/bash
# Un rôle PostgreSQL par service. Leurs droits sont accordés par les migrations.
# Exécuté à la création du volume. Sur un volume plus ancien, à lancer une fois (idempotent) :
#   docker compose exec postgres bash /docker-entrypoint-initdb.d/20-roles.sh
set -euo pipefail

# Pendant l'initialisation, l'image fournit déjà PGPASSWORD.
export PGPASSWORD="${PGPASSWORD:-$(cat /run/secrets/postgres_superuser_password)}"

for service in gateway shipper alerts console; do
    export ROLE_PASSWORD_FILE="/run/secrets/sentinel_${service}_password"
    psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname postgres \
        --set=database="${SENTINEL_DATABASE_NAME:-sentinel}" --set=role="sentinel_$service" <<'SQL'
\set password `cat "$ROLE_PASSWORD_FILE"`
SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'role') AS missing \gset
\if :missing
    CREATE ROLE :"role" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
        NOBYPASSRLS PASSWORD :'password';
\endif
GRANT CONNECT ON DATABASE :"database" TO :"role";
SQL
done
