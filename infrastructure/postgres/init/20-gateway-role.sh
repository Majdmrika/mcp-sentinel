#!/bin/bash
# Rôle PostgreSQL de la passerelle. Ses droits sont accordés par la migration 0002.
# Exécuté à la création du volume. Sur un volume plus ancien, à lancer une fois (idempotent) :
#   docker compose exec postgres bash /docker-entrypoint-initdb.d/20-gateway-role.sh
set -euo pipefail

# Pendant l'initialisation, l'image fournit déjà PGPASSWORD.
export PGPASSWORD="${PGPASSWORD:-$(cat /run/secrets/postgres_superuser_password)}"

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname postgres \
    --set=database="${SENTINEL_DATABASE_NAME:-sentinel}" <<'SQL'
\set password `cat /run/secrets/sentinel_gateway_password`
SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sentinel_gateway') AS missing \gset
\if :missing
    CREATE ROLE sentinel_gateway LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
        NOBYPASSRLS PASSWORD :'password';
\endif
GRANT CONNECT ON DATABASE :"database" TO sentinel_gateway;
SQL
