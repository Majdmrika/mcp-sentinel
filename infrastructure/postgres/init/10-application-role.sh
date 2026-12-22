#!/bin/bash
# Exécuté une seule fois, à la création du volume.
# L'application n'utilise jamais le superutilisateur : elle reçoit un rôle propriétaire de sa seule base.
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
    --set=database="${SENTINEL_DATABASE_NAME:-sentinel}" <<'SQL'
\set password `cat /run/secrets/sentinel_database_password`
CREATE ROLE sentinel LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
    PASSWORD :'password';
CREATE DATABASE :"database" OWNER sentinel;
REVOKE ALL ON DATABASE :"database" FROM PUBLIC;
SQL
