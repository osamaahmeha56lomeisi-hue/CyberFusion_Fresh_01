#!/usr/bin/env bash
set -Eeuo pipefail

: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${DB_MIGRATOR_PASSWORD:?DB_MIGRATOR_PASSWORD is required}"
: "${DB_APP_PASSWORD:?DB_APP_PASSWORD is required}"
: "${DB_WORKER_PASSWORD:?DB_WORKER_PASSWORD is required}"

# This script is executed only during first initialization of an empty data volume.
# Passwords are passed through psql variables and SQL-literal quoting, not interpolated
# into shell-generated SQL.
psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=db_migrator_password="$DB_MIGRATOR_PASSWORD" \
  --set=db_app_password="$DB_APP_PASSWORD" \
  --set=db_worker_password="$DB_WORKER_PASSWORD" \
  --set=db_name="$POSTGRES_DB" <<'SQL'
CREATE ROLE cf_migrator
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  PASSWORD :'db_migrator_password';

CREATE ROLE cf_app
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  PASSWORD :'db_app_password';

CREATE ROLE cf_worker
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  PASSWORD :'db_worker_password';

GRANT CONNECT ON DATABASE :"db_name" TO cf_migrator, cf_app, cf_worker;
ALTER SCHEMA public OWNER TO cf_migrator;
GRANT USAGE ON SCHEMA public TO cf_app;

-- Default privileges are scoped to objects created by cf_migrator in public.
ALTER DEFAULT PRIVILEGES FOR ROLE cf_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE ON TABLES TO cf_app;
ALTER DEFAULT PRIVILEGES FOR ROLE cf_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO cf_app;
SQL
