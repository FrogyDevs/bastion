#!/bin/sh
# Runs once, when the PostgreSQL data volume is first initialised.
# Creates the login role the api and worker use. It is a member of the
# least-privilege group role `bastion_app` (grants are set by migration 0002),
# so it can't UPDATE or DELETE audit_log rows.
#
# On an existing volume, run it by hand:
#   docker compose -f deploy/docker-compose.yml exec db sh /docker-entrypoint-initdb.d/10-app-role.sh
set -eu
: "${APP_DB_PASSWORD:?APP_DB_PASSWORD must be set}"
: "${APP_DB_USER:=bastion_api}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_user="$APP_DB_USER" -v app_pw="$APP_DB_PASSWORD" <<'SQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bastion_app') THEN
    CREATE ROLE bastion_app NOLOGIN;
  END IF;
END
$$;
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L IN ROLE bastion_app', :'app_user', :'app_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user')
\gexec
SQL
