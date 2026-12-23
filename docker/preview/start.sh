#!/bin/bash
# Only for the isolated PostgreSQL cluster in compose.yaml.
set -euo pipefail
umask 077

secret() {
  local file=$1
  if [[ ! -s "$file" ]]; then
    od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > "$file.new"
    printf '\n' >> "$file.new"
    chown postgres:postgres "$file.new"
    mv "$file.new" "$file"
  fi
}

application_dsn() {
  export DATABASE_URL="postgres://deviceops_app:$(cat /state/app-password)@db:5432/deviceops?sslmode=disable"
}

case "$1" in
  postgres)
    chown postgres:postgres /bootstrap
    chmod 0700 /bootstrap
    secret /bootstrap/db-password
    # PostgreSQL 18 creates a parent directory before dropping root privileges.
    umask 022
    exec /usr/local/bin/docker-entrypoint.sh postgres
    ;;
  init)
    chown postgres:postgres /state
    chmod 0700 /state
    install -d -m 0700 -o postgres -g postgres /state/files
    secret /state/app-password
    secret /bootstrap/admin-password
    # Never pass secrets as command-line arguments or Compose configuration.
    (
      export PGHOST=db PGUSER=postgres PGDATABASE=deviceops PGSSLMODE=disable
      export PGPASSWORD="$(cat /bootstrap/db-password)"
      export DEVICEOPS_MIGRATION_DSN="postgres://postgres:$PGPASSWORD@db:5432/deviceops?sslmode=disable"
      gosu postgres /out/device-ctl db migrate
      export APP_PASSWORD="$(cat /state/app-password)"
      psql -X -w -q -v ON_ERROR_STOP=1 <<'SQL'
\getenv pw APP_PASSWORD
ALTER ROLE deviceops_app LOGIN PASSWORD :'pw';
ALTER ROLE deviceops_app IN DATABASE deviceops SET search_path TO pg_catalog,public,fleet,jarvis;
REVOKE CONNECT ON DATABASE deviceops FROM PUBLIC;
GRANT CONNECT ON DATABASE deviceops TO deviceops_app;
SQL
    )
    application_dsn
    gosu postgres /out/device-ctl db verify
    export ADMIN_BOOTSTRAP_PASSWORD="$(cat /bootstrap/admin-password)"
    exec gosu postgres /out/device-ctl db seed
    ;;
  serve)
    application_dsn
    exec /usr/local/bin/device-ctl serve --metrics-loopback --base-url "http://127.0.0.1:$DEVICEOPS_PORT"
    ;;
  health)
    exec 3<>/dev/tcp/127.0.0.1/8080
    printf 'GET /login HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n' >&3
    grep -q 'login-username' <&3
    ;;
  *)
    exit 2
    ;;
esac
