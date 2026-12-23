# Loaded by monorepo.sh only, inside a disposable DevLab profile.
migrate_lab() {
  local migration app before after count
  migration="$(devlab_backend_pg_dsn migrate)"
  app="postgres://deviceops_app:$DEVLAB_APP_PASSWORD@127.0.0.1:$DEVLAB_PG_PORT/deviceops?sslmode=disable"
  DEVICEOPS_MIGRATION_DSN="$migration" bin/device-ctl db migrate
  before="$(admin_sql -c 'SELECT version,name,checksum,applied_at FROM public.deviceops_schema_migrations ORDER BY version')"
  count="$(admin_sql -c 'SELECT count(*) FROM public.deviceops_schema_migrations')"
  [[ "$count" -gt 0 ]]
  DEVICEOPS_MIGRATION_DSN="$migration" bin/device-ctl db migrate
  after="$(admin_sql -c 'SELECT version,name,checksum,applied_at FROM public.deviceops_schema_migrations ORDER BY version')"
  [[ "$before" == "$after" ]]
  echo "PASS migrations repeated without ledger drift rows=$count"
  PGOPTIONS='-c log_statement=none -c log_min_error_statement=panic' APP_PW="$DEVLAB_APP_PASSWORD" admin_sql <<'SQL'
\getenv pw APP_PW
ALTER ROLE deviceops_app LOGIN PASSWORD :'pw';
ALTER ROLE deviceops_app IN DATABASE deviceops SET search_path TO pg_catalog,public,fleet,jarvis;
REVOKE CONNECT ON DATABASE deviceops FROM PUBLIC;
GRANT CONNECT ON DATABASE deviceops TO deviceops_app;
SQL
  export DATABASE_URL="$app"
  bin/device-ctl db verify
  [[ "$(admin_sql -c "SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR has_table_privilege(rolname,'public.deviceops_schema_migrations','UPDATE') OR has_schema_privilege(rolname,'public','CREATE')) AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid) FROM pg_roles r WHERE rolname='deviceops_app'")" == t ]]
  if PGPASSWORD="$DEVLAB_APP_PASSWORD" "$pg_bin/psql" -X -w -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$DEVLAB_PG_PORT" -U deviceops_app -d deviceops \
      -c "UPDATE public.deviceops_schema_migrations SET checksum=checksum WHERE false" >logs/denied 2>&1; then
    die "application role could update schema history"
  fi
  grep -q 'permission denied' logs/denied || die "application permission check inconclusive"
  ADMIN_BOOTSTRAP_PASSWORD="$DEVLAB_ADMIN_PASSWORD" bin/device-ctl db seed
  [[ "$(admin_sql -c "SELECT count(*) FROM iam.users WHERE role='admin'")" == 1 ]]
  echo "PASS verify, role privileges, admin seed"
}
start_lab_service() {
  (
    export ADMIN_BOOTSTRAP_PASSWORD="$DEVLAB_ADMIN_PASSWORD" DEVICEOPS_LAB_ENROLLMENT_AUTH=1
    export ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY="$DEVLAB_KEY_ENC_HEX"
    export FILE_STORAGE_DIR="$LAB_ROOT/bin/file-storage" DEVICEOPS_DASHBOARD_SPA=1
    export TERMINAL_FILE_PULL_STORAGE_DIR="$LAB_ROOT/bin/terminal-file-storage"
    export CAPABILITY_ENFORCEMENT=enforce CAPABILITY_MAX_AGE_SECONDS=120
    exec "$LAB_ROOT/bin/device-ctl" serve --grpc-port "$DEVLAB_GRPC_PORT" \
      --http-port "$DEVLAB_HTTP_PORT" --metrics-port "$DEVLAB_METRICS_PORT" \
      --base-url "http://127.0.0.1:$DEVLAB_HTTP_PORT"
  ) >>logs/service.log 2>&1 &
  echo $! >state/pids/device-ctl.pid
  wait_for_port 127.0.0.1 "$DEVLAB_HTTP_PORT" 12 && wait_for_port 127.0.0.1 "$DEVLAB_GRPC_PORT" 8 ||
    { grep -Ei 'fatal|failed|error|失败|错误' logs/service.log |tail -2 |sed -E 's#(postgres[^ ]+|[a-zA-Z0-9_-]{28,})#[redacted]#g' >&2;return 1; }
  export DEVICEOPS_API_BASE_URL="http://127.0.0.1:$DEVLAB_HTTP_PORT"
  curl -qfsS --noproxy '*' --max-time 8 "$DEVICEOPS_API_BASE_URL/login" |grep -q 'login-username'
  local listeners
  listeners="$(/usr/sbin/lsof -nP -a -p "$(cat state/pids/device-ctl.pid)" -iTCP -sTCP:LISTEN -Fn |grep '^n')"
  echo "$listeners" |grep -qE '^n127\.0\.0\.1:' || return 1
  if echo "$listeners" |grep -qvE '^n127\.0\.0\.1:'; then die "unexpected listener"; fi
  echo "PASS device-ctl serve loopback only, embedded login"
}
stop_lab_service() {
  stop_pidfile "$LAB_ROOT/state/pids/device-ctl.pid"
}
