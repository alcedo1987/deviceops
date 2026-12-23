#!/bin/bash
# Foreground macOS profile adapter for the existing DeviceOps DevLab.
set -euo pipefail
umask 077
[[ $# == 5 ]] || { echo "usage: $0 core|full RUN COMMIT SHA256 PROBE" >&2; exit 2; }
: "${DEVLAB_CLI:?set DEVLAB_CLI to the local devlab entry point}"
case "$1" in core|full) ;; *) exit 2 ;; esac
mode=$1
probe=$5
here="$(cd "$(dirname "$0")" && pwd -P)"
repo="$(cd "$here/../.." && pwd -P)"
[[ "$probe" == /* && -f "$probe" && "$DEVLAB_CLI" == /* && -x "$DEVLAB_CLI" ]] || exit 2
unset PGHOST PGHOSTADDR PGSERVICE PGSERVICEFILE PGOPTIONS PGPORT PGUSER PGDATABASE PGPASSWORD
unset DATABASE_URL DEVICEOPS_MIGRATION_DSN DEVICE_TOKEN DEVLAB_INSTALLER_KEY
export BACKEND_REPO="$repo/server" CLIENT_REPO="$repo/device-agent"
export GIT_ALLOW_PROTOCOL='' GIT_NO_LAZY_FETCH=1 GIT_OPTIONAL_LOCKS=0
export npm_config_offline=true npm_config_update_notifier=false
export DEVLAB_PROFILE="mono-$mode-$(openssl rand -hex 5)"
export LAB_ROOT="/private/tmp/deviceops-devlab-$DEVLAB_PROFILE"
# Load the standard entry point without invoking its remote doctor or multi-host up.
source "$DEVLAB_CLI" help >/dev/null
source "$DEVLAB_DIR/lib/backend.sh"
source "$DEVLAB_DIR/lib/macos.sh"
pg_bin="$(find_pg_bin)"
[[ "$("$pg_bin/postgres" --version)" == *" 18.3" ]] || die "Requires PostgreSQL 18.3"
# The original hash has only 20 slots. Use disjoint ranges for concurrent profiles.
port_base=41000
if [[ "$mode" == full ]]; then port_base=43000; fi
port_base=$((port_base + (RANDOM % 400) * 5))
DEVLAB_PG_PORT=$port_base
DEVLAB_HTTP_PORT=$((port_base + 1))
DEVLAB_GRPC_PORT=$((port_base + 2))
DEVLAB_METRICS_PORT=$((port_base + 3))
init_ports
check_ports_free "$DEVLAB_PG_PORT" "$DEVLAB_HTTP_PORT" "$DEVLAB_GRPC_PORT" "$DEVLAB_METRICS_PORT" ||
  die "Ports busy"
[[ "$LAB_ROOT" == "/private/tmp/deviceops-devlab-$DEVLAB_PROFILE" ]] || exit 2
mkdir -m 700 "$LAB_ROOT"
readonly session_dir="$LAB_ROOT"
finish_lab() {
  local rc=$?
  trap - EXIT
  set +e
  [[ "$LAB_ROOT" == "$session_dir" && -O "$session_dir" && ! -L "$session_dir" ]] || exit 1
  local p
  for p in macos-agent device-ctl; do
    stop_pidfile "$session_dir/state/pids/$p.pid" || rc=1
  done
  if [[ -f "$session_dir/pgdata/postmaster.pid" ]]; then
    "$pg_bin/pg_ctl" -D "$session_dir/pgdata" -m fast -w stop >/dev/null || exit 1
  fi
  cd "$repo" || exit 1
  python3 -B -c 'import shutil,sys; shutil.rmtree(sys.argv[1])' "$session_dir" || exit 1
  echo "closed $DEVLAB_PROFILE"
  exit "$rc"
}
trap finish_lab EXIT
trap 'exit 130' INT TERM HUP
ensure_lab_dirs
export HOME="$LAB_ROOT/run/home" TMPDIR="$LAB_ROOT/run/tmp"
mkdir "$HOME" "$TMPDIR"
python3 -B "$here/stage.py" "$LAB_ROOT" "$mode" "$2" "$3" "$4"
cd "$LAB_ROOT"
{
  printf 'DEVLAB_PG_PASSWORD=%s\n' "$(gen_hex 24)"
  printf 'DEVLAB_APP_PASSWORD=%s\n' "$(gen_hex 24)"
  printf 'DEVLAB_ADMIN_PASSWORD=Aa2_%s\n' "$(gen_hex 16)"
  printf 'DEVLAB_VIEWER_PASSWORD=Aa2_%s\n' "$(gen_hex 16)"
  printf 'DEVLAB_KEY_ENC_HEX=%s\n' "$(gen_hex 32)"
  printf 'DEVLAB_INSTALLER_KEY_ID=ik_%s\n' "$(gen_hex 8)"
} >state/credentials.env
chmod 0600 state/credentials.env
load_lab_credentials
printf 'export DEVLAB_PROFILE=%q LAB_ROOT=%q\n' "$DEVLAB_PROFILE" "$LAB_ROOT" >state/env.sh
devlab_generate_certs 'DNS:localhost,IP:127.0.0.1'
openssl verify -CAfile certs/ca.crt certs/grpc-server.crt certs/upload-server.crt
devlab_pg_setup_and_start "$pg_bin" "$DEVLAB_PG_PASSWORD"
admin_sql() {
  PGPASSWORD="$DEVLAB_PG_PASSWORD" "$pg_bin/psql" -X -w -qAt -v ON_ERROR_STOP=1 \
    -h "$LAB_ROOT/pgrun" -p "$DEVLAB_PG_PORT" -U deviceops -d deviceops "$@"
}
[[ "$(admin_sql -c 'SHOW data_directory')" == "$LAB_ROOT/pgdata" ]] || die "wrong cluster"
[[ "$(admin_sql -c 'SHOW listen_addresses')" == 127.0.0.1 ]] || die "not loopback"
[[ "$(admin_sql -c "SELECT count(*) FROM pg_tables WHERE schemaname='public'")" == 0 ]] ||
  die "database must be empty"
echo "isolated cluster ready, empty database, credentials mode 0600"
source "$probe"
