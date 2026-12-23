# Use the standard DevLab macOS launcher with a fresh, profile-specific identity.
provision_lab_agent() {
  local installer session
  session="$(devlab_dashboard_login_token)"
  seed_group() {
    local http
    http="$(devlab_dashboard_bearer_curl "/api/v1/ops/grouping/$1" "$session" -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data-binary "$2")"
    [[ "$http" == 200 || "$http" == 201 || "$http" == 409 ]] || die "seed group $1 returned $http"
  }
  seed_group label-keys '{"key":"region","kind":"dimension","controlled":false,"description":"Test region"}'
  seed_group label-keys/region/values '{"value":"华东"}'
  seed_group projects '{"id":"mono","display_name":"Monorepo","dimensions":["region"]}'
  installer="$(ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY="$DEVLAB_KEY_ENC_HEX" \
    bin/device-ctl enroll-key create --id "$DEVLAB_INSTALLER_KEY_ID" --label-key region \
      --label-value 华东 --require-approval --ttl 1h --actor devlab | awk '/^installer_key: /{print $2}')"
  [[ "$installer" =~ ^[a-zA-Z0-9_+/=-]+$ ]] || die "installer key creation failed"
  printf 'DEVLAB_INSTALLER_KEY=%q\n' "$installer" >>state/credentials.env
  export DEVLAB_MACOS_DEVICE_ID="mac-$(gen_hex 8)"
}
start_lab_agent() {
  source "$DEVLAB_DIR/lib/desktop_wave2.sh"
  devlab_wave2_desktop_reboot_guard | /bin/bash || die "pending host operation"
  if [[ "${DEVICEOPS_STRICT_DOWNLOAD:-}" == 1 ]]; then
    mkdir -p "$LAB_ROOT/run/macos/downloads"
    chmod 0700 "$LAB_ROOT/run/macos/downloads"
  fi
  export DEVICEOPS_LAB_STRICT_COMMAND_STREAM=1 DEVICE_AGENT_ENROLLMENT_RETRY_MAX=12
  [[ -n "$DEVLAB_MACOS_DEVICE_ID" ]] || die "require a provisioned test identity"
  (unset DATABASE_URL; devlab_macos_start 0 "$DEVLAB_MACOS_DEVICE_ID") >logs/launcher.log 2>&1
  echo "PASS DevLab started isolated macOS test process"
}
