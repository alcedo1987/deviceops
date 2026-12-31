#!/usr/bin/env bash
# Build Ubuntu 24.04 x86_64 Debian packages for alcedo DeviceOps device-agent (with libtorrent P2P).
#
# Variants:
#   headless -> deviceops-agent_<version>_ubuntu24.04_amd64.deb
#               No desktop/GUI dependencies; suitable for Ubuntu Server & Desktop.
#   desktop  -> deviceops-agent-desktop_<version>_ubuntu24.04_amd64.deb
#               Includes GNOME Wayland + X11 remote assistance, NetworkManager observability,
#               and systemd-logind Mole telemetry via dynamic Ubuntu 24.04 shared libraries.
#   all      -> builds both packages.
#
# Usage:
#   bash scripts/release/build-linux-deb.sh --version 0.1.0-preview --variant all --out-dir dist/linux

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

VERSION=""
VARIANT="all"
OUT_DIR="$REPO_ROOT/dist/linux"
RUN_TESTS=1
WORK_ROOT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)   shift; VERSION="${1:?missing value for --version}" ;;
    --variant)   shift; VARIANT="${1:?missing value for --variant}" ;;
    --out-dir)   shift; OUT_DIR="${1:?missing value for --out-dir}" ;;
    --work-root) shift; WORK_ROOT="${1:?missing value for --work-root}" ;;
    --skip-tests) RUN_TESTS=0 ;;
    -h|--help)
      sed -n '2,15p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "ERROR: --version must be SemVer without a leading v; got '$VERSION'" >&2
  exit 2
fi

case "$VARIANT" in
  headless|desktop|all) ;;
  *) echo "ERROR: --variant must be headless, desktop, or all; got '$VARIANT'" >&2; exit 2 ;;
esac

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: build-linux-deb.sh must run on Ubuntu 24.04 Linux" >&2
  exit 1
fi

ARCH="$(dpkg --print-architecture)"
if [[ "$ARCH" != "amd64" ]]; then
  echo "ERROR: expected dpkg architecture amd64, got '$ARCH'" >&2
  exit 1
fi

for tool in cmake protoc grpc_cpp_plugin pkg-config dpkg-deb dpkg-shlibdeps strip readelf ldd sha256sum; do
  command -v "$tool" >/dev/null || { echo "ERROR: required tool not found: $tool" >&2; exit 1; }
done

CMAKE_GENERATOR="Unix Makefiles"
if command -v ninja >/dev/null; then
  CMAKE_GENERATOR="Ninja"
elif ! command -v make >/dev/null; then
  echo "ERROR: neither ninja nor make found" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

CLEANUP_WORK=0
if [[ -z "$WORK_ROOT" ]]; then
  WORK_ROOT="$(mktemp -d /tmp/deviceops-linux-deb.XXXXXX)"
  CLEANUP_WORK=1
else
  mkdir -p "$WORK_ROOT"
fi
trap 'if [[ "$CLEANUP_WORK" == "1" ]]; then rm -rf "$WORK_ROOT"; fi' EXIT

# Convert SemVer prerelease hyphen (e.g. 0.1.0-preview) to Debian tilde (0.1.0~preview)
# so stable 0.1.0 cleanly supersedes prerelease packages in dpkg/apt.
if [[ "$VERSION" == *-* ]]; then
  DEB_VERSION="${VERSION%%-*}~${VERSION#*-}"
else
  DEB_VERSION="$VERSION"
fi

GEN_DIR="$WORK_ROOT/gen-desktop"
mkdir -p "$GEN_DIR"
GRPC_PLUGIN="$(command -v grpc_cpp_plugin)"

echo "==> Generating protobuf/gRPC C++ stubs with system protoc ($(protoc --version))"
protoc --proto_path="$REPO_ROOT/proto" \
  --cpp_out="$GEN_DIR" \
  --grpc_out="$GEN_DIR" \
  --plugin="protoc-gen-grpc=$GRPC_PLUGIN" \
  "$REPO_ROOT/proto/terminal_agent/v1/device.proto" \
  "$REPO_ROOT/proto/terminal_agent/v1/service.proto"

write_common_package_files() {
  local pkg_name="$1"
  local pkg_root="$2"
  local bin_path="$3"

  install -d -m 0755 \
    "$pkg_root/DEBIAN" \
    "$pkg_root/usr/bin" \
    "$pkg_root/etc/device-agent" \
    "$pkg_root/lib/systemd/system" \
    "$pkg_root/usr/share/doc/$pkg_name"

  install -m 0755 "$bin_path" "$pkg_root/usr/bin/device-agent"
  strip --strip-unneeded "$pkg_root/usr/bin/device-agent"

  cat > "$pkg_root/etc/device-agent/config.example.json" <<'JSON'
{
  "device_id": "LINUX-001",
  "token": "replace-with-device-token",
  "server_host": "127.0.0.1",
  "server_port": 9090,
  "use_tls": false,
  "heartbeat_interval": 30,
  "heartbeat_timeout": 5,
  "status_interval": 300,
  "reconnect_base": 1,
  "reconnect_max": 60,
  "log_level": "info",
  "log_file": "/var/log/device-agent/agent.log"
}
JSON
  chmod 0644 "$pkg_root/etc/device-agent/config.example.json"

  cat > "$pkg_root/lib/systemd/system/deviceops-agent.service" <<'UNIT'
[Unit]
Description=alcedo DeviceOps Terminal Agent
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/device-agent/config.json

[Service]
Type=simple
ExecStart=/usr/bin/device-agent -c /etc/device-agent/config.json
Restart=on-failure
RestartSec=5
LogsDirectory=device-agent
StateDirectory=device-agent
Environment=DEVICE_AGENT_DOWNLOAD_DIR=/var/lib/device-agent/downloads

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 "$pkg_root/lib/systemd/system/deviceops-agent.service"

  install -m 0644 "$REPO_ROOT/LICENSE" "$pkg_root/usr/share/doc/$pkg_name/LICENSE"
  install -m 0644 "$REPO_ROOT/NOTICE" "$pkg_root/usr/share/doc/$pkg_name/NOTICE"
  install -m 0644 "$REPO_ROOT/THIRD_PARTY_NOTICES.md" "$pkg_root/usr/share/doc/$pkg_name/THIRD_PARTY_NOTICES.md"

  cat > "$pkg_root/usr/share/doc/$pkg_name/copyright" <<'COPY'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: alcedo DeviceOps
Source: https://github.com/alcedo1987/deviceops

Files: *
Copyright: 2026 alcedo1987
           2026 Terminal Agent Contributors
License: Apache-2.0
 Licensed under the Apache License, Version 2.0 (the "License");
 you may not use this file except in compliance with the License.
 You may obtain a copy of the License at
 .
     https://www.apache.org/licenses/LICENSE-2.0
 .
 On Debian and Ubuntu systems, the full text of the Apache License 2.0
 is also available in /usr/share/common-licenses/Apache-2.0 and in
 LICENSE in this directory.
 .
 This package dynamically links Ubuntu 24.04 system libraries (including
 libtorrent-rasterbar, gRPC, Protobuf, OpenSSL, libcurl, and on the desktop
 package GTK 4, PipeWire, libei, XCB, and libsystemd). See each Ubuntu
 dependency package's /usr/share/doc/<package>/copyright and
 THIRD_PARTY_NOTICES.md for third-party license notices.
COPY
  chmod 0644 "$pkg_root/usr/share/doc/$pkg_name/copyright"
}

build_variant() {
  local variant="$1"
  local pkg_name conflict_pkg provides_line recommends_line summary_line long_desc
  local nm_flag logind_flag x11_flag wayland_flag

  if [[ "$variant" == "headless" ]]; then
    pkg_name="deviceops-agent"
    conflict_pkg="deviceops-agent-desktop"
    provides_line=""
    recommends_line=""
    summary_line="alcedo DeviceOps Linux device agent (headless, with P2P)"
    long_desc=" Cross-platform terminal agent for alcedo DeviceOps with libtorrent P2P
 release download support and HTTPS terminal file transport.
 .
 This headless package avoids desktop GUI dependencies and is suitable for
 Ubuntu 24.04 Server and headless terminals."
    nm_flag="OFF"
    logind_flag="OFF"
    x11_flag="OFF"
    wayland_flag="OFF"
  else
    pkg_name="deviceops-agent-desktop"
    conflict_pkg="deviceops-agent"
    provides_line="Provides: deviceops-agent"
    recommends_line="Recommends: xdg-desktop-portal-gnome"
    summary_line="alcedo DeviceOps Linux device agent (Ubuntu Desktop with Wayland/X11 & P2P)"
    long_desc=" Cross-platform terminal agent for alcedo DeviceOps with libtorrent P2P
 release download support, read-only NetworkManager and systemd-logind
 observability, and attended GNOME Wayland / X11 remote assistance."
    nm_flag="ON"
    logind_flag="ON"
    x11_flag="ON"
    wayland_flag="ON"
  fi

  local build_dir="$WORK_ROOT/build-$variant"
  local stage_work="$WORK_ROOT/stage-$variant"
  local pkg_root="$stage_work/pkg"
  rm -rf "$build_dir" "$stage_work"
  mkdir -p "$build_dir" "$pkg_root"

  echo ""
  echo "============================================================"
  echo "  Building Linux $variant package ($pkg_name $VERSION)"
  echo "============================================================"

  cmake -S "$REPO_ROOT/device-agent" -B "$build_dir" -G "$CMAKE_GENERATOR" \
    -DCMAKE_BUILD_TYPE=Release \
    -DDEVICE_AGENT_RELEASE_BUILD=ON \
    -DDEVICE_AGENT_VERSION="$VERSION" \
    -DDEVICE_AGENT_TERMINAL_FILE_DESKTOP_HTTPS=ON \
    -DDEVICE_AGENT_WITH_NETWORKMANAGER="$nm_flag" \
    -DDEVICE_AGENT_LINUX_MOLE_LOGIND="$logind_flag" \
    -DDEVICE_AGENT_LINUX_X11_REMOTE_ASSISTANCE="$x11_flag" \
    -DDEVICE_AGENT_LINUX_WAYLAND_REMOTE_ASSISTANCE="$wayland_flag" \
    -DDEVICE_AGENT_DESKTOP_GENERATED_DIR="$GEN_DIR" \
    -DBUILD_EXAMPLES=OFF \
    -DBUILD_P2P_DOCKER_TOOLS=ON \
    -DBUILD_TESTING=ON

  local targets=(
    device-agent
    terminal_file_policy_test
    terminal_file_archive_test
    terminal_file_upload_test
    terminal_file_root_test
    runtime_parameters_test
    terminal_config_executor_test
    terminal_config_root_test
    p2p_download_manager_test
    p2p_seeding_owner_test
    p2p_upload_counters_test
    capability_manifest_test
    network_info_test
    linux_observability_test
    linux_networkmanager_test
    command_handler_download_test
    installer_classifier_test
    rfb_protocol_test
    mole_telemetry_test
  )
  if [[ "$variant" == "desktop" ]]; then
    if command -v xvfb-run >/dev/null && command -v xauth >/dev/null; then
      targets+=(linux_x11_desktop_test)
    fi
  fi

  cmake --build "$build_dir" --target "${targets[@]}" -j "$(nproc)"

  # Verify binary version output
  local actual_version
  actual_version="$("$build_dir/bin/device-agent" --version)"
  if [[ "$actual_version" != "device-agent $VERSION" ]]; then
    echo "ERROR: version mismatch: expected 'device-agent $VERSION', got '$actual_version'" >&2
    exit 1
  fi
  echo "==> Version check OK: $actual_version"

  # Mechanical Gate 0 check: inspect real compiler dependency graph (ninja -t deps / .d files)
  if [[ "$CMAKE_GENERATOR" == "Ninja" ]]; then
    local deps_dump="$WORK_ROOT/deps-$variant.txt"
    ninja -C "$build_dir" -t deps > "$deps_dump"
    grep -q "libtorrent" "$deps_dump" || { echo "ERROR: ninja deps did not record libtorrent headers" >&2; exit 1; }
    if grep -q "aux_/route\.h" "$deps_dump"; then
      echo "ERROR: unexpected inclusion of aux_/route.h in Linux build" >&2
      exit 1
    fi
  elif grep -rn "aux_/route\.h" "$build_dir" --include='*.d' 2>/dev/null; then
    echo "ERROR: unexpected inclusion of aux_/route.h in Linux build" >&2
    exit 1
  fi
  echo "==> Gate 0 include check OK: zero references to aux_/route.h in compiler deps"

  # Verify dynamic dependencies resolve cleanly
  local ldd_out
  ldd_out="$(ldd "$build_dir/bin/device-agent")"
  echo "$ldd_out" | grep -E "libtorrent|libgrpc|libprotobuf|libcurl|libssl|libgtk|libpipewire|libei|libsystemd" || true
  if echo "$ldd_out" | grep -q "not found"; then
    echo "ERROR: unresolved shared libraries:" >&2
    echo "$ldd_out" >&2
    exit 1
  fi
  echo "$ldd_out" | grep -q "libtorrent-rasterbar" || { echo "ERROR: binary does not link libtorrent-rasterbar" >&2; exit 1; }
  if [[ "$variant" == "headless" ]]; then
    if echo "$ldd_out" | grep -Eq "libgtk-4|libpipewire|libei|libxcb"; then
      echo "ERROR: headless binary unexpectedly links desktop GUI libraries" >&2
      exit 1
    fi
  else
    readelf --dyn-syms --wide "$build_dir/bin/device-agent" > "$build_dir/device-agent.dynsym"
    for sym in sd_seat_get_active sd_bus_get_property_trivial; do
      grep -Eq "UND[[:space:]]+${sym}(@|[[:space:]]|$)" "$build_dir/device-agent.dynsym" || {
        echo "ERROR: desktop binary missing systemd symbol $sym" >&2
        exit 1
      }
    done
    for lib in libgtk-4 libpipewire libei libxcb; do
      echo "$ldd_out" | grep -q "$lib" || { echo "ERROR: desktop binary missing $lib" >&2; exit 1; }
    done
  fi

  if [[ "$RUN_TESTS" == "1" ]]; then
    echo "==> Running Linux CTest suite ($variant)"
    ctest --test-dir "$build_dir" \
      -R "^(terminal_file_|runtime_parameters_test$|terminal_config_(executor|root)_test$|capability_manifest_test$|network_info_test$|linux_observability_test$|linux_networkmanager_test$|command_handler_download_test$|mole_telemetry_test$|linux_x11_desktop_)" \
      --output-on-failure
    "$build_dir/bin/p2p_download_manager_test"
    "$build_dir/bin/p2p_seeding_owner_test"
    "$build_dir/bin/p2p_upload_counters_test"
    "$build_dir/bin/installer_classifier_test"
    "$build_dir/bin/rfb_protocol_test"
  fi

  write_common_package_files "$pkg_name" "$pkg_root" "$build_dir/bin/device-agent"

  # Compute exact Ubuntu 24.04 runtime Depends via dpkg-shlibdeps
  mkdir -p "$stage_work/debian"
  cat > "$stage_work/debian/control" <<EOF
Source: deviceops
Maintainer: alcedo1987 <qqfxzq@gmail.com>

Package: $pkg_name
Architecture: $ARCH
EOF
  local shlibs_dep
  shlibs_dep="$(cd "$stage_work" && dpkg-shlibdeps -O "$pkg_root/usr/bin/device-agent" | sed -n 's/^shlibs:Depends=//p')"
  if [[ -z "$shlibs_dep" ]]; then
    echo "ERROR: dpkg-shlibdeps produced empty Depends" >&2
    exit 1
  fi
  echo "==> Computed Depends ($pkg_name): $shlibs_dep"

  local installed_kb
  installed_kb="$(du -sk "$pkg_root" | awk '{print $1}')"

  {
    echo "Package: $pkg_name"
    echo "Version: $DEB_VERSION"
    echo "Section: admin"
    echo "Priority: optional"
    echo "Architecture: $ARCH"
    echo "Installed-Size: $installed_kb"
    echo "Maintainer: alcedo1987 <qqfxzq@gmail.com>"
    echo "Homepage: https://github.com/alcedo1987/deviceops"
    echo "Depends: $shlibs_dep"
    [[ -n "$recommends_line" ]] && echo "$recommends_line"
    [[ -n "$provides_line" ]] && echo "$provides_line"
    echo "Conflicts: $conflict_pkg"
    echo "Replaces: $conflict_pkg"
    echo "Description: $summary_line"
    printf '%s\n' "$long_desc"
  } > "$pkg_root/DEBIAN/control"
  chmod 0644 "$pkg_root/DEBIAN/control"

  local out_deb="$OUT_DIR/${pkg_name}_${VERSION}_ubuntu24.04_${ARCH}.deb"
  dpkg-deb --root-owner-group --build "$pkg_root" "$out_deb"
  dpkg-deb --info "$out_deb"
  dpkg-deb --contents "$out_deb"

  (cd "$OUT_DIR" && sha256sum "$(basename "$out_deb")" > "$(basename "$out_deb").sha256")
  cat "$out_deb.sha256"
}

if [[ "$VARIANT" == "all" || "$VARIANT" == "headless" ]]; then
  build_variant headless
fi
if [[ "$VARIANT" == "all" || "$VARIANT" == "desktop" ]]; then
  build_variant desktop
fi

echo "==> Linux Debian package build complete -> $OUT_DIR"
