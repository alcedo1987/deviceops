#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

python3 - "$repo_root" <<'PY'
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])


def fail(message: str) -> None:
    print(f"observability-source-guard: FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def read(relative: str) -> str:
    target = root / relative
    if not target.is_file():
        fail(f"missing required source: {relative}")
    return target.read_text(encoding="utf-8")


def function_body(source: str, signature: str, label: str) -> str:
    start = source.find(signature)
    if start < 0:
        fail(f"missing {label}")
    brace = source.find("{", start)
    if brace < 0:
        fail(f"missing body for {label}")
    depth = 0
    for index in range(brace, len(source)):
        char = source[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[brace:index + 1]
    fail(f"unterminated body for {label}")


device_client = read("src/client/device_client.cc")
observability = read("src/observability/observability.cc")
observability_header = read("src/observability/observability.h")
platform = read("src/observability/platform_observability.cc")

heartbeat = function_body(
    device_client, "void DeviceClient::heartbeat_loop()", "DeviceClient::heartbeat_loop")
status = function_body(
    device_client, "void DeviceClient::status_report_loop()", "DeviceClient::status_report_loop")
serializer = function_body(
    observability, "void populate_status(", "observability::populate_status")

# DeviceClient must delegate both wire construction paths to the shared serializer.
if "observability::populate_heartbeat(*snapshot, &req);" not in heartbeat:
    fail("heartbeat no longer uses the shared observability serializer")
if "observability::populate_status(" not in status:
    fail("status report no longer uses the shared observability serializer")
for direct in ("mutable_metrics(", "mutable_network_info(", "set_firmware_version("):
    if direct in heartbeat or direct in status:
        fail(f"DeviceClient observability entry contains direct {direct} construction")

# P2P counters may only be attached to a fresh report with sampled telemetry.
metrics_calls = []
for relative in (
    "src/client/device_client.cc",
    "src/observability/observability.cc",
    "src/observability/platform_observability.cc",
):
    source = read(relative)
    if "mutable_metrics(" in source:
        metrics_calls.append(relative)
if metrics_calls != ["src/observability/observability.cc"]:
    fail(f"mutable_metrics bypass outside shared serializer: {metrics_calls}")
telemetry_gate = (
    "if (snapshot.telemetry_availability == Availability::kAvailable ||\n"
    "        snapshot.telemetry_availability == Availability::kPartial)"
)
telemetry = function_body(serializer, telemetry_gate, "sampled telemetry gate")
for required in (
    "auto* metrics = out->mutable_metrics();",
    "auto* presence = metrics->mutable_telemetry_presence();",
    "metrics->set_p2p_upload_bytes(p2p_upload_bytes);",
    "metrics->set_p2p_upload_bytes_cellular(p2p_upload_bytes_cellular);",
):
    if required not in telemetry:
        fail(f"sampled telemetry/P2P serializer invariant missing: {required}")
for metric in ("cpu_percent", "memory_percent", "disk_percent",
               "network_rx_bytes", "network_tx_bytes", "uptime_seconds"):
    value = "system_disk_percent" if metric == "disk_percent" else metric
    collected = function_body(telemetry, f"if (snapshot.values.{value}.has_value())",
                              f"{metric} availability gate")
    if f"metrics->set_{metric}(*snapshot.values.{value});" not in collected or \
            f"presence->set_{metric}(true);" not in collected:
        fail(f"sampled value and wire presence must be written together for {metric}")

# Strict non-Windows network requires core readiness and explicit presence for both bools.
strict_at = serializer.find("const bool strict_network_ready")
send_at = serializer.find("const bool send_network")
if strict_at < 0 or send_at < 0 or strict_at >= send_at:
    fail("strict network readiness expression is missing or malformed")
strict_expression = serializer[strict_at:send_at]
for required in (
    "snapshot.network_availability == Availability::kAvailable",
    "snapshot.values.net_type != terminal_agent::v1::NET_UNKNOWN",
    "snapshot.values.is_metered.has_value()",
    "snapshot.values.is_roaming.has_value()",
):
    if required not in strict_expression:
        fail(f"strict network readiness missing: {required}")
for required in (
    "network_profile == NetworkSerializationProfile::kStrict",
    "? strict_network_ready",
    ": snapshot.network_availability != Availability::kUnavailable",
    "if (send_network)",
    "auto* network = out->mutable_network_info();",
):
    if required not in serializer:
        fail(f"strict network whole-message gate missing: {required}")

# Windows retains its explicitly named legacy serializer path and platform mapping.
if "kWindowsLegacy" not in observability_header:
    fail("Windows legacy network profile was removed")
windows_branch = function_body(
    platform, "PlatformObservability make_platform_observability(",
    "make_platform_observability")
if "Platform::kWindows" not in windows_branch or \
        "NetworkSerializationProfile::kWindowsLegacy" not in windows_branch:
    fail("Windows platform no longer selects the legacy network serializer")

# Reject the historical simulated firmware and constant-zero metric construction pattern.
production_sources = [
    path for path in (root / "src").rglob("*")
    if path.suffix in {".cc", ".h", ".mm"} and "test" not in path.name
]
production_sources.extend((root / "android/app/src/main/java").rglob("*.kt"))
for source_path in production_sources:
    text = source_path.read_text(encoding="utf-8", errors="replace")
    if re.search(r"(?:set_?firmware_version|firmware_version\s*=)\s*\(?\s*[\"']v1\.0\.0[\"']", text):
        fail(f"simulated firmware v1.0.0 found in {source_path.relative_to(root)}")

zero_setters = (
    "set_cpu_percent", "set_memory_percent", "set_disk_percent",
    "set_network_rx_bytes", "set_network_tx_bytes", "set_uptime_seconds",
)
if all(re.search(rf"{name}\s*\(\s*(?:0|0\.0[fF]?)\s*\)", device_client)
       for name in zero_setters):
    fail("DeviceClient constructs all six telemetry fields from constants")

print("observability-source-guard: PASS")
PY
