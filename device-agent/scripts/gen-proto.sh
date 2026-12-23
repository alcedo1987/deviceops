#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
exec python3 -B "$root/scripts/proto.py" generate cpp "$@"
