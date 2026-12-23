#!/usr/bin/env python3
"""Only the enclosing Monorepo is a valid generation target."""
from pathlib import Path
import subprocess
import sys

entry = Path(__file__).resolve().parents[2] / "scripts/proto.py"
if sys.argv[1:] not in (["--generate"], ["--check-only"]):
    sys.exit("REFUSED: use scripts/proto.py with the local Monorepo")
action = "verify" if sys.argv[1] == "--check-only" else "generate"
sys.exit(subprocess.call([sys.executable, "-B", str(entry), action, "protected"]))
