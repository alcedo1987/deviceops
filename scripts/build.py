#!/usr/bin/env python3
"""Build the default Full or a physically reduced Core using the offline pair-ci runner."""
from datetime import datetime
from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    args = sys.argv[1:]
    if not any(arg == "--run" or arg.startswith("--run=") for arg in args):
        args += ["--run", datetime.now().strftime("local-%Y%m%d-%H%M%S-%f")]
    sys.exit(subprocess.call([sys.executable, "-B", Path(__file__).with_name("pair-ci.py"), "build", *args]))
