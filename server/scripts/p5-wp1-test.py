#!/usr/bin/env python3
"""CLI compatibility for the historical P5 fixtures."""
from pathlib import Path
import runpy
import sys

scripts = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(scripts))
runpy.run_path(str(scripts / Path(__file__).name), run_name="__main__")
