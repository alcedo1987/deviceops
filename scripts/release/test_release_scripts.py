"""Unit tests for deterministic release helper scripts."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parent


def load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ReleaseScriptsTest(unittest.TestCase):
    def test_guac_extension_jar_is_deterministic_and_complete(self):
        mod = load_module("build_guac_extension", "build-guac-extension.py")
        with tempfile.TemporaryDirectory() as tmp:
            out1 = Path(tmp) / "first/deviceops-android-nav.jar"
            out2 = Path(tmp) / "second/deviceops-android-nav.jar"
            d1 = mod.build_extension_jar(out1)
            d2 = mod.build_extension_jar(out2)
            self.assertEqual(d1, d2)
            self.assertEqual(out1.read_bytes(), out2.read_bytes())

            sha_line = (out1.parent / "deviceops-android-nav.jar.sha256").read_text(encoding="ascii").strip()
            self.assertEqual(sha_line, f"{d1}  deviceops-android-nav.jar")

            with zipfile.ZipFile(out1, "r") as zf:
                names = set(zf.namelist())
                self.assertEqual(
                    names,
                    {
                        "META-INF/LICENSE",
                        "META-INF/NOTICE",
                        "android-nav.css",
                        "android-nav.js",
                        "console-return.css",
                        "console-return.js",
                        "guac-manifest.json",
                    },
                )
                manifest = json.loads(zf.read("guac-manifest.json").decode("utf-8"))
                self.assertEqual(manifest["namespace"], "deviceops-android-nav")
                self.assertIn("Apache License", zf.read("META-INF/LICENSE").decode("utf-8"))
                self.assertIn("alcedo DeviceOps", zf.read("META-INF/NOTICE").decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
