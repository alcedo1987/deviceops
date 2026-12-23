"""Offline checks for profile separation and trusted source registration."""
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

import monorepo as mono
import profiles


class Profiles(unittest.TestCase):
    def test_binaries(self):
        self.assertEqual(mono.binaries(False, "core"), ("device-ctl", "device-agent"))
        self.assertIn("protected-host", mono.binaries(False, "full"))
        self.assertRaises(mono.Refused, mono.binaries, True, "core")
        self.assertRaises(mono.Refused, mono.binaries, False, "minimal")

    def test_android_default_and_cleartext_are_loopback_only(self):
        app = mono.ROOT / "device-agent/android/app"
        gradle = (app / "build.gradle").read_text()
        defaults = [line for line in gradle.splitlines() if '"DEFAULT_SERVER_URL"' in line]
        self.assertEqual(len(defaults), 1)
        self.assertEqual(json.loads(defaults[0].rsplit(",", 1)[1].strip()), '"http://127.0.0.1:8080"')

        main = app / "src/main"
        application = ET.parse(main / "AndroidManifest.xml").find("application")
        android = "{http://schemas.android.com/apk/res/android}"
        self.assertEqual(application.get(android + "networkSecurityConfig"), "@xml/network_security_config")
        config = ET.parse(main / "res/xml/network_security_config.xml")
        self.assertEqual(config.find("base-config").get("cleartextTrafficPermitted"), "false")
        groups = config.findall(".//domain-config")
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].get("cleartextTrafficPermitted"), "true")
        domains = groups[0].findall("domain")
        self.assertCountEqual([d.text for d in domains], ["127.0.0.1", "localhost"])
        self.assertTrue(all(d.get("includeSubdomains") == "false" for d in domains))

    def test_non_disposable_checkout(self):
        self.assertRaises(mono.Refused, profiles.prepare, mono.ROOT, {}, {})

    def test_unknown_and_incompatible(self):
        self.assertRaises(mono.Refused, profiles.select, mono.ROOT, {}, "partial")
        self.assertRaises(mono.Refused, profiles.select, mono.ROOT, {}, "core", None, True)

    def test_optional_is_explicit(self):
        cfg = mono.recipe(mono.ROOT)
        full, _ = profiles.select(mono.ROOT, cfg, "full")
        core, _ = profiles.select(mono.ROOT, cfg, "core")
        self.assertNotEqual(core["version"], full["version"])
        self.assertFalse(full["build"]["excluded"])
        self.assertIsNone(full["build"]["extension"])
        for name in ("labrecovery", "releasereview", "shadowoncall", "scopedcases", "protectedhost", "tasks"):
            self.assertIn("server/internal/" + name, core["build"]["excluded"])

    def test_extension_identity(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            manifest = dict(id="x-test", permission="x-test.read", dependencies=["unified", "device.read"],
                            label="Example", experimental=True)
            file = root / "manifest.json"
            file.write_text(json.dumps(manifest))
            with self.assertRaises((OSError, mono.Refused)):
                profiles.extension(root)
            for path in ("web/Report.jsx", "server/report.go"):
                (root / path).parent.mkdir()
                (root / path).write_text("fixture")
            before, _ = profiles.extension(root)
            (root / "web/Report.jsx").write_text("other")
            self.assertNotEqual(before, profiles.extension(root)[0])
            for invalid in (dict(id="../test"), dict(permission="device.read"), dict(dependencies=[]),
                            dict(experimental=1), dict(script="unused")):
                file.write_text(json.dumps(manifest | invalid))
                self.assertRaises(mono.Refused, profiles.extension, root)


if __name__ == "__main__":
    unittest.main()
