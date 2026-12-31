"""Offline tests for build inputs and the bridge to go:embed."""
from pathlib import Path
import tempfile
import unittest

from web_assets import DEST, check_review, sync_review, TARGETS, Refused, compare, install_modules
from monorepo import encode, sha


class WebAssets(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.dist = self.root / "web/dist"
        for name, target in TARGETS.items():
            for path in (self.dist / name, self.root / target):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"old")

    def test_embedded_requires_current_sources_and_exact_inventory(self):
        (self.root / "release").mkdir()
        src = self.root / "web/app.jsx"
        src.write_bytes(b"old")
        sync_review(self.root)
        check_review(self.root)
        src.write_bytes(b"changed")
        with self.assertRaisesRegex(Refused, "stale"):
            check_review(self.root)
        src.write_bytes(b"old")
        asset = self.root / DEST / "portal/login.html"
        asset.write_bytes(b"tampered")
        with self.assertRaisesRegex(Refused, "stale"):
            check_review(self.root)
        asset.unlink()
        with self.assertRaisesRegex(Refused, "inventory"):
            check_review(self.root)
        asset.write_bytes(b"old")
        (asset.parent / "orphan.js").write_bytes(b"unknown")
        with self.assertRaisesRegex(Refused, "inventory"):
            check_review(self.root)

    def test_icon_sources_participate_in_review(self):
        (self.root / "release").mkdir()
        portal = self.root / "web/portal"
        portal.mkdir()
        for name in ("favicon.svg", "favicon.ico", "apple-touch-icon.png"):
            with self.subTest(name=name):
                self.assertIn("portal/" + name, TARGETS)
                icon = portal / name
                icon.write_bytes(b"old")
                sync_review(self.root)
                icon.write_bytes(b"changed")
                with self.assertRaisesRegex(Refused, "stale"):
                    check_review(self.root)

    def test_check_then_sync(self):
        self.assertEqual(compare(self.root), 0)
        for name in ("setup_static/index.html", "recovery_preview/app.js", "catalogs/catalog.json"):
            (self.dist / name).write_bytes(b"new")
        with self.assertRaisesRegex(Refused, "drift"):
            compare(self.root)
        self.assertTrue(all((self.root / path).read_bytes() == b"old" for path in TARGETS.values()))
        self.assertEqual(compare(self.root, sync=True), 3)
        self.assertEqual(compare(self.root), 0)

    def test_incomplete_or_extra_output(self):
        extra = self.dist / "old.js"
        extra.write_bytes(b"stale")
        with self.assertRaisesRegex(Refused, "inventory"):
            compare(self.root, sync=True)
        extra.unlink()
        (self.dist / "setup_static/setup.js").unlink()
        with self.assertRaisesRegex(Refused, "inventory"):
            compare(self.root)

    def test_empty_late_output_does_not_update_earlier_files(self):
        (self.dist / "recovery_preview/app.js").write_bytes(b"new")
        (self.dist / "catalogs/shadow.catalog.json").write_bytes(b"")
        with self.assertRaisesRegex(Refused, "empty"):
            compare(self.root, sync=True)
        self.assertEqual((self.root / TARGETS["recovery_preview/app.js"]).read_bytes(), b"old")

    def test_no_links(self):
        path = self.dist / "setup_static/setup.css"
        path.unlink()
        path.symlink_to(self.dist / "recovery_preview/app.css")
        with self.assertRaisesRegex(Refused, "linked"):
            compare(self.root, sync=True)

    def test_offline_modules(self):
        cache = self.root / "seed"
        name = "node_modules/example/index.js"
        file = cache / name
        file.parent.mkdir(parents=True)
        file.write_bytes(b"original")
        expected = sha(encode({name: [sha(b"original"), False]}))
        install_modules(cache, self.root / "web", expected)
        file.write_bytes(b"changed")
        with self.assertRaisesRegex(Refused, "dependency drift"):
            install_modules(cache, self.root / "another", expected)
        self.assertEqual((self.root / "web" / name).read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()
