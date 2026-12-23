"""Offline regression tests for the local build contract. No writes to the Git index."""
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import monorepo as m


class BuildContract(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run_dir = Path(temp.name).resolve()
        self.out = self.run_dir / "artifacts"
        self.out.mkdir()
        for name in m.BINARIES:
            binary = self.out / name
            binary.write_bytes(b"sample")
            binary.chmod(0o755)
        for name in ("cli", "core", "tools"):
            package = self.out / "cli" / name / "dist"
            package.mkdir(parents=True)
            (package / "index.js").write_text("sample")
        self.source = {"mode": "commit", "commit": "a" * 40}
        self.cfg = {"version": "0.0.0-local.1"}
        self.record = self.run_dir / "manifest.json"
        raw = m.manifest(self.source, self.cfg, self.out)
        self.record.write_bytes(raw)
        self.digest = m.sha(raw)

    def verify(self):
        m.verify(self.run_dir, self.digest, self.source, self.cfg)

    def test_repeatable(self):
        self.verify()
        self.assertEqual(self.record.read_bytes(), m.manifest(self.source, self.cfg, self.out))

    def test_changed_manifest(self):
        self.record.write_bytes(self.record.read_bytes() + b" ")
        with self.assertRaisesRegex(m.Refused, "digest"):
            self.verify()

    def test_commit_and_version(self):
        for field, name in ((self.source, "commit"), (self.cfg, "version")):
            with patch.dict(field, {name: "other"}), self.assertRaisesRegex(m.Refused, "drift"):
                self.verify()

    def test_changed_artifact(self):
        (self.out / "device-agent").write_bytes(b"change")
        with self.assertRaisesRegex(m.Refused, "drift"):
            self.verify()

    def test_removed_artifact(self):
        (self.out / "device-ctl").unlink()
        with self.assertRaisesRegex(m.Refused, "incomplete"):
            self.verify()

    def test_added_artifact(self):
        (self.out / "another").write_bytes(b"extra")
        with self.assertRaisesRegex(m.Refused, "extra"):
            self.verify()

    def test_alias(self):
        (self.out / "alias").symlink_to(self.out / "device-ctl")
        with self.assertRaisesRegex(m.Refused, "linked"):
            self.verify()

    def test_wrong_profile(self):
        with self.assertRaisesRegex(m.Refused, "incomplete"):
            m.verify(self.run_dir, self.digest, self.source, self.cfg, True)

    def test_wrong_tool(self):
        cfg = {"tools": {"go": {"sha256": "0" * 64}}}
        with patch("shutil.which", return_value=str(self.record)), self.assertRaisesRegex(m.Refused, "tool hash"):
            m.check_tools(cfg, os.environ)

    def test_mirror_drift(self):
        for local, source in m.MIRRORS.items():
            for name in (local, source):
                path = self.run_dir / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"original")
        m.check_mirrors(self.run_dir)
        for name in m.MIRRORS:
            with self.subTest(name=name):
                path = self.run_dir / name
                path.write_bytes(b"changed")
                with self.assertRaisesRegex(m.Refused, "stale copy"):
                    m.check_mirrors(self.run_dir)
                path.write_bytes(b"original")

    def test_version_and_pins(self):
        recipe = self.run_dir / m.RECIPE
        recipe.parent.mkdir()
        cfg = m.parse_json((m.ROOT / m.RECIPE).read_bytes(), "recipe")
        for path in cfg["inputs"]:
            dest = self.run_dir / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(m.ROOT / path, dest)
        with patch("platform.system", return_value="Darwin"), patch("platform.machine", return_value="arm64"):
            for bad in ("v1", "0.0.0-dev", "1.0.0", "0.0.0-local.01", "0.0.0-local.1 -s"):
                recipe.write_bytes(m.encode(dict(cfg, version=bad)))
                with self.assertRaisesRegex(m.Refused, "local version"):
                    m.recipe(self.run_dir)
            recipe.write_bytes(m.encode(cfg))
            self.assertEqual(cfg, m.recipe(self.run_dir))
            (self.run_dir / "server/go.mod").write_bytes(b"changed")
            with self.assertRaisesRegex(m.Refused, "input drift"):
                m.recipe(self.run_dir)


class SingleCheckout(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.names = [name + "/file" for name in m.PARTS]
        for name in self.names:
            (self.root / name).parent.mkdir()
            (self.root / name).write_bytes(b"x")
            (self.root / name).chmod(0o644)
        self.dirty = ""
        self.head = "a" * 40
        for target, value in (("ROOT", self.root), ("git", self.git)):
            mock = patch.object(m, target, value)
            mock.start()
            self.addCleanup(mock.stop)

    def git(self, *args):
        if args[0] == "status":
            return self.dirty
        if args[0] == "rev-parse":
            if args[1] == "--show-toplevel":
                return str(self.root)
            return self.head if args[-1] == "HEAD" else "b" * 40
        if args[0] == "ls-tree":
            oid = hashlib.sha1(b"blob 1\0x").hexdigest()
            return "".join(f"100644 blob {oid}\t{name}\0" for name in self.names)
        if args[0] == "ls-files":
            return "" if "-u" in args else "\0".join(self.names) + "\0"
        self.fail(args)

    def test_single_commit_and_subtrees(self):
        source = m.snapshot(False)
        self.assertEqual(source["commit"], self.head)
        self.assertEqual(set(source["components"]), set(m.PARTS))
        self.assertEqual(source["components"]["server"]["tree"], "b" * 40)

    def test_preview_is_distinct(self):
        self.dirty = " M server/file"
        with self.assertRaisesRegex(m.Refused, "clean commit"):
            m.snapshot(False)
        before = m.snapshot(True)
        (self.root / "server/file").write_bytes(b"edit")
        after = m.snapshot(True)
        self.assertNotIn("commit", after)
        self.assertEqual(after["baseCommit"], self.head)
        self.assertNotEqual(before["sha256"], after["sha256"])
        self.assertEqual(before["components"]["device-agent"], after["components"]["device-agent"])

    def test_archive_matches_commit_without_git(self):
        source = m.snapshot(False)
        dest = self.root / ".private-migrations" / "copy"
        dest.mkdir(parents=True)
        with patch.object(m, "git", side_effect=AssertionError):
            result = m.archive_snapshot(source["sha256"], dest)
            self.assertEqual(result, m.archive_snapshot(source["sha256"]))
        self.assertEqual(set(result), {"mode", "sha256", "files", "components"})
        self.assertEqual(result["mode"], "archive")
        self.assertEqual(result["files"], len(self.names))
        for name in self.names:
            self.assertEqual((dest / name).read_bytes(), b"x")
        for part, info in source["components"].items():
            self.assertEqual(result["components"][part], {k: v for k, v in info.items() if k != "tree"})

    def test_archive_rejects_drift(self):
        digest = m.snapshot(False)["sha256"]
        path = self.root / "extra"
        path.write_bytes(b"x")
        with self.assertRaisesRegex(m.Refused, "source digest"):
            m.archive_snapshot(digest)
        path.unlink()
        path = self.root / self.names[0]
        path.chmod(0o755)
        with self.assertRaisesRegex(m.Refused, "source digest"):
            m.archive_snapshot(digest)
        path.chmod(0o644)
        path.write_bytes(b"edit")
        with self.assertRaisesRegex(m.Refused, "source digest"):
            m.archive_snapshot(digest)
        path.unlink()
        with self.assertRaisesRegex(m.Refused, "missing component"):
            m.archive_snapshot(digest)

    def test_archive_rejects_aliases_git_and_bad_pin(self):
        digest = m.snapshot(False)["sha256"]
        for pin in ("", "x" * 64, "0" * 64):
            with self.assertRaises(m.Refused):
                m.archive_snapshot(pin)
        for name in (".git", "web/.git"):
            path = self.root / name
            path.write_text("gitdir")
            with self.assertRaisesRegex(m.Refused, "invalid archive"):
                m.archive_snapshot(digest)
            path.unlink()
        (self.root / ".private-migrations").symlink_to(self.root / "web")
        with self.assertRaisesRegex(m.Refused, "invalid archive"):
            m.archive_snapshot(digest)

    def test_hidden_drift(self):
        (self.root / "server/file").chmod(0o755)
        with self.assertRaisesRegex(m.Refused, "commit bytes or mode"):
            m.snapshot(False)


if __name__ == "__main__":
    unittest.main()
