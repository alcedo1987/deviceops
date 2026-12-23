"""Offline Monorepo layout checks. Every mutation uses a disposable fixture."""
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import proto


class ProtocolLayout(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.lock, self.outputs = proto.load_contract()
        paths = [proto.LOCK, "scripts/proto-tools.json", *self.outputs]
        paths.extend("proto/" + name for name in self.lock["protoSha256"])
        for name in paths:
            dest = self.root / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(proto.ROOT / name, dest)
        layout = patch.multiple(proto, ROOT=self.root, SOURCE=self.root / "proto")
        layout.start()
        self.addCleanup(layout.stop)

    def test_physical_targets(self):
        counts = {t: sum(proto.selected(t, p) for p in self.outputs) for t in proto.TARGETS}
        self.assertEqual(counts, dict(all=39, go=11, cpp=28, desktop=16, android=12, protected=10, download=6))
        proto.check_files(self.outputs)
        self.assertEqual(proto.p5.proto_inventory(self.root), self.lock["protoSha256"])

    def test_duplicate_roots(self):
        for base in ("server", "device-agent"):
            for name in ("proto", "protectedproto"):
                extra = self.root / base / name
                extra.mkdir()
                with self.assertRaisesRegex(proto.p5.Refused, "duplicate"):
                    proto.load_contract()
                extra.rmdir()

    def test_generated_byte_drift(self):
        name = sorted(proto.p5.PROTECTED_GO)[0]
        (self.root / name).write_bytes(b"changed")
        with self.assertRaisesRegex(proto.p5.Refused, "generated digest"):
            proto.check_files(self.outputs)

    def test_unknown_generated_file(self):
        (self.root / "server/gen/unlisted.pb.go").write_bytes(b"")
        with self.assertRaisesRegex(proto.p5.Refused, "file set"):
            proto.check_files(self.outputs)

    def test_conflicting_role_digests(self):
        import json
        name = sorted(proto.p5.PROTECTED_GO)[0]
        self.lock["generatedSha256"]["client"][name] = "0" * 64
        (self.root / proto.LOCK).write_text(json.dumps(self.lock))
        with self.assertRaisesRegex(proto.p5.Refused, "conflicting roles"):
            proto.load_contract()

    def test_no_partial_write_on_bad_destination(self):
        first, second = sorted(self.outputs)[:2]
        tmp = self.root / "new"
        for name in (first, second):
            (tmp / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp / name).write_bytes(b"new")
        original = (self.root / first).read_bytes()
        (self.root / second).unlink()
        os.link(self.root / proto.LOCK, self.root / second)
        with self.assertRaises(proto.p5.Refused):
            proto.install(tmp, [first, second])
        self.assertEqual((self.root / first).read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
