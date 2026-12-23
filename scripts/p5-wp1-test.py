#!/usr/bin/env python3
"""Offline tests for the protocol gate and the signed synthetic catalog."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import p5_wp1_contract as contract


SEED = hashlib.sha256(b"DeviceOps P5 WP1 public synthetic test fixture only").digest()
PRIVATE_DER = bytes.fromhex("302e020100300506032b657004220420") + SEED
NOW = 1800000000
BASES = {
    "backend": "1869360af0c14b489c48f8fcb3c1cc6e162f5c04",
    "client": "82cd79d42861a4557dea093515876896a8c68ca2",
}
DRAFT_SHA = "42bcf88b309bb203e74fa22ae4ecc79e7006bdc24c1edd7956c7b3507482f062"
TARGETS = {
    "backend": "97e8652795d3c549bd3f4b8379896f086ef7f885",
    "client": "c148698d7002ce2760a40ed9cf28ca042632f23f",
}
KEY_ID = "wp1-public-fixture"
OPENSSL = os.environ.get("P5_OPENSSL", "openssl")
PROTOC = os.environ.get("P5_PROTOC", "protoc")


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def openssl(*args):
    return subprocess.check_output([OPENSSL, *args], timeout=10,
                                   env={"PATH": os.environ.get("PATH", os.defpath), "OPENSSL_CONF": os.devnull})


def write_signed(root, raw, domain=contract.DOMAIN):
    with tempfile.TemporaryDirectory(prefix="p5-wp1-fixture-key-") as temp:
        key = Path(temp) / "fixture-key.der"
        key.write_bytes(PRIVATE_DER)
        message = Path(temp) / "input"
        message.write_bytes(domain + raw)
        signature = openssl("pkeyutl", "-sign", "-inkey", str(key), "-keyform", "DER",
                            "-rawin", "-in", str(message))
    (root / "release.manifest.json").write_bytes(raw)
    (root / "release.manifest.sig").write_bytes(signature)


def fixture_public_key():
    with tempfile.TemporaryDirectory(prefix="p5-wp1-fixture-public-") as temp:
        key = Path(temp) / "fixture-key.der"
        key.write_bytes(PRIVATE_DER)
        return openssl("pkey", "-in", str(key), "-inform", "DER", "-pubout", "-outform", "DER").hex()


def write_fixture(directory, pair):
    """Build only the public golden catalog and the independent trusted inputs."""
    root = directory / "catalog"
    objects = root / "objects" / "sha256"
    objects.mkdir(parents=True, exist_ok=True)

    def reference(path, raw):
        (root / path).write_bytes(raw)
        return {"path": path, "sha256": contract.sha(raw), "byteCount": len(raw)}

    def object_ref(raw):
        return reference("objects/sha256/" + contract.sha(raw), raw)

    matrix = {"schema": "deviceops.p5.wp1.support-matrix.v1", "profiles": {
        name: dict(os=os_name, arch=arch, state=state, admission="closed")
        for name, (os_name, arch, state) in contract.PROFILES.items()
    }}
    artifact = object_ref(b"DeviceOps WP1 synthetic payload. Not executable.\n")
    evidence = object_ref(json_bytes({"scope": "synthetic", "evidence": []}))
    manifest = {
        "schema": "deviceops.p5.wp1.release-manifest.v1",
        "releaseId": "wp1-synthetic", "revision": 1, "scope": contract.CATALOG_SCOPE, "sequence": 2,
        "keyId": KEY_ID, "notBefore": NOW - 60, "expiresAt": NOW + 60,
        "pairLock": reference("pair.lock.json", json_bytes(pair)),
        "supportMatrix": reference("support-matrix.json", json_bytes(matrix)),
        "evidenceIndex": evidence,
        "artifacts": [{
            "kind": "agent", "profile": "windows-x64", "version": "0.0.0-fixture",
            "minBuild": "synthetic", "abi": "synthetic", "capabilities": [],
            "nativeSignature": "not-issued", "payload": artifact,
            "sbom": object_ref(json_bytes({"spdxVersion": "SPDX-2.3", "fixture": True,
                                          "subjectSha256": artifact["sha256"]})),
            "provenance": object_ref(json_bytes({"fixture": True, "builder": "offline-test"})),
            "closure": object_ref(json_bytes({"fixture": True, "dependencies": []})),
        }],
    }
    write_signed(root, json_bytes(manifest))
    trust = {"schema": "deviceops.p5.wp1.offline-trust.v1", "scope": contract.CATALOG_SCOPE,
             "keyId": KEY_ID, "ed25519PublicKeyDer": fixture_public_key()}
    floor = {"schema": "deviceops.p5.wp1.offline-floor.v1", "scope": contract.CATALOG_SCOPE,
             "sequence": 1, "manifestSha256": contract.sha(b"synthetic preceding revision"),
             "revokedKeyIds": [], "revokedManifestSha256": []}
    (directory / "trust.json").write_bytes(json_bytes(trust))
    (directory / "floor.json").write_bytes(json_bytes(floor))


class ProtoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="p5-wp1-proto-tests-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.roots = {}
        for role, source in cls.sources.items():
            dest = Path(cls.temp.name) / role
            dest.mkdir()
            subprocess.run(["git", "init", "--quiet", "--template=", str(dest)], check=True)
            paths = {"proto/" + p for p in contract.PROTOS} | contract.GENERATED[role] | {contract.PROTO_LOCK}
            for path in paths:
                target = dest / path
                target.parent.mkdir(parents=True, exist_ok=True)
                if source == cls.monorepo:
                    # Reconstruct the original logical pair only in the disposable fixture.
                    if path == contract.PROTO_LOCK:
                        path = "proto/proto.lock.json"
                    elif not path.startswith(("proto/", "protectedproto/")):
                        path = ("server/" if role == "backend" else "device-agent/") + path
                shutil.copyfile(source / path, target)
            contract.git(dest, "add", "--", *sorted(paths))
            cls.roots[role] = dest

    def temporarily(self, path, raw):
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        path.write_bytes(raw)

    def test_exact_pair_passes(self):
        result = contract.verify_proto(self.roots, PROTOC)
        self.assertEqual(result["protoCount"], 6)
        self.assertEqual(result["generatedCounts"], {"backend": 11, "client": 30})

    def test_each_proto_byte_drift(self):
        for relative in contract.PROTOS:
            with self.subTest(path=relative):
                path = self.roots["client"] / "proto" / relative
                original = path.read_bytes()
                try:
                    path.write_bytes(original + b"\n")
                    with self.assertRaisesRegex(contract.Refused, "proto digest mismatch"):
                        contract.verify_proto(self.roots, PROTOC)
                finally:
                    path.write_bytes(original)

    def test_extra_untracked_proto(self):
        path = self.roots["backend"] / "proto" / "unregistered.proto"
        path.write_text('syntax = "proto3";\n')
        self.addCleanup(path.unlink)
        with self.assertRaisesRegex(contract.Refused, "unexpected.*unregistered"):
            contract.verify_proto(self.roots, PROTOC)

    def test_missing_proto(self):
        path = self.roots["backend"] / "proto" / contract.PROTOS[0]
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        path.unlink()
        with self.assertRaisesRegex(contract.Refused, "missing.*diagnostics"):
            contract.verify_proto(self.roots, PROTOC)

    def test_generated_drift_in_both_roles(self):
        for role, paths in contract.GENERATED.items():
            with self.subTest(role=role):
                path = self.roots[role] / sorted(paths)[0]
                original = path.read_bytes()
                try:
                    path.write_bytes(original + b"\n")
                    with self.assertRaisesRegex(contract.Refused, "generated digest mismatch"):
                        contract.verify_proto(self.roots, PROTOC)
                finally:
                    path.write_bytes(original)

    def test_descriptor_digest_mismatch(self):
        value = json.loads((self.roots["backend"] / contract.PROTO_LOCK).read_bytes())
        value["descriptor"]["sha256"] = "0" * 64
        for root in self.roots.values():
            self.temporarily(root / contract.PROTO_LOCK, json_bytes(value))
        with self.assertRaisesRegex(contract.Refused, "descriptor digest mismatch"):
            contract.verify_proto(self.roots, PROTOC)

    def test_unregistered_tracked_generated_file(self):
        root = self.roots["backend"]
        path = root / "gen/terminal_agent/v1/unregistered.pb.go"
        path.write_bytes(b"fixture")
        contract.git(root, "add", "--", str(path.relative_to(root)))
        try:
            with self.assertRaisesRegex(contract.Refused, "tracked generated file set mismatch"):
                contract.verify_proto(self.roots, PROTOC)
        finally:
            contract.git(root, "rm", "--cached", "--", str(path.relative_to(root)))
            path.unlink()

    def test_unpaired_lock(self):
        path = self.roots["backend"] / contract.PROTO_LOCK
        self.temporarily(path, path.read_bytes() + b"\n")
        with self.assertRaisesRegex(contract.Refused, "paired proto lock bytes differ"):
            contract.verify_proto(self.roots, PROTOC)


class CatalogTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="p5-wp1-catalog-tests-")
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "golden"
        shutil.copytree(self.golden, self.path)
        self.root = self.path / "catalog"
        self.raw = (self.root / "release.manifest.json").read_bytes()
        self.manifest = json.loads(self.raw)
        self.floor = json.loads((self.path / "floor.json").read_bytes())
        self.trust = json.loads((self.path / "trust.json").read_bytes())

    def verify(self, now=NOW):
        return contract.verify_catalog(self.root, json_bytes(self.trust), json_bytes(self.floor), now, OPENSSL)

    def resign(self):
        write_signed(self.root, json_bytes(self.manifest))

    def test_golden_pass_is_read_only(self):
        files = {str(p): p.read_bytes() for p in self.path.rglob("*") if p.is_file()}
        self.assertEqual(self.verify()["manifestSha256"], contract.sha(self.raw))
        self.assertEqual({p: Path(p).read_bytes() for p in files}, files)

    def test_exact_raw_bytes_required(self):
        (self.root / "release.manifest.json").write_bytes(self.raw + b"\n")
        with self.assertRaisesRegex(contract.Refused, "signature mismatch"):
            self.verify()

    def test_domain_requires_nul(self):
        write_signed(self.root, self.raw, contract.DOMAIN[:-1])
        with self.assertRaisesRegex(contract.Refused, "signature mismatch"):
            self.verify()

    def test_duplicate_json_key_even_with_valid_signature(self):
        write_signed(self.root, self.raw.replace(b'"revision": 1', b'"revision": 1, "revision": 1', 1))
        with self.assertRaisesRegex(contract.Refused, "duplicate JSON key"):
            self.verify()

    def test_invalid_utf8_even_with_valid_signature(self):
        write_signed(self.root, self.raw + b"\xff")
        with self.assertRaisesRegex(contract.Refused, "invalid UTF-8 JSON"):
            self.verify()

    def test_unknown_manifest_schema(self):
        self.manifest["schema"] += ".unknown"
        self.resign()
        with self.assertRaisesRegex(contract.Refused, "unknown schema"):
            self.verify()

    def test_unknown_pair_and_matrix_schemas(self):
        for key in ("pairLock", "supportMatrix"):
            with self.subTest(key=key):
                ref = self.manifest[key]
                target = self.root / ref["path"]
                old = target.read_bytes()
                changed = json.loads(old)
                changed["schema"] += ".unknown"
                raw = json_bytes(changed)
                try:
                    target.write_bytes(raw)
                    ref.update(sha256=contract.sha(raw), byteCount=len(raw))
                    self.resign()
                    with self.assertRaisesRegex(contract.Refused, "unknown schema"):
                        self.verify()
                finally:
                    target.write_bytes(old)
                    ref.update(sha256=contract.sha(old), byteCount=len(old))

    def test_signed_traversal_and_path_alias(self):
        for path in ("../pair.lock.json", "./pair.lock.json", "PAIR.LOCK.JSON",
                     "x/../pair.lock.json", "file:///pair.lock.json"):
            with self.subTest(path=path):
                self.manifest["pairLock"]["path"] = path
                self.resign()
                with self.assertRaisesRegex(contract.Refused, "noncanonical file reference"):
                    self.verify()

    def test_symlink_and_hardlink_aliases(self):
        original = self.root / "pair.lock.json"
        alias = self.path / "other.json"
        original.rename(alias)
        original.symlink_to(alias)
        with self.assertRaises(OSError):
            self.verify()
        original.unlink()
        os.link(alias, original)
        with self.assertRaisesRegex(contract.Refused, "unaliased"):
            self.verify()

    def test_matrix_preview_cannot_be_promoted_by_signature(self):
        target = self.root / "support-matrix.json"
        matrix = json.loads(target.read_bytes())
        matrix["profiles"]["windows-arm64"]["state"] = "candidate"
        raw = json_bytes(matrix)
        target.write_bytes(raw)
        self.manifest["supportMatrix"].update(sha256=contract.sha(raw), byteCount=len(raw))
        self.resign()
        with self.assertRaisesRegex(contract.Refused, "unsupported admission or state"):
            self.verify()

    def test_object_bytes_must_match(self):
        ref = self.manifest["artifacts"][0]["payload"]
        path = self.root / ref["path"]
        path.write_bytes(b"x" * ref["byteCount"])
        with self.assertRaisesRegex(contract.Refused, "digest or length mismatch"):
            self.verify()

    def test_key_and_manifest_revocation(self):
        for key, value in (("revokedKeyIds", KEY_ID), ("revokedManifestSha256", contract.sha(self.raw))):
            with self.subTest(key=key):
                self.floor[key] = [value]
                try:
                    with self.assertRaisesRegex(contract.Refused, "revoked"):
                        self.verify()
                finally:
                    self.floor[key] = []

    def test_downgrade_blocked_even_with_valid_signature(self):
        self.floor["sequence"] = self.manifest["sequence"] + 1
        with self.assertRaisesRegex(contract.Refused, "below floor"):
            self.verify()

    def test_same_sequence_requires_same_digest(self):
        self.floor["sequence"] = self.manifest["sequence"]
        self.floor["manifestSha256"] = contract.sha(self.raw)
        self.assertEqual(self.verify()["sequence"], self.floor["sequence"])
        self.manifest["revision"] += 1
        self.resign()
        with self.assertRaisesRegex(contract.Refused, "same sequence, different manifest"):
            self.verify()

    def test_floor_scope_cannot_be_reused(self):
        self.floor["scope"]["tenant"] = "unrelated"
        with self.assertRaisesRegex(contract.Refused, "floor scope mismatch"):
            self.verify()

    def test_clock_boundary(self):
        self.assertEqual(self.verify(self.manifest["notBefore"])["admission"], "closed")
        with self.assertRaisesRegex(contract.Refused, "outside validity"):
            self.verify(self.manifest["expiresAt"])

    def test_untrusted_signer(self):
        self.trust["keyId"] = "another-fixture"
        with self.assertRaisesRegex(contract.Refused, "untrusted signer"):
            self.verify()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", type=Path)
    parser.add_argument("--client", type=Path)
    args = parser.parse_args()
    if bool(args.backend) != bool(args.client):
        parser.error("supply both historical roots or neither")
    root = Path(__file__).resolve().parents[1]
    ProtoTests.monorepo = root
    ProtoTests.sources = {"backend": args.backend or root, "client": args.client or root}
    CatalogTests.golden = root / "server/release/p5-wp1/golden"
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(cls)
                               for cls in (ProtoTests, CatalogTests))
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
