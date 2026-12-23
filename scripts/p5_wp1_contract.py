#!/usr/bin/env python3
"""Offline P5 WP1 pair and synthetic release catalog verification."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

PROTOS = (
    "terminal_agent/diagnostics/v1/diagnostics.proto",
    "terminal_agent/download/v1/download.proto",
    "terminal_agent/protected/v1/protected.proto",
    "terminal_agent/tasks/v1/tasks.proto",
    "terminal_agent/v1/device.proto",
    "terminal_agent/v1/service.proto",
)
PROTO_LOCK = "release/p5-wp1/proto.lock.json"
PROTECTED_GO = {
    "protectedproto/terminal_agent/protected/v1/protected.pb.go",
    "protectedproto/terminal_agent/protected/v1/protected_grpc.pb.go",
}
GENERATED = {
    "backend": PROTECTED_GO | {
        "gen/terminal_agent/" + path for path in (
            "diagnostics/v1/diagnostics.pb.go", "diagnostics/v1/diagnostics_grpc.pb.go",
            "download/v1/download.pb.go", "download/v1/download_grpc.pb.go",
            "tasks/v1/tasks.pb.go", "tasks/v1/tasks_grpc.pb.go",
            "v1/device.pb.go", "v1/service.pb.go", "v1/service_grpc.pb.go",
        )
    },
    "client": PROTECTED_GO | {
        "gen-desktop/terminal_agent/download/v1/download" + suffix
        for suffix in (".pb.cc", ".pb.h", ".grpc.pb.cc", ".grpc.pb.h")
    } | {
        f"gen-{target}/terminal_agent/{stem}{suffix}"
        for target in ("desktop", "android")
        for stem in ("v1/device", "v1/service", "protected/v1/protected")
        for suffix in (".pb.cc", ".pb.h", ".grpc.pb.cc", ".grpc.pb.h")
    },
}
PROFILES = {
    "windows-x64": ("windows", "x64", "candidate"),
    "windows-arm64": ("windows", "arm64", "preview-pending-closure"),
    "macos-arm64": ("macos", "arm64", "candidate"),
    "linux-x86_64": ("linux", "x86_64", "candidate"),
}
DOMAIN = b"DEVICEOPS-P5-WP1-RELEASE-MANIFEST-V1\x00"
ED25519_DER_PREFIX = bytes.fromhex("302a300506032b6570032100")
CATALOG_SCOPE = {"environment": "offline", "tenant": "synthetic", "track": "candidate"}
JSON_LIMIT = 1024 * 1024
MAX_SAFE_INT = 2**53 - 1


class Refused(ValueError):
    """Input did not meet the locked contract."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fields(value, names, label):
    require(type(value) is dict and set(value) == set(names.split()), f"{label}: invalid fields")


def schema(value, names, expected, label):
    fields(value, "schema " + names, label)
    require(value["schema"] == expected, f"{label}: unknown schema")


def hex_value(value, length, label):
    require(type(value) is str and re.fullmatch(f"[0-9a-f]{{{length}}}", value), f"{label}: invalid hex")


def number(value, low, high, label):
    require(type(value) is int and low <= value <= high, f"{label}: invalid integer")


def identifier(value, label):
    require(type(value) is str and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", value), f"{label}: invalid identifier")


def parse_json(raw, label):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"{label}: duplicate JSON key")
            result[key] = value
        return result

    def nonfinite(_):
        raise Refused(f"{label}: invalid JSON number")

    require(len(raw) <= JSON_LIMIT, f"{label}: JSON too large")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=nonfinite)
    except (UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, Refused):
            raise
        raise Refused(f"{label}: invalid UTF-8 JSON") from exc


def exact_path(path):
    absolute = Path(path).absolute()
    require(absolute.resolve(strict=True) == absolute, "noncanonical or aliased path")
    return absolute


def read_regular(root, relative, limit=JSON_LIMIT):
    """Open a relative path beneath an already canonical root without following links."""
    parts = relative.split("/")
    require(all(part not in ("", ".", "..") and "\\" not in part for part in parts),
            "noncanonical file reference")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            require(part in os.listdir(directory), "noncanonical or missing directory component")
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        require(parts[-1] in os.listdir(directory), "noncanonical or missing file component")
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                    "file reference must be regular and unaliased")
            require(info.st_size <= limit, "file exceeds size limit")
            raw = stream.read(limit + 1)
            require(len(raw) <= limit, "file exceeds size limit")
            return raw
    finally:
        os.close(directory)


def input_bytes(path):
    path = exact_path(path)
    return read_regular(path.parent, path.name)


def git(root, *args):
    # Do not inherit Git directory overrides, hooks, a credential prompt or an fsmonitor.
    env = {"PATH": os.defpath, "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0",
           "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-C", str(root), *args], env=env,
        capture_output=True, check=True, timeout=30,
    ).stdout


def repository(path):
    root = exact_path(path)
    require(root == Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel")).rstrip("\n")),
            "explicit repository root required")
    return root


def proto_inventory(root):
    directory = root / "proto"
    require(directory.is_dir() and not directory.is_symlink(), "proto root must be a directory")
    files = set()

    def walk_error(exc):
        raise exc

    for parent, directories, names in os.walk(directory, onerror=walk_error):
        for name in directories:
            require(not (Path(parent) / name).is_symlink(), "aliased proto directory")
        for name in names:
            if name.lower().endswith(".proto"):
                files.add((Path(parent) / name).relative_to(directory).as_posix())
    require(files == set(PROTOS), f"proto set mismatch: missing {sorted(set(PROTOS) - files)}, "
                                 f"unexpected {sorted(files - set(PROTOS))}")
    return {name: sha(read_regular(root, "proto/" + name)) for name in PROTOS}


def generated_inventory(root, role):
    tracked = {}
    rows = git(root, "ls-files", "--stage", "-z", "--",
               "gen/terminal_agent", "gen-desktop/terminal_agent", "gen-android/terminal_agent",
               "protectedproto/terminal_agent").split(b"\x00")
    for row in filter(None, rows):
        attributes, path = row.split(b"\t", 1)
        name = os.fsdecode(path)
        if name.endswith((".pb.go", "_grpc.pb.go", ".pb.cc", ".pb.h")):
            mode, _, stage = attributes.split()
            require(name not in tracked and stage == b"0" and mode in (b"100644", b"100755"),
                    "generated file is not a regular index entry")
            tracked[name] = sha(read_regular(root, name, 16 * JSON_LIMIT))
    require(set(tracked) == GENERATED[role], f"{role}: tracked generated file set mismatch")
    return tracked


def descriptor(root, tool, version):
    executable = shutil.which(tool)
    require(executable, "protoc executable not found")
    executable = str(Path(executable).resolve(strict=True))
    actual_version = subprocess.check_output([executable, "--version"], timeout=10).decode().strip()
    require(actual_version == version, "protoc version mismatch")
    with tempfile.TemporaryDirectory(prefix="p5-wp1-descriptor-") as temp:
        output = Path(temp) / "proto.pb"
        subprocess.run([executable, "-I", "proto", "--include_imports", f"--descriptor_set_out={output}", *PROTOS],
                       cwd=root, capture_output=True, check=True, timeout=30)
        return sha(output.read_bytes())


def validate_proto_lock(raw):
    lock = parse_json(raw, "proto lock")
    schema(lock, "protoSha256 generatedSha256 descriptor", "deviceops.p5.wp1.proto-lock.v1", "proto lock")
    require(type(lock["protoSha256"]) is dict and set(lock["protoSha256"]) == set(PROTOS),
            "proto lock set mismatch")
    fields(lock["generatedSha256"], "backend client", "generated lock")
    for role, paths in GENERATED.items():
        values = lock["generatedSha256"][role]
        require(type(values) is dict and set(values) == paths, f"{role}: generated lock set mismatch")
        for value in values.values():
            hex_value(value, 64, "generated digest")
    for value in lock["protoSha256"].values():
        hex_value(value, 64, "proto digest")
    fields(lock["descriptor"], "protocVersion sha256", "descriptor lock")
    require(lock["descriptor"]["protocVersion"] == "libprotoc 36.2", "unapproved protoc version")
    hex_value(lock["descriptor"]["sha256"], 64, "descriptor digest")
    return lock


def verify_proto(roots, protoc):
    backend = read_regular(roots["backend"], PROTO_LOCK)
    require(backend == read_regular(roots["client"], PROTO_LOCK), "paired proto lock bytes differ")
    lock = validate_proto_lock(backend)
    for role, root in roots.items():
        actual = proto_inventory(root)
        for path, expected in lock["protoSha256"].items():
            require(actual[path] == expected, f"{role}: proto digest mismatch: {path}")
        actual = generated_inventory(root, role)
        for path, expected in lock["generatedSha256"][role].items():
            require(actual[path] == expected, f"{role}: generated digest mismatch: {path}")
        require(descriptor(root, protoc, lock["descriptor"]["protocVersion"]) == lock["descriptor"]["sha256"],
                f"{role}: descriptor digest mismatch")
    return {"protoLockSha256": sha(backend), "descriptorSha256": lock["descriptor"]["sha256"],
            "protoCount": len(PROTOS),
            "generatedCounts": {role: len(paths) for role, paths in GENERATED.items()}}


def validate_pair(raw):
    pair = parse_json(raw, "pair lock")
    schema(pair, "repositories draftSha256 protoLockSha256 descriptorSha256", "deviceops.p5.wp1.pair-lock.v1",
           "pair lock")
    fields(pair["repositories"], "backend client", "repositories")
    for role in GENERATED:
        entry = pair["repositories"][role]
        fields(entry, "targetMain targetMainTree anchor anchorTree commit tree", role)
        for key, value in entry.items():
            hex_value(value, 40, f"{role} {key}")
    for key in ("draftSha256", "protoLockSha256", "descriptorSha256"):
        hex_value(pair[key], 64, key)
    return pair


def verify_pair(raw, expected, roots, protoc):
    hex_value(expected, 64, "externally pinned pair lock digest")
    require(sha(raw) == expected, "externally pinned pair lock digest mismatch")
    pair = validate_pair(raw)
    for role, root in roots.items():
        entry = pair["repositories"][role]
        require(git(root, "rev-parse", "HEAD").decode().strip() == entry["commit"], f"{role}: commit mismatch")
        require(git(root, "rev-parse", "HEAD^{tree}").decode().strip() == entry["tree"], f"{role}: tree mismatch")
        for commit_key, tree_key in (("targetMain", "targetMainTree"), ("anchor", "anchorTree")):
            actual = git(root, "rev-parse", entry[commit_key] + "^{tree}").decode().strip()
            require(actual == entry[tree_key], f"{role}: {commit_key} tree mismatch")
        git(root, "merge-base", "--is-ancestor", entry["targetMain"], entry["anchor"])
        git(root, "merge-base", "--is-ancestor", entry["anchor"], entry["commit"])
        require(not git(root, "status", "--porcelain=v1", "--untracked-files=no"), f"{role}: tracked tree dirty")
    result = verify_proto(roots, protoc)
    for key in ("protoLockSha256", "descriptorSha256"):
        require(result[key] == pair[key], f"pair lock {key} mismatch")
    return result


def validate_matrix(raw):
    matrix = parse_json(raw, "support matrix")
    schema(matrix, "profiles", "deviceops.p5.wp1.support-matrix.v1", "support matrix")
    require(type(matrix["profiles"]) is dict and set(matrix["profiles"]) == set(PROFILES),
            "support matrix: profile set mismatch")
    for name, expected in PROFILES.items():
        entry = matrix["profiles"][name]
        fields(entry, "os arch state admission", "profile")
        require((entry["os"], entry["arch"], entry["state"]) == expected and entry["admission"] == "closed",
                f"support matrix: unsupported admission or state: {name}")


def bound_file(root, ref, expected_path):
    fields(ref, "path sha256 byteCount", "file reference")
    require(ref["path"] == expected_path, "noncanonical file reference")
    hex_value(ref["sha256"], 64, "file digest")
    number(ref["byteCount"], 1, JSON_LIMIT, "file length")
    raw = read_regular(root, expected_path, ref["byteCount"])
    require(len(raw) == ref["byteCount"] and sha(raw) == ref["sha256"], "file reference digest or length mismatch")
    return raw


def bound_object(root, ref):
    fields(ref, "path sha256 byteCount", "object reference")
    hex_value(ref["sha256"], 64, "object digest")
    return bound_file(root, ref, "objects/sha256/" + ref["sha256"])


def verify_artifacts(root, artifacts):
    require(type(artifacts) is list and len(artifacts) <= 64, "invalid artifact inventory")
    tuples = set()
    for entry in artifacts:
        fields(entry, "kind profile version minBuild abi capabilities payload sbom provenance closure nativeSignature",
               "artifact")
        require(entry["kind"] in ("agent", "protected-carrier", "gateway", "worker", "skill", "template"),
                "unknown artifact kind")
        require(type(entry["profile"]) is str and entry["profile"] in PROFILES, "unknown artifact profile")
        for key in ("version", "minBuild", "abi"):
            identifier(entry[key], key)
        key = (entry["kind"], entry["profile"], entry["version"])
        require(key not in tuples, "duplicate artifact tuple")
        tuples.add(key)
        require(type(entry["capabilities"]) is list, "invalid artifact capabilities")
        for value in entry["capabilities"]:
            identifier(value, "capability")
        require(len(set(entry["capabilities"])) == len(entry["capabilities"]), "duplicate capability")
        require(entry["nativeSignature"] == "not-issued", "WP1 artifacts must be synthetic")
        for key in ("payload", "sbom", "provenance", "closure"):
            bound_object(root, entry[key])



def verify_signature(raw, signature, der, openssl):
    require(len(signature) == 64, "Ed25519 signature length")
    executable = shutil.which(openssl)
    require(executable, "OpenSSL executable not found")
    executable = str(Path(executable).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="p5-wp1-signature-") as temp:
        directory = Path(temp)
        (directory / "public.der").write_bytes(der)
        (directory / "input").write_bytes(DOMAIN + raw)
        (directory / "signature").write_bytes(signature)
        result = subprocess.run(
            [executable, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", "public.der",
             "-rawin", "-in", "input", "-sigfile", "signature"],
            cwd=directory, env={"PATH": os.defpath, "LC_ALL": "C", "OPENSSL_CONF": os.devnull},
            capture_output=True, timeout=10,
        )
    require(result.returncode == 0, "Ed25519 signature mismatch")


def verify_catalog(root, trust_raw, floor_raw, now, openssl):
    raw = read_regular(root, "release.manifest.json")
    manifest = parse_json(raw, "release manifest")
    schema(manifest, "releaseId revision scope sequence keyId notBefore expiresAt pairLock supportMatrix evidenceIndex artifacts",
           "deviceops.p5.wp1.release-manifest.v1", "release manifest")
    require(manifest["scope"] == CATALOG_SCOPE, "release manifest: scope must be synthetic offline candidate")
    identifier(manifest["releaseId"], "release ID")
    identifier(manifest["keyId"], "release key ID")
    number(manifest["revision"], 1, MAX_SAFE_INT, "revision")
    number(manifest["sequence"], 1, MAX_SAFE_INT, "sequence")
    number(manifest["notBefore"], 0, MAX_SAFE_INT, "notBefore")
    number(manifest["expiresAt"], 1, MAX_SAFE_INT, "expiresAt")
    number(now, 0, MAX_SAFE_INT, "trusted current time")
    require(manifest["notBefore"] <= now < manifest["expiresAt"], "release manifest outside validity window")

    trust = parse_json(trust_raw, "trust")
    schema(trust, "scope keyId ed25519PublicKeyDer", "deviceops.p5.wp1.offline-trust.v1", "trust")
    require(trust["scope"] == CATALOG_SCOPE and trust["keyId"] == manifest["keyId"], "untrusted signer or scope")
    hex_value(trust["ed25519PublicKeyDer"], 88, "Ed25519 public key DER")
    der = bytes.fromhex(trust["ed25519PublicKeyDer"])
    require(der.startswith(ED25519_DER_PREFIX), "Ed25519 public key DER type mismatch")
    verify_signature(raw, read_regular(root, "release.manifest.sig", 64), der, openssl)

    floor = parse_json(floor_raw, "floor")
    schema(floor, "scope sequence manifestSha256 revokedKeyIds revokedManifestSha256",
           "deviceops.p5.wp1.offline-floor.v1", "floor")
    require(floor["scope"] == CATALOG_SCOPE, "floor scope mismatch")
    number(floor["sequence"], 0, MAX_SAFE_INT, "floor sequence")
    if floor["sequence"] == 0:
        require(floor["manifestSha256"] is None, "initial floor must omit a manifest digest")
    else:
        hex_value(floor["manifestSha256"], 64, "floor manifest digest")
    for key, check in (("revokedKeyIds", identifier),
                       ("revokedManifestSha256", lambda v, label: hex_value(v, 64, label))):
        require(type(floor[key]) is list, "invalid revocation list")
        for value in floor[key]:
            check(value, key)
        require(len(set(floor[key])) == len(floor[key]), "duplicate revocation entry")
    digest = sha(raw)
    require(manifest["keyId"] not in floor["revokedKeyIds"] and digest not in floor["revokedManifestSha256"],
            "release signer or manifest revoked")
    require(manifest["sequence"] >= floor["sequence"], "release sequence below floor")
    require(manifest["sequence"] != floor["sequence"] or digest == floor["manifestSha256"],
            "same sequence, different manifest digest")

    pair = bound_file(root, manifest["pairLock"], "pair.lock.json")
    validate_pair(pair)
    validate_matrix(bound_file(root, manifest["supportMatrix"], "support-matrix.json"))
    bound_object(root, manifest["evidenceIndex"])
    verify_artifacts(root, manifest["artifacts"])
    return {"status": "WP1_SYNTHETIC_CATALOG_PASS", "manifestSha256": digest, "pairLockSha256": sha(pair),
            "sequence": manifest["sequence"], "admission": "closed"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("proto", "static"):
        command = commands.add_parser(name)
        command.add_argument("--backend", required=True)
        command.add_argument("--client", required=True)
        command.add_argument("--protoc", default=os.environ.get("P5_PROTOC", "protoc"))
        if name == "static":
            command.add_argument("--pair-lock", required=True)
            command.add_argument("--expected-pair-lock-sha256", required=True)
    catalog = commands.add_parser("catalog")
    catalog.add_argument("--root", required=True)
    catalog.add_argument("--trust", required=True)
    catalog.add_argument("--floor", required=True)
    catalog.add_argument("--now", required=True, type=int)
    catalog.add_argument("--openssl", default=os.environ.get("P5_OPENSSL", "openssl"))
    args = parser.parse_args(argv)
    try:
        if args.command == "catalog":
            result = verify_catalog(exact_path(args.root), input_bytes(args.trust), input_bytes(args.floor),
                                    args.now, args.openssl)
        else:
            roots = {"backend": repository(args.backend), "client": repository(args.client)}
            require(roots["backend"] != roots["client"], "distinct repository roots required")
            if args.command == "static":
                result = verify_pair(input_bytes(args.pair_lock), args.expected_pair_lock_sha256, roots, args.protoc)
            else:
                result = verify_proto(roots, args.protoc)
            result["status"] = "WP1_STATIC_PAIR_PASS" if args.command == "static" else "WP1_PROTO_PASS"
        print(json.dumps(result, sort_keys=True))
        return 0
    except (Refused, OSError, subprocess.SubprocessError, RuntimeError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
