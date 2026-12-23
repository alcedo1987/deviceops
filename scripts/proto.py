#!/usr/bin/env python3
"""DeviceOps protocol sources, locked artifacts and offline generation."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import p5_wp1_contract as p5

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "proto"
LOCK = "proto/proto.lock.json"
V1 = ("terminal_agent/v1/device.proto", "terminal_agent/v1/service.proto")
PROTECTED = ("terminal_agent/protected/v1/protected.proto",)
DOWNLOAD = ("terminal_agent/download/v1/download.proto",)
FEATURES = ("terminal_agent/diagnostics/v1/diagnostics.proto", "terminal_agent/tasks/v1/tasks.proto")
# The old release contract uses two logical projections of the same protected Go pair.
TARGETS = ("all", "go", "cpp", "desktop", "android", "protected", "download")
TOOLS = {
    "desktop_protoc": ("PROTOC_DESKTOP", "protoc"),
    "legacy_protoc": ("PROTOC_LEGACY", "protoc-35.0"),
    "android_protoc": ("PROTOC_ANDROID", "protoc-31.1"),
    "go_plugin": ("PROTOC_GEN_GO", "protoc-gen-go"),
    "go_grpc_plugin": ("PROTOC_GEN_GO_GRPC", "protoc-gen-go-grpc"),
    "legacy_cpp_grpc_plugin": ("GRPC_CPP_PLUGIN", "grpc_cpp_plugin"),
    "cpp_grpc_plugin": ("GRPC_CPP_PLUGIN_PROTECTED", "grpc_cpp_plugin"),
}


def physical(role, name):
    if name in p5.PROTECTED_GO:
        return name
    return ("server/" if role == "backend" else "device-agent/") + name


def load_contract():
    lock = p5.validate_proto_lock(p5.read_regular(ROOT, LOCK))
    outputs = {}
    for role, entries in lock["generatedSha256"].items():
        for name, digest in entries.items():
            path = physical(role, name)
            p5.require(outputs.setdefault(path, digest) == digest, f"conflicting roles for {path}")
    for side in ("server", "device-agent"):
        for old in ("proto", "protectedproto", p5.PROTO_LOCK):
            p5.require(not os.path.lexists(ROOT / side / old), f"duplicate protocol tree: {side}/{old}")
    return lock, outputs


def tool(name, hashes):
    key, fallback = TOOLS[name]
    binary = os.environ.get(key)
    if name == "desktop_protoc" and not binary:
        binary = os.environ.get("P5_PROTOC") or os.environ.get("PROTOC")
    if name == "cpp_grpc_plugin" and not binary:
        bundled = ROOT / "device-agent/android/grpc-android-prebuilt/host-tools/grpc_cpp_plugin"
        if bundled.is_file():
            binary = str(bundled)
    exe = shutil.which(binary or fallback)
    p5.require(exe, f"missing {name}, set {key}")
    exe = Path(exe).resolve(strict=True)
    p5.require(p5.sha(exe.read_bytes()) == hashes[name], f"tool hash mismatch: {name}, set {key}")
    return str(exe)


def selected(target, path):
    if target == "download":
        return "/terminal_agent/download/v1/" in path
    go = path.endswith(".go")
    return (target == "all" or (target == "go" and go) or
            (target == "cpp" and not go) or
            (target == "protected" and "/protected/v1/" in path) or
            path.startswith(f"device-agent/gen-{target}/"))


def jobs():
    yield "server/gen", "desktop_protoc", DOWNLOAD
    yield "device-agent/gen-desktop", "desktop_protoc", DOWNLOAD
    yield "server/gen", "legacy_protoc", V1
    yield "server/gen", "desktop_protoc", FEATURES
    yield "protectedproto", "desktop_protoc", PROTECTED
    for platform in ("desktop", "android"):
        out = f"device-agent/gen-{platform}"
        yield out, "legacy_protoc" if platform == "desktop" else "android_protoc", V1
        yield out, "desktop_protoc" if platform == "desktop" else "android_protoc", PROTECTED


def regenerate(target, tmp, hashes, expected):
    for folder, compiler, inputs in jobs():
        enabled = ((target != "protected" or inputs == PROTECTED) and
                   (target != "download" or inputs == DOWNLOAD))
        if not enabled or not any(path.startswith(folder + "/") for path in expected):
            continue
        dest = tmp / folder
        dest.mkdir(parents=True, exist_ok=True)
        if folder in ("server/gen", "protectedproto"):
            args = [f"--go_out={dest}", "--go_opt=paths=source_relative",
                    f"--go-grpc_out={dest}", "--go-grpc_opt=paths=source_relative",
                    "--plugin=protoc-gen-go=" + tool("go_plugin", hashes),
                    "--plugin=protoc-gen-go-grpc=" + tool("go_grpc_plugin", hashes)]
        else:
            plugin = "cpp_grpc_plugin" if inputs == PROTECTED else "legacy_cpp_grpc_plugin"
            args = [f"--cpp_out={dest}", f"--grpc_out={dest}",
                    "--plugin=protoc-gen-grpc=" + tool(plugin, hashes)]
        subprocess.run([tool(compiler, hashes), "-I", str(SOURCE), *args, *inputs],
                       cwd=SOURCE, check=True, timeout=120)
    actual = {p.relative_to(tmp).as_posix() for p in tmp.rglob("*") if p.is_file()}
    p5.require(actual == set(expected), f"generated inventory differs: {sorted(actual ^ set(expected))}")


def check_files(outputs):
    files = set()
    for name in ("server/gen", "protectedproto", "device-agent/gen-desktop", "device-agent/gen-android"):
        directory = p5.exact_path(ROOT / name)
        for path in directory.rglob("*"):
            p5.require(not path.is_symlink(), f"aliased generated path: {path}")
            if path.name.endswith((".pb.go", "_grpc.pb.go", ".pb.cc", ".pb.h")):
                files.add(path.relative_to(ROOT).as_posix())
    p5.require(files == set(outputs), f"generated file set mismatch: {sorted(files ^ set(outputs))}")
    for path, digest in outputs.items():
        data = p5.read_regular(ROOT, path, 16 * p5.JSON_LIMIT)
        p5.require(p5.sha(data) == digest, f"generated digest mismatch: {path}")


def install(tmp, paths):
    # Preflight every destination before replacing even one file.
    changed = []
    for path in sorted(paths):
        dest = ROOT / path
        p5.require(dest.resolve() == dest, f"aliased output: {path}")
        if dest.exists():
            old = p5.read_regular(ROOT, path, 16 * p5.JSON_LIMIT)
            if old == (tmp / path).read_bytes():
                continue
        changed.append(path)
    for path in changed:
        dest = ROOT / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent) as work:
            staged = Path(work) / dest.name
            shutil.copyfile(tmp / path, staged)
            staged.replace(dest)
    print(f"updated {len(changed)} generated files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "verify", "generate"))
    parser.add_argument("target", choices=TARGETS, nargs="?", default="all")
    parser.add_argument("--protoc", help="path to the locked descriptor compiler (36.2)")
    args = parser.parse_args()
    if args.action == "check" and args.target != "all":
        parser.error("check covers the entire protocol contract")
    if args.protoc:
        os.environ["PROTOC_DESKTOP"] = args.protoc
    lock, outputs = load_contract()
    hashes = p5.parse_json(p5.read_regular(ROOT, "scripts/proto-tools.json"), "tool lock")
    p5.require(set(hashes) == set(TOOLS), "tool lock set mismatch")
    sources = p5.proto_inventory(ROOT)
    stable = sources == lock["protoSha256"]
    if args.action != "generate":
        p5.require(stable, "proto digest mismatch")
        check_files(outputs)
        descriptor = lock["descriptor"]
        digest = p5.descriptor(ROOT, tool("desktop_protoc", hashes), descriptor["protocVersion"])
        p5.require(digest == descriptor["sha256"], "descriptor digest mismatch")
        print(f"checked {len(sources)} sources, {len(outputs)} outputs, descriptor {digest}")
        if args.action == "check":
            return
    expected = {p: h for p, h in outputs.items() if selected(args.target, p)}
    with tempfile.TemporaryDirectory(prefix="deviceops-proto-") as work:
        tmp = Path(work)
        regenerate(args.target, tmp, hashes, expected)
        p5.require(p5.proto_inventory(ROOT) == sources, "sources changed during generation")
        if stable:
            for path, digest in expected.items():
                p5.require(p5.sha((tmp / path).read_bytes()) == digest, f"regeneration drift: {path}")
            print(f"reproduced {len(expected)} locked outputs")
        else:
            print("Sources changed. Review generated changes and the release lock separately.", file=sys.stderr)
        if args.action == "generate":
            install(tmp, expected)


if __name__ == "__main__":
    try:
        main()
    except (p5.Refused, OSError, subprocess.SubprocessError, RuntimeError) as exc:
        sys.exit(f"REFUSED: {exc}")
