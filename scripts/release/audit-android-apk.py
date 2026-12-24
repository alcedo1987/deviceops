#!/usr/bin/env python3
"""Audit a release Android APK for dual-ABI native libs, seccomp openat2 safety, and signature."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

REQUIRED_ABIS = ("arm64-v8a", "armeabi-v7a")
OPENAT2_RE = re.compile(r"(?<![A-Za-z0-9_])(?:__)?openat2(?![A-Za-z0-9_])")
# AArch64 openat2 syscall number is 437 (0x1b5) moved into x8/w8 prior to svc #0.
ARM64_SYSCALL_437_RE = re.compile(r"\bmov\s+[wx]8,\s*#(?:437|0x1b5)\b", re.IGNORECASE)
# ARMv7 openat2 syscall number is 437 (0x1b5) moved into r7 prior to svc #0.
ARMV7_SYSCALL_437_RE = re.compile(r"\bmovw?\s+r7,\s*#(?:437|0x1b5)\b", re.IGNORECASE)


def find_ndk_objdump(android_home: Path, ndk_version: str) -> Path:
    ndk_root = android_home / "ndk" / ndk_version
    for host in ("linux-x86_64", "darwin-arm64", "darwin-x86_64"):
        candidate = ndk_root / "toolchains/llvm/prebuilt" / host / "bin/llvm-objdump"
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"llvm-objdump not found under {ndk_root}")


def find_apksigner(android_home: Path) -> Path:
    build_tools = android_home / "build-tools"
    if not build_tools.is_dir():
        raise FileNotFoundError(f"build-tools directory not found under {android_home}")
    versions = sorted(build_tools.iterdir(), reverse=True)
    for ver in versions:
        candidate = ver / "apksigner"
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"apksigner not found under {build_tools}")


def audit_so(objdump: Path, so_path: Path, abi: str) -> None:
    dyn = subprocess.run([str(objdump), "-T", str(so_path)], text=True, capture_output=True, check=True).stdout
    if OPENAT2_RE.search(dyn):
        raise RuntimeError(f"{abi}/{so_path.name}: forbidden openat2 dynamic symbol found")

    disasm = subprocess.run([str(objdump), "-d", str(so_path)], text=True, capture_output=True, check=True).stdout
    pattern = ARM64_SYSCALL_437_RE if abi == "arm64-v8a" else ARMV7_SYSCALL_437_RE
    lines = disasm.splitlines()
    for idx, line in enumerate(lines):
        if pattern.search(line):
            window = "\n".join(lines[idx : idx + 12])
            if re.search(r"\bsvc\s+#0\b", window):
                raise RuntimeError(f"{abi}/{so_path.name}: forbidden syscall 437 (openat2) sequence near:\n{window}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True, type=Path)
    parser.add_argument("--android-home", required=True, type=Path)
    parser.add_argument("--ndk-version", default="30.0.14904198")
    parser.add_argument("--require-signed", action="store_true")
    args = parser.parse_args(argv)

    apk = args.apk.resolve()
    if not apk.is_file():
        raise FileNotFoundError(f"APK not found: {apk}")

    objdump = find_ndk_objdump(args.android_home, args.ndk_version)
    with tempfile.TemporaryDirectory(prefix="deviceops-apk-audit-") as tmp:
        tmp_dir = Path(tmp)
        with zipfile.ZipFile(apk, "r") as zf:
            names = set(zf.namelist())
            for abi in REQUIRED_ABIS:
                entry = f"lib/{abi}/libdevice-agent.so"
                if entry not in names:
                    raise RuntimeError(f"APK missing required native library: {entry}")
                so_files = [n for n in names if n.startswith(f"lib/{abi}/") and n.endswith(".so")]
                for so_entry in sorted(so_files):
                    extracted = Path(zf.extract(so_entry, tmp_dir))
                    audit_so(objdump, extracted, abi)
                    print(f"  SECCOMP OK: {so_entry} ({extracted.stat().st_size} bytes)")

    if args.require_signed:
        apksigner = find_apksigner(args.android_home)
        res = subprocess.run(
            [str(apksigner), "verify", "--print-certs", str(apk)],
            text=True,
            capture_output=True,
            check=True,
        )
        print(res.stdout.strip())

    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    print(f"APK AUDIT PASS: {apk.name} sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
