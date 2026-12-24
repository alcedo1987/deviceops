#!/usr/bin/env python3
"""Build a deterministic Apache-2.0 Guacamole extension JAR (deviceops-android-nav)."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
ANDROID_NAV_DIR = ROOT / "server/deploy/remote-desktop/android-nav"
REQUIRED_FILES = (
    "guac-manifest.json",
    "android-nav.js",
    "android-nav.css",
    "console-return.js",
    "console-return.css",
)
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def build_extension_jar(output_path: Path, source_dir: Path = ANDROID_NAV_DIR, repo_root: Path = ROOT) -> str:
    manifest_path = source_dir / "guac-manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"missing Guacamole manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("namespace") != "deviceops-android-nav":
        raise ValueError(f"unexpected extension namespace: {manifest.get('namespace')!r}")

    entries: list[tuple[str, Path]] = []
    for name in REQUIRED_FILES:
        file_path = source_dir / name
        if not file_path.is_file():
            raise FileNotFoundError(f"missing extension asset: {file_path}")
        entries.append((name, file_path))

    for meta_name, rel_path in (("META-INF/LICENSE", "LICENSE"), ("META-INF/NOTICE", "NOTICE")):
        file_path = repo_root / rel_path
        if not file_path.is_file():
            raise FileNotFoundError(f"missing required notice file: {file_path}")
        entries.append((meta_name, file_path))

    entries.sort(key=lambda item: item[0])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_suffix(output_path.suffix + ".tmp")

    with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, file_path in entries:
            info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            zf.writestr(info, file_path.read_bytes())

    tmp_path.replace(output_path)
    digest = hashlib.sha256(output_path.read_bytes()).hexdigest()
    sha_path = output_path.with_name(output_path.name + ".sha256")
    sha_path.write_text(f"{digest}  {output_path.name}\n", encoding="ascii")
    return digest


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("dist/deviceops-android-nav.jar"),
        help="Destination path for the Guacamole extension JAR",
    )
    args = parser.parse_args(argv)
    digest = build_extension_jar(args.output.resolve())
    print(f"{digest}  {args.output.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
