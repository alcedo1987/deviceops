#!/usr/bin/env python3
"""Install or roll back a signed Device Agent.app without changing TCC state."""

import argparse
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import uuid

BUNDLE_ID = "com.alcedo.deviceops.agent"


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError(f"{args[0]} exited {result.returncode}: {result.stderr.strip()}")
    return result.stdout + result.stderr


def verify(app, expected_team):
    app = Path(app)
    if not app.is_dir() or app.suffix != ".app":
        raise RuntimeError(f"not an app bundle: {app}")
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    if info.get("CFBundleIdentifier") != BUNDLE_ID or info.get("CFBundleExecutable") != "device-agent":
        raise RuntimeError("unexpected bundle identity or main executable")
    if not info.get("NSLocationUsageDescription"):
        raise RuntimeError("missing location purpose string")
    command("/usr/bin/codesign", "--verify", "--deep", "--strict", str(app))
    details = command("/usr/bin/codesign", "-dv", "--verbose=4", str(app))
    if f"TeamIdentifier={expected_team}" not in details:
        raise RuntimeError("unexpected signing Team ID")
    entitlements = command("/usr/bin/codesign", "-d", "--entitlements", "-", str(app))
    if "com.apple.security.personal-information.location" not in entitlements or "true" not in entitlements:
        raise RuntimeError("missing Location entitlement")
    if not (app / "Contents/MacOS/device-agent").is_file():
        raise RuntimeError("missing main executable")


def install(source, destination, team):
    source, destination = Path(source).resolve(), Path(destination).expanduser().absolute()
    verify(source, team)
    if destination.suffix != ".app" or destination.name != "Device Agent.app":
        raise RuntimeError("destination must end in Device Agent.app")
    destination.parent.mkdir(parents=True, exist_ok=True)
    transaction = uuid.uuid4().hex[:12]
    staging = destination.with_name("Device Agent.installing-" + transaction + ".app")
    backup = destination.with_name("Device Agent.previous-" + transaction + ".app")
    manifest = destination.with_name(destination.name + ".install-manifest.json")
    if manifest.exists() or staging.exists() or backup.exists():
        raise RuntimeError("prior install transaction or pending rollback exists")
    shutil.copytree(source, staging, symlinks=False)
    try:
        verify(staging, team)
        had_previous = destination.exists()
        if had_previous:
            verify(destination, team)
            os.replace(destination, backup)
        try:
            os.replace(staging, destination)
            verify(destination, team)
            payload = {"transaction": transaction, "destination": str(destination),
                       "backup": str(backup) if had_previous else None,
                       "team_id": team, "bundle_id": BUNDLE_ID}
            manifest.write_text(json.dumps(payload, indent=2) + "\n")
            print(json.dumps(payload, indent=2))
        except BaseException:
            if had_previous and backup.exists():
                if destination.exists():
                    failed = destination.with_name(destination.name + ".failed-" + transaction)
                    os.replace(destination, failed)
                os.replace(backup, destination)
            elif destination.exists():
                failed = destination.with_name(destination.name + ".failed-" + transaction)
                os.replace(destination, failed)
            raise
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def rollback(destination, team):
    destination = Path(destination).expanduser().absolute()
    manifest = destination.with_name(destination.name + ".install-manifest.json")
    payload = json.loads(manifest.read_text())
    if payload["destination"] != str(destination) or payload["team_id"] != team or payload["bundle_id"] != BUNDLE_ID:
        raise RuntimeError("install manifest mismatch")
    verify(destination, team)
    backup = Path(payload["backup"]) if payload["backup"] else None
    if backup is not None:
        verify(backup, team)
    reverted = destination.with_name(destination.name + ".reverted-" + payload["transaction"])
    if reverted.exists():
        raise RuntimeError("reverted artifact already exists")
    os.replace(destination, reverted)
    if backup is not None:
        os.replace(backup, destination)
    manifest.rename(manifest.with_name(manifest.name + ".rolled-back-" + payload["transaction"]))
    print(json.dumps({"rolled_back": True, "restored_previous": backup is not None,
                      "reverted_app": str(reverted)}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "rollback"))
    parser.add_argument("--source", help="signed .app, required for install")
    parser.add_argument("--destination", default="~/Applications/Device Agent.app")
    parser.add_argument("--team-id", required=True)
    args = parser.parse_args()
    if args.action == "install":
        if not args.source:
            parser.error("install requires --source")
        install(args.source, args.destination, args.team_id)
    else:
        rollback(args.destination, args.team_id)


if __name__ == "__main__":
    main()
