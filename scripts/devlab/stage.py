"""Stage a pinned single-commit build into an empty DevLab profile."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monorepo as mono
from monorepo import ROOT, Refused, require, sha


def stage(lab, profile, run, commit, digest):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", run), "invalid build name")
    require(re.fullmatch(r"[a-f0-9]{40}", commit), "require a complete commit id")
    require(lab.resolve() == lab and lab.parent == Path("/private/tmp") and
            re.fullmatch(r"deviceops-devlab-mono-[a-zA-Z0-9_-]+", lab.name), "invalid lab path")
    folder = ROOT / ".private-migrations" / "pair-ci" / run
    require(folder.resolve() == folder, "aliased build directory")
    raw = mono.read_regular(folder, "manifest.json")
    require(sha(raw) == digest, "manifest digest mismatch")
    record = json.loads(raw)
    src = record["source"]
    require(src["mode"] == "commit" and src["commit"] == commit and
            src["tree"] == mono.git("rev-parse", commit + "^{tree}").strip(), "unexpected commit")
    require(record["profile"] == profile, "unexpected build profile")
    mono.verify(folder, digest, src, record["recipe"])

    for name, target in (("device-ctl", "bin"), ("device-agent", "artifacts/macos")):
        out = lab / target / name
        require(out.parent.resolve() == out.parent, "aliased target")
        with out.open("xb") as stream:
            stream.write((folder / "artifacts" / name).read_bytes())
        require(sha(out.read_bytes()) == record["artifacts"][name]["sha256"], "copy mismatch")
        out.chmod(0o700)

    cli = lab / "run/cli"
    cli.mkdir()
    for item in ("package.json", "package-lock.json", "packages/core/package.json",
                 "packages/cli/package.json", "packages/tools/package.json"):
        dest = cli / item
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(subprocess.check_output(["git", "cat-file", "blob", f"{commit}:cli/{item}"], cwd=ROOT))
    key = record["recipe"]["inputs"]["cli/package-lock.json"]
    require(sha((cli / "package-lock.json").read_bytes()) == key, "CLI lock mismatch")
    cache = ROOT / ".private-migrations" / ("npm-cli-" + key[:12])
    require(cache.resolve() == cache, "aliased npm cache")
    shutil.copytree(cache / "_cacache", lab / "npm/_cacache")
    subprocess.run(["npm", "ci", "--offline", "--ignore-scripts", "--no-audit",
                    "--no-fund", "--cache", lab / "npm"], cwd=cli, check=True)
    for pkg in ("cli", "tools", "core"):
        shutil.copytree(folder / "artifacts/cli" / pkg / "dist", cli / "packages" / pkg / "dist")
    for name, meta in record["artifacts"].items():
        if name.startswith("cli/"):
            require(sha((cli / "packages" / name[4:]).read_bytes()) == meta["sha256"], name)
    print("verified", profile, commit, digest, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", type=Path)
    parser.add_argument("profile", choices=("core", "full"))
    parser.add_argument("run")
    parser.add_argument("commit")
    parser.add_argument("digest")
    try:
        stage(**vars(parser.parse_args()))
    except (OSError, Refused, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(f"REFUSED: {exc}")
