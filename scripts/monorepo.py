"""One local source snapshot and one reproducible, unsigned build record."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys

from p5_wp1_contract import Refused, parse_json, read_regular, require, sha

ROOT = Path(__file__).resolve().parents[1]
PARTS = ("server", "cli", "web", "device-agent", "proto", "protectedproto")
RECIPE = "release/monorepo.json"
BINARIES = ("device-ctl", "device-agent", "protected-host",
            "protected-native-worker", "protected-broker-release")
VERSIONS = {
    "go": "version", "git": "--version", "cmake": "--version", "ctest": "--version",
    "clang++": "--version", "make": "--version", "pkg-config": "--version",
    "protoc": "--version", "grpc_cpp_plugin": None, "openssl": "version",
    "python3": "--version", "node": "--version", "npm": "--version",
}


def encode(data):
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def git(*args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_ALLOW_PROTOCOL="", GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1",
               GIT_NO_REPLACE_OBJECTS="1", GIT_CEILING_DIRECTORIES=str(ROOT.parent))
    return subprocess.check_output(
        ["git", "-c", "core.fsmonitor=false", *args], cwd=ROOT, env=env).decode()


def snapshot(preview, dest=None):
    """Read ordinary files once, fingerprint exactly what we copy. Never stage anything."""
    require(Path(git("rev-parse", "--show-toplevel").strip()) == ROOT, "wrong repository")
    head = git("rev-parse", "--verify", "HEAD").strip()
    require(not git("ls-files", "-u"), "unresolved index")
    if not preview:
        require(not git("status", "--porcelain=v1", "-uall"), "clean commit required")
    tracked = {}
    for row in git("ls-tree", "-rz", head).split("\0")[:-1]:
        meta, name = row.split("\t", 1)
        mode, kind, oid = meta.split()
        require(kind == "blob" and mode in ("100644", "100755"), f"invalid source: {name}")
        tracked[name] = (mode, oid)
    names = set(git("ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")[:-1])
    require(preview or names == tracked.keys(), "commit inventory mismatch")
    result = _collect(names, dest, None if preview else tracked)
    if not preview:
        for part in PARTS:
            result["components"][part]["tree"] = git("rev-parse", f"{head}:{part}").strip()
    identity = {"mode": "preview", "baseCommit": head} if preview else {
        "mode": "commit", "commit": head, "tree": git("rev-parse", head + "^{tree}").strip()}
    require(git("rev-parse", "HEAD").strip() == head, "HEAD changed")
    return dict(identity, **result)


def _archive_files(directory):
    for path in directory.iterdir():
        require(not path.is_symlink() and path.name != ".git", f"invalid archive entry: {path}")
        if path.is_dir():
            if path != ROOT / ".private-migrations":
                yield from _archive_files(path)
        else:
            require(path.is_file() and path.stat().st_nlink == 1, f"invalid archive file: {path}")
            yield path.relative_to(ROOT).as_posix()


def archive_snapshot(expected, dest=None):
    """Verify a history-free export against a separately supplied source fingerprint."""
    require(re.fullmatch("[0-9a-f]{64}", expected), "invalid source sha256")
    result = _collect(_archive_files(ROOT), dest)
    require(result["sha256"] == expected, "source digest mismatch")
    return dict(mode="archive", **result)


def _collect(names, dest, tracked=None):
    inventory = {}
    for name in sorted(names):
        path = ROOT / name
        require(path.resolve() == path and path.is_file() and
                not name.startswith(".private-migrations/"), f"invalid source: {name}")
        data = path.read_bytes()
        mode = "100755" if path.stat().st_mode & stat.S_IXUSR else "100644"
        if tracked is not None:
            # Compare raw Git blobs too, including files hidden by assume-unchanged.
            oid = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
            require(tracked[name] == (mode, oid), f"commit bytes or mode differ: {name}")
        inventory[name] = [mode, sha(data)]
        if dest is not None:
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            target.chmod(int(mode[-3:], 8))
    parts = {}
    for part in PARTS:
        files = {k: v for k, v in inventory.items() if k.startswith(part + "/")}
        require(files, f"missing component: {part}")
        parts[part] = {"sha256": sha(encode(files)), "files": len(files)}
    return dict(files=len(inventory), sha256=sha(encode(inventory)), components=parts)


# Web contract mirrors keep the browser workspace self-contained.
MIRRORS = {
    "web/contracts/observation_phrases.json": "server/internal/jarvisquery/observation_phrases.json",
    "web/contracts/step2_result_schema.json": "server/internal/jarvisquery/step2_result_schema.json",
}


def check_mirrors(root):
    for local, source in MIRRORS.items():
        require(read_regular(root, local) == read_regular(root, source),
                f"stale copy: {local} differs from {source}")


def recipe(root):
    raw = read_regular(root, RECIPE)
    cfg = parse_json(raw, RECIPE)
    require(set(cfg) == {"schema", "platform", "version", "tools", "libraries", "inputs", "webModulesSHA256"} and
            cfg["schema"] == "deviceops.local-build.v1", "unknown build recipe")
    require(cfg["platform"] == "Darwin-arm64" == f"{platform.system()}-{platform.machine()}",
            "unsupported build platform")
    require(re.fullmatch(r"0\.0\.0-local\.[1-9][0-9]{0,8}", cfg["version"]), "invalid local version")
    require(set(cfg["tools"]) == set(VERSIONS), "tool inventory mismatch")
    require(set(cfg["libraries"]) == {"protobuf", "grpc++", "libtorrent-rasterbar", "openssl"},
            "library inventory mismatch")
    require(re.fullmatch(r"[a-f0-9]{64}", cfg["webModulesSHA256"]), "invalid Web dependency pin")
    inputs = {"proto/proto.lock.json", "scripts/proto-tools.json",
              "cli/package-lock.json", "web/package-lock.json"}
    for module in ("server", "protectedproto", "device-agent/tools/protected-transport",
                   "device-agent/tools/protected-native-worker"):
        inputs.update(f"{module}/go.{ext}" for ext in ("mod", "sum"))
    require(set(cfg["inputs"]) == inputs, "lock inventory mismatch")
    for name, digest in cfg["inputs"].items():
        require(sha(read_regular(root, name)) == digest, f"input drift: {name}")
    return cfg


def check_tools(cfg, env, only=None):
    def line(*cmd):
        return subprocess.check_output(cmd, env=env, text=True, timeout=30).splitlines()[0]

    selected = {}
    for name, flag in VERSIONS.items():
        if only is not None and name not in only:
            continue
        exe = shutil.which(name, path=env["PATH"])
        require(exe, f"missing tool: {name}")
        if name == "python3":
            require(Path(exe).samefile(sys.executable), "python3 differs from interpreter")
        if name in ("clang++", "make"):
            exe = line("xcrun", "--find", name)
        selected[name] = exe
        pin = cfg["tools"][name]
        require(sha(Path(exe).read_bytes()) == pin["sha256"], f"tool hash mismatch: {name}")
        version = line(name, flag) if flag else None
        require(version == pin["version"], f"tool version mismatch: {name}")
    if only is not None and "pkg-config" not in only:
        return selected
    for name, version in cfg["libraries"].items():
        require(line("pkg-config", "--modversion", name) == version, f"library drift: {name}")
    return selected


def binaries(with_go_broker, profile="full"):
    require(profile in ("core", "full"), "invalid profile")
    if profile == "core":
        require(not with_go_broker, "Core cannot include a broker")
        return BINARIES[:2]
    return BINARIES + (("protected-broker",) if with_go_broker else ())


def artifacts(directory, required):
    require(directory.is_dir() and directory.resolve() == directory, "invalid artifacts directory")
    entries = {}
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink(), "linked artifact")
        if path.is_dir():
            continue
        name = path.relative_to(directory).as_posix()
        st = path.stat()
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size, f"invalid artifact: {name}")
        executable = bool(st.st_mode & stat.S_IXUSR)
        if name in required:
            require(executable, f"not executable: {name}")
        else:
            require(re.fullmatch(r"cli/(core|tools|cli)/dist/[^/]+\.js", name), f"extra artifact: {name}")
        entries[name] = {"bytes": st.st_size, "sha256": sha(path.read_bytes()), "executable": executable}
    indexes = {f"cli/{p}/dist/index.js" for p in ("core", "tools", "cli")}
    require((set(required) | indexes) <= entries.keys(),
            "incomplete artifact set")
    return entries


def manifest(source, cfg, directory, with_go_broker=False):
    profile = cfg.get("build", {}).get("profile", "full")
    entries = artifacts(directory, binaries(with_go_broker, profile))
    if "build" in cfg:
        require(sorted(name for name in entries if name.startswith("cli/")) == cfg["build"]["cliOutputs"],
                "unexpected CLI output inventory")
    return encode({"schema": "deviceops.local-manifest.v2", "profile": profile, "scope": "offline-only",
                   "source": source, "recipe": cfg, "withGoBroker": with_go_broker,
                   "artifacts": entries})


def verify(run, expected, source, cfg, with_go_broker=False):
    raw = read_regular(run, "manifest.json")
    require(sha(raw) == expected, "manifest digest mismatch")
    require(raw == manifest(source, cfg, run / "artifacts", with_go_broker), "source, recipe or artifact drift")
