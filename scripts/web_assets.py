"""Check or explicitly refresh the reviewed Web files used by Go and the catalogs."""
import argparse
import os
import shutil
import subprocess
import sys

from monorepo import ROOT, Refused, encode, read_regular, require, sha

PORTAL = ("login.html", "login-error.html", "remote.html", "remote-expired.html",
          "expired.html", "denied.html", "share.html", "board.html",
          "board.js", "board.css", "portal.js", "portal.css",
          "favicon.svg", "favicon.ico", "apple-touch-icon.png")
ASSETS = (
    "recovery_preview/index.html", "recovery_preview/app.js", "recovery_preview/app.css",
    "setup_static/index.html", "setup_static/setup.js", "setup_static/setup.css",
    *("portal/" + name for name in PORTAL),
)
CATALOGS = (
    "catalog.json", "cases.catalog.json", "release-canary.catalog.json",
    "release-catalog.catalog.json", "shadow.catalog.json", "multi-entry.catalog.json",
)
DEST = "server/internal/webui/dist/"
MANIFEST = "release/web-assets.json"
TARGETS = {name: DEST + name for name in ASSETS}
TARGETS.update({"catalogs/" + name: "web/" + name for name in CATALOGS})


def files_in(directory):
    require(directory.is_dir() and directory.resolve() == directory, f"missing or linked: {directory}")
    for path in directory.rglob("*"):
        require(not path.is_symlink(), f"linked file: {path}")
        if not path.is_dir():
            require(path.is_file(), f"invalid file: {path}")
            yield path


def install_modules(cache, web, expected):
    """Use only the pinned, unpacked platform subset in a disposable checkout."""
    modules = cache / "node_modules"
    require(modules.is_dir() and modules.resolve() == modules, f"missing or linked: {modules}")
    # Preserve links for rejection. Hash the actual copy before executing any of it.
    shutil.copytree(modules, web / "node_modules", symlinks=True)
    verify_modules(web, expected)


def verify_modules(web, expected):
    inventory = {}
    for path in files_in(web / "node_modules"):
        name = path.relative_to(web).as_posix()
        inventory[name] = [sha(path.read_bytes()), bool(path.stat().st_mode & 0o100)]
    require(inventory and sha(encode(inventory)) == expected, "Web dependency drift")
    print(f"verified {len(inventory)} Web dependency files", flush=True)


def compare(root, sync=False):
    directory = root / "web/dist"
    found = {path.relative_to(directory).as_posix() for path in files_in(directory)}
    require(found == TARGETS.keys(), f"Web output inventory mismatch: {sorted(found ^ TARGETS.keys())}")
    # Validate the entire set, including existing destinations, before writing anything.
    changed = {}
    for name, target in TARGETS.items():
        data = read_regular(directory, name, 16 << 20)
        require(data, f"empty Web output: {name}")
        if data != read_regular(root, target, 16 << 20):
            changed[target] = data
    require(sync or not changed, f"Web output drift: {', '.join(changed)}")
    for target, data in changed.items():
        (root / target).write_bytes(data)
    return len(changed)


def reviewed(root):
    """Hash source inputs separately from the exact embedded and catalog inventories."""
    embedded = root / DEST
    actual = {p.relative_to(embedded).as_posix() for p in files_in(embedded)}
    expected = {key for key, target in TARGETS.items() if target.startswith(DEST)}
    require(actual == expected, f"embedded inventory mismatch: {sorted(actual ^ expected)}")
    outputs = {}
    for name, target in TARGETS.items():
        data = read_regular(root, target, 16 << 20)
        require(data, f"empty Web resource: {target}")
        outputs[name] = sha(data)

    web = root / "web"
    inputs = {}
    for item in sorted(web.iterdir()):
        if item.name in ("node_modules", "dist", *CATALOGS) or item.name.startswith("."):
            continue
        for path in files_in(item) if item.is_dir() else [item]:
            name = path.relative_to(web).as_posix()
            if name.endswith((".mjs", ".jsx", ".css", ".html", ".js", ".json", ".txt", ".svg", ".ico", ".png")):
                inputs[name] = sha(read_regular(web, name, 16 << 20))
    return encode({"format": 1, "sources": sha(encode(inputs)), "outputs": outputs})


def check_review(root):
    require(read_regular(root, MANIFEST) == reviewed(root),
            "stale Web sources or embedded resources, review changes and run make web-sync")


def sync_review(root):
    target = root / MANIFEST
    require(target.resolve() == target, "linked Web manifest")
    if target.exists():
        read_regular(root, MANIFEST)
    changed = compare(root, sync=True)
    target.write_bytes(reviewed(root))
    return changed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "sync", "embedded", "prepare"))
    args = parser.parse_args()
    try:
        if args.action == "prepare":
            from monorepo import check_tools, recipe
            cfg = recipe(ROOT)
            check_tools(cfg, os.environ, {"node"})
            key = cfg["inputs"]["web/package-lock.json"][:12]
            if (ROOT / "web/node_modules").is_dir():
                verify_modules(ROOT / "web", cfg["webModulesSHA256"])
            else:
                install_modules(ROOT / ".private-migrations" / ("web-" + key), ROOT / "web", cfg["webModulesSHA256"])
        else:
            count = 0
            if args.action == "sync":
                # Never approve stale dist files after a source-only edit.
                subprocess.run(["node", "build.mjs"], cwd=ROOT / "web", check=True)
                count = sync_review(ROOT)
            if args.action != "embedded":
                compare(ROOT)
            check_review(ROOT)
            print(f"{len(ASSETS)} Web assets, {len(CATALOGS)} catalogs, {count} updated")
    except (Refused, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"REFUSED: {exc}")
