#!/usr/bin/env python3
"""Offline single-repository build. Never sign, upload or publish."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

import monorepo as mono
import web_assets
import profiles
from monorepo import ROOT, Refused, require, sha

PRIVATE = ROOT / ".private-migrations"
RUNS = PRIVATE / "pair-ci"
TESTS = ("strict_download_file_test", "capability_manifest_test", "terminal_file_policy_test", "terminal_file_archive_test", "terminal_file_upload_test",
         "terminal_file_root_test", "runtime_parameters_test", "terminal_config_executor_test",
         "terminal_config_root_test")


def environment(work):
    home = work / "home"
    home.mkdir()
    modules = Path(os.environ.get("GOMODCACHE") or Path.home() / "go/pkg/mod")
    proxy = (modules / "cache/download").resolve().as_uri()
    # No user npmrc, Go flags, development tags, DB settings or compiler overrides.
    return dict(PATH=os.environ["PATH"], HOME=str(home), TMPDIR=str(work), LC_ALL="en_US.UTF-8",
                GOMODCACHE=str(work / "go-modules"),
                GOCACHE=str(work / "go-cache"), GOENV="off", GOWORK="off", GOPROXY=proxy,
                GOTOOLCHAIN="local", GOSUMDB="off", GOTELEMETRY="off", GOVCS="*:off",
                GIT_CEILING_DIRECTORIES=str(work), GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1",
                CLANG_MODULE_CACHE_PATH=str(work / "clang-cache"), npm_config_offline="true",
                npm_config_update_notifier="false", npm_config_audit="false",
                npm_config_fund="false", npm_config_cache=str(work / "npm-cache"))


def cli_dependencies(cli, cfg, env, run):
    # Only operate on fresh installation directories. Never remove a developer's modules.
    require(not (cli / "node_modules").is_symlink(), "linked CLI modules")
    if (cli / "node_modules").is_dir():
        return
    key = cfg["inputs"]["cli/package-lock.json"][:12]
    cache = PRIVATE / ("npm-cli-" + key)
    require(cache.resolve() == cache and cache.is_dir(), f"missing offline npm cache: {cache}")
    shutil.copytree(cache, env["npm_config_cache"], symlinks=True)
    run("npm", "ci", "--offline", "--ignore-scripts", cwd=cli)


def web_schemas(src, env):
    # Only the digest list belongs in Git. Use Ajv from the locked CLI installation.
    seed = PRIVATE / "a2ui-1.0"
    expected = json.loads(mono.read_regular(src, "release/web-schemas.json"))
    require(set(expected) == {"agent_to_renderer.json", "catalog_definition.json", "common_types.json"},
            "invalid A2UI schema list")
    dest = src.parent / "schema"
    dest.mkdir()
    for name, digest in expected.items():
        data = mono.read_regular(seed, name)
        require(sha(data) == digest, f"A2UI schema drift: {name}")
        (dest / name).write_bytes(data)
    env["A2UI_SCHEMA_DIR"] = str(dest)
    env["A2UI_AJV"] = str(src / "cli/node_modules/ajv/dist/2020.js")


def go_server(run, src, cfg, output):
    web_assets.check_review(src)
    symbol = "github.com/QF1987/terminal-agent-go/internal/cmd.buildVersion"
    tags = cfg.get("build", {}).get("goTags", [])
    run("go", "build", *["-tags=" + t for t in tags], "-mod=readonly", "-buildvcs=false", "-trimpath", "-ldflags",
        f"-X {symbol}={cfg['version']}", "-o", output / "device-ctl", "./cmd/device-ctl", cwd=src / "server")


def desktop_agent(run, agent, desktop, tools, version, tests=(), options=()):
    run("cmake", "-S", agent, "-B", desktop, "-G", "Unix Makefiles",
        "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_CXX_COMPILER=" + tools["clang++"],
        "-DCMAKE_MAKE_PROGRAM=" + tools["make"], "-DFETCHCONTENT_FULLY_DISCONNECTED=ON",
        "-DBUILD_TESTING=" + ("ON" if tests else "OFF"), "-DDEVICE_AGENT_RELEASE_BUILD=ON",
        "-DDEVICE_AGENT_VERSION=" + version, *options)
    run("cmake", "--build", desktop, "--parallel", "6", "--target", "device-agent", *tests)


def local_product(target, work, env):
    cfg = mono.recipe(ROOT)
    names = {"cli": {"node", "npm"}, "server": {"go"},
             "agent": {"cmake", "clang++", "make", "pkg-config", "protoc", "grpc_cpp_plugin"}}
    tools = mono.check_tools(cfg, env, names[target])
    output = PRIVATE / "build"
    require(output.resolve() == output, "aliased output directory")
    output.mkdir(exist_ok=True)

    def run(*args, cwd=ROOT):
        subprocess.run(args, cwd=cwd, env=env, check=True, timeout=900)

    if target == "cli":
        cli = ROOT / "cli"
        cli_dependencies(cli, cfg, env, run)
        run("npm", "run", "build", cwd=cli)
        return
    run(sys.executable, "-B", "scripts/proto.py", "check")
    if target == "server":
        mono.check_mirrors(ROOT)
        go_server(run, ROOT, cfg, work)
        filename = "device-ctl"
    else:
        desktop_agent(run, ROOT / "device-agent", work / "desktop", tools, cfg["version"])
        filename = "device-agent"
        shutil.copy(work / "desktop/bin/device-agent", work / filename)
    built = work / filename
    version = subprocess.check_output([built, "--version"], env=env, text=True, timeout=10)
    separator = " version " if filename == "device-ctl" else " "
    require(version.strip() == filename + separator + cfg["version"], f"wrong {filename} version")
    built.replace(output / filename)
    print(output / filename, version.strip())


def build(work, cfg, env, tools, output, with_go_broker, data):
    src = work / "src"
    server = src / "server"
    cli = src / "cli"
    agent = src / "device-agent"
    version = cfg["version"]
    plan = cfg["build"]
    core = plan["profile"] == "core"

    def run(*args, cwd=src):
        print("+", *args, flush=True)
        subprocess.run(args, cwd=cwd, env=env, check=True, timeout=900)

    for script in ("test_monorepo.py", "test_profiles.py", "test_web_assets.py", "test_proxy.py", "test_proto.py", "p5-wp1-test.py"):
        run(sys.executable, "-B", "scripts/" + script)

    profiles.prepare(src, plan, data)
    web = src / "web"
    web_key = cfg["inputs"]["web/package-lock.json"][:12]
    web_assets.install_modules(PRIVATE / ("web-" + web_key), web, cfg["webModulesSHA256"])
    run("node", "build.mjs", cwd=web)
    if core or data:
        web_assets.sync_review(src)
    run(sys.executable, "-B", "scripts/web_assets.py", "check")
    cli_dependencies(cli, cfg, env, run)
    web_schemas(src, env)
    if core:
        run("node", "--test", "extensions/registry.test.mjs", "management-client.test.mjs",
            "account-security-client.test.mjs", "terminal-file-client.test.mjs",
            "terminal-policy-client.test.mjs", "setup-public-client.test.mjs", cwd=web)
    else:
        run("node", "--test", cwd=web)
    run("npm", "test", cwd=cli)
    for package in ("core", "tools", "cli"):
        dist = Path(package) / "dist"
        target = output / "cli" / dist
        target.mkdir(parents=True)
        for js in (cli / "packages" / dist).glob("*.js"):
            shutil.copyfile(js, target / js.name)

    flags = ["-mod=readonly", "-buildvcs=false", "-trimpath"]
    env["DEVICEOPS_TEST_CLI_REPORT"] = "1"
    env["DEVICEOPS_PORTAL_BUILD_DIR"] = str(web / "dist/portal")
    run("go", "test", *flags, "-count=1", "-v", "./internal/webui", cwd=server)
    if core:
        run("go", "test", *flags, "-count=1", "-tags=deviceops_core", "./internal/store",
            "./internal/capability", "./internal/contracts/...", cwd=server)
        deps = subprocess.check_output(["go", "list", "-mod=readonly", "-deps", "-tags=deviceops_core",
                                        "./cmd/device-ctl"], cwd=server, env=env, text=True)
        for path in plan["excluded"]:
            if path.startswith("server/internal/"):
                require(not any(dep.endswith(path[6:]) for dep in deps.splitlines()), f"linked extension: {path}")
        print("Core dependencies verified", flush=True)
    else:
        full_tests(run, flags, server, env, web)
    if data:
        run("go", "test", *flags, "./extensions/report", cwd=server)
    run("go", "test", *flags, "./...", cwd=src / "protectedproto")
    go_server(run, src, cfg, output)
    if not core:
        protected(run, work, src, tools, flags, output, with_go_broker)

    desktop = work / "desktop"
    desktop_agent(run, agent, desktop, tools, version, TESTS, plan["cmake"])
    check_outputs(run, work, desktop, env, output, with_go_broker, version, plan["profile"])


def full_tests(run, flags, server, env, web):
    run("go", "test", *flags, "-count=1", "./internal/server", "./internal/cmd", "./internal/protectedhost", cwd=server)
    env["DEVICEOPS_RECOVERY_PREVIEW_BUILD_DIR"] = str(web / "dist/recovery_preview")
    env["DEVICEOPS_SETUP_BUILD_DIR"] = str(web / "dist/setup_static")
    run("go", "test", *flags, "-tags=integration", "-count=1", "-v", "-run",
        "^Test(LegacyFixturePins|RecoveryPreviewEmbedMatchesBuild|SetupEmbedMatchesBuild)$", "./internal/server", cwd=server)


def protected(run, work, src, tools, flags, output, with_go_broker):
    server, agent = src / "server", src / "device-agent"
    targets = [
        ("protected-host", server, "./cmd/protected-host"),
        ("protected-native-worker", agent / "tools/protected-native-worker", "."),
    ]
    if with_go_broker:
        targets.append(("protected-broker", agent / "tools/protected-transport", "./cmd/protected-broker"))
    for name, module, target in targets:
        run("go", "build", *flags, "-o", output / name, target, cwd=module)

    def cmake(source, dest, targets, *options):
        run("cmake", "-S", source, "-B", dest, "-G", "Unix Makefiles",
            "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_CXX_COMPILER=" + tools["clang++"],
            "-DCMAKE_MAKE_PROGRAM=" + tools["make"],
            "-DFETCHCONTENT_FULLY_DISCONNECTED=ON", *options)
        run("cmake", "--build", dest, "--parallel", "6", "--target", *targets)

    protected = work / "protected"
    cmake(agent / "src/protected", protected,
          ["protected-broker-release", "protected_messages", "protected_grpc_contract"],
          "-DRS4_BUILD_LOCAL_CANDIDATE=OFF")
    shutil.copy(protected / "protected-broker-release", output)


def check_outputs(run, work, desktop, env, output, with_go_broker, version, profile):
    report = work / "ctest.xml"
    run("ctest", "--test-dir", desktop, "--output-on-failure", "--no-tests=error",
        "-R", "^(" + "|".join(TESTS) + ")$", "--output-junit", report)
    passed = [case.get("name") for case in ElementTree.parse(report).iter("testcase")
              if case.find("skipped") is None and case.find("failure") is None]
    require(sorted(passed) == sorted(TESTS), "incomplete CTest run")
    shutil.copy(desktop / "bin/device-agent", output)

    for name in mono.binaries(with_go_broker, profile):
        cmd = [output / name]
        if name in ("device-ctl", "device-agent"):
            cmd.append("--version")
        proc = subprocess.run(cmd, env=env, cwd=work, timeout=10, capture_output=True, text=True)
        print(name, proc.returncode, proc.stdout.strip(), proc.stderr.strip(), flush=True)
        if len(cmd) == 2:
            expected = ("device-ctl version " if name == "device-ctl" else "device-agent ") + version
            require(proc.returncode == 0 and proc.stdout.strip() == expected, f"version drift: {name}")
        else:
            require(proc.returncode == 2 and proc.stderr.startswith("START_DISABLED_NOT_PROVEN:"),
                    f"unexpected protected mode: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "build", "verify", "test", "server", "agent", "cli"))
    source_mode = parser.add_mutually_exclusive_group()
    source_mode.add_argument("--preview", action="store_true", help="fingerprint uncommitted local sources")
    source_mode.add_argument("--source-sha256", help="require a Git-free export matching this source digest")
    parser.add_argument("--with-go-broker", action="store_true", help="also require the Go broker")
    parser.add_argument("--run", help="new local run name for build, existing one for verify")
    parser.add_argument("--sha256", help="independently retained manifest digest for verify")
    parser.add_argument("--profile", choices=("core", "full"), default="full")
    parser.add_argument("--extension", help="explicit trusted report source directory")
    args = parser.parse_args()
    if args.source_sha256 is not None and args.action in ("server", "agent", "cli"):
        parser.error("--source-sha256 requires check, build, test or verify")
    if args.action not in ("build", "verify", "test", "check") and (args.profile != "full" or args.extension):
        parser.error("select profiles with build, verify, check or test")
    if args.action not in ("build", "verify"):
        if args.run is not None or args.with_go_broker:
            parser.error("only build/verify take a run name and profile")
    elif not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", args.run or ""):
        parser.error("invalid or missing --run")
    if (args.action == "verify") != (args.sha256 is not None):
        parser.error("--sha256 is required only for verify")

    def snapshot(dest=None):
        if args.source_sha256 is not None:
            return mono.archive_snapshot(args.source_sha256, dest)
        return mono.snapshot(args.preview, dest)

    run = RUNS / (args.run or "check")
    require(run.resolve() == run, "aliased run directory")
    RUNS.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=RUNS) as tmp:
        work = Path(tmp)
        src = work / "src"
        env = environment(work)
        if args.action in ("server", "agent", "cli"):
            local_product(args.action, work, env)
            return
        source = snapshot(src)
        cfg, data = profiles.select(src, mono.recipe(src), args.profile, args.extension, args.with_go_broker)
        mono.check_mirrors(src)
        web_assets.check_review(src)
        tools = mono.check_tools(cfg, env)
        subprocess.run([sys.executable, "-B", "scripts/proto.py", "check"], cwd=src, env=env, check=True)
        print(source, flush=True)
        if args.action == "test":
            output = work / "test-artifacts"
            output.mkdir()
            build(work, cfg, env, tools, output, False, data)
            require(source == snapshot(), "sources changed during tests")
            print("verified isolated test build")
        elif args.action == "verify":
            mono.verify(run, args.sha256, source, cfg, args.with_go_broker)
            print("verified", args.sha256)
        elif args.action == "build":
            run.mkdir()
            output = work / "artifacts"
            output.mkdir()
            build(work, cfg, env, tools, output, args.with_go_broker, data)
            require(source == snapshot(), "sources changed while building")
            require((cfg, data) == profiles.select(ROOT, mono.recipe(ROOT), args.profile, args.extension,
                                                  args.with_go_broker), "recipe changed while building")
            raw = mono.manifest(source, cfg, output, args.with_go_broker)
            output.rename(run / "artifacts")
            (run / "manifest.json").write_bytes(raw)
            mono.verify(run, sha(raw), source, cfg, args.with_go_broker)
            print("manifest", run / "manifest.json", "sha256", sha(raw))


if __name__ == "__main__":
    try:
        main()
    except (Refused, OSError, subprocess.SubprocessError, RuntimeError, KeyError, TypeError) as exc:
        sys.exit(f"REFUSED: {exc}")
