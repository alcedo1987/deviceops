"""Select trusted source modules before compiling a disposable snapshot."""
import json
from pathlib import Path
import re
import shutil

from monorepo import ROOT, encode, parse_json, read_regular, require, sha


OMIT = (
    "server/internal/labrecovery", "server/internal/releasereview", "server/internal/shadowoncall",
    "server/internal/scopedcases", "server/internal/tasks", "server/internal/protectedhost",
    "server/cmd/protected-host", "device-agent/src/tasks", "device-agent/src/protected",
    "device-agent/src/diagnostics", "device-agent/src/remotedesktop", "device-agent/examples/rd_vnc_standalone",
    "device-agent/tools/protected-native-worker", "device-agent/tools/protected-transport",
    "device-agent/src/client/jarvis_reboot_client.cc", "device-agent/src/client/jarvis_reboot_client.h",
    "device-agent/src/client/jarvis_reboot_fixture.cc",
    "cli/packages/cli/src/jarvis-agent-worker.ts", "cli/packages/cli/src/jarvis-agent-worker.test.ts",
    "cli/packages/cli/src/persistent-worker.ts", "cli/packages/cli/src/persistent-worker.test.ts",
    "cli/packages/cli/src/jarvis-agent-graph.ts", "cli/packages/cli/src/jarvis-agent-provider.ts",
    "cli/packages/cli/src/jarvis-agent-mole.ts", "cli/packages/cli/src/jarvis-agent-mole.test.ts",
    "web/legacy", "web/pages/devices/RemoteDesktopDialog.jsx", "web/pages/devices/RemoteDesktopPickerDialog.jsx",
    "web/multi-entry.jsx", "web/release-review.jsx", "web/shadow-review.jsx", "web/case-sidebar.jsx",
    "web/jarvis-business-forms.jsx",
)
COMPONENTS = ("server", "web", "cli", "device-agent")
DISABLED = ("REMOTE_DESKTOP", "JARVIS_RECOVERY", "TASK_ORCHESTRATION", "DIAGNOSTICS",
            "LAB_RECOVERY", "PROTECTED_BROKER")
DEMO_FILES = ("manifest.json", "server/report.go", "web/Report.jsx")


def extension(folder):
    """Only explicit local build inputs, no discovery, install hooks or runtime downloads."""
    if not folder:
        return None, {}
    directory = Path(folder).absolute()
    require(directory.is_dir() and directory.resolve() == directory, "missing or linked extension")
    data = {name: read_regular(directory, name, 1 << 20) for name in DEMO_FILES}
    info = parse_json(data["manifest.json"], "manifest.json")
    require(isinstance(info, dict) and set(info) == {"id", "label", "permission", "dependencies", "experimental"},
            "invalid extension fields")
    key = info["id"]
    require(isinstance(key, str) and re.fullmatch(r"x-[a-z][a-z0-9-]{0,38}", key)
            and info["permission"] == key + ".read" and info["dependencies"] == ["unified", "device.read"]
            and isinstance(info["experimental"], bool) and isinstance(info["label"], str)
            and 0 < len(info["label"].strip()) <= 48, "invalid extension manifest")
    return dict(info, sources={k: sha(v) for k, v in data.items()}), data


def select(src, cfg, profile, folder=None, broker=False):
    require(profile in ("core", "full"), "unknown profile")
    core = profile == "core"
    require(not (broker and core), "Go broker cannot be selected in Core")
    info, data = extension(folder)
    omitted = []
    if core:
        omitted.extend(OMIT)
        # Shared wire readers and the organization table remain in the shell.
        for directory in ("agent", "jarvis"):
            for file in sorted((src / "web/pages" / directory).rglob("*.jsx")):
                if file.name != "GovernanceReviewUI.jsx":
                    omitted.append(file.relative_to(src).as_posix())
        if (src / "examples/extension-demo").exists():
            omitted.append("examples/extension-demo")
    options = ["-DDEVICE_AGENT_" + option + "=OFF" for option in DISABLED] if core else []
    cli_files = sorted(f"cli/{path.parent.parent.name}/dist/{path.stem}.js"
                       for path in (src / "cli/packages").glob("*/src/*.ts")
                       if not path.name.endswith(".d.ts") and path.relative_to(src).as_posix() not in omitted)
    plan = dict(profile=profile, cliOutputs=cli_files, products=list(COMPONENTS), excluded=omitted, extension=info,
                goTags=["deviceops_core"] if core else [], cmake=options,
                optionalGoBroker="selected" if broker else ("excluded" if core else "not-requested"),
                platformPilots="off", web="embed", runtime="restricted")
    return dict(cfg, build=plan, version=cfg["version"] + ("-core" if core else "")), data


def prepare(src, plan, data):
    # Never remove paths from the working checkout. All inputs were copied by snapshot().
    require(src != ROOT and src.name == "src" and src.resolve() == src and not (src / ".git").exists()
            and src.parent.parent == ROOT / ".private-migrations/pair-ci", "expected a private snapshot")
    web = src / "web/extensions"
    for name in plan["excluded"]:
        path = src / name
        require(path.resolve() == path and path.is_relative_to(src) and path.exists(), f"missing build input: {name}")
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
        require(not path.exists(), f"not removed: {name}")
        print("excluded", name, flush=True)
    if plan["profile"] == "core":
        (web / "builtin.mjs").write_text("export const desktop = false; export const builtin = [];\n")
        (web / "components.jsx").write_text("export const components = {};\n")
    if plan["extension"]:
        info = dict(plan["extension"])
        info.pop("sources")
        key = info["id"]
        info.update(tabs=[], icon="activity")
        (web / "installed.mjs").write_text("export const installed = " + json.dumps([info]) + ";\n")
        (web / "Report.jsx").write_bytes(data["web/Report.jsx"])
        (web / "reports.jsx").write_text('import Report from "./Report.jsx";\n'
                                         'export const reportComponents = {"' + key + '": Report};\n')
        package = src / "server/extensions/report"
        package.mkdir(parents=True)
        (package / "report.go").write_bytes(data["server/report.go"])
        glue = src / "server/cmd/device-ctl/report_generated.go"
        require(not glue.exists(), "duplicate extension registration")
        glue.write_text(f'''package main
import (
    report "github.com/QF1987/terminal-agent-go/extensions/report"
    "github.com/QF1987/terminal-agent-go/internal/server"
)
func init() {{
    server.RegisterDeviceReport(server.DeviceReport{{ID:"{key}",Permission:"{key}.read",Summarize:report.Summarize}})
}}
''')
