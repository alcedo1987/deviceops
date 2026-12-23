"""Build a relocatable, signed macOS Device Agent.app with Location access."""

import argparse
from collections import deque
from pathlib import Path
import hashlib
import plistlib
import re
import shutil
import subprocess

APP = None
EXECUTABLE = None
FRAMEWORKS = None
SEARCH = []

def run(*args):
    return subprocess.check_output(args, text=True)

def deps(path):
    lines = run('/usr/bin/otool', '-L', str(path)).splitlines()[1:]
    return [line.strip().split(' (compatibility version', 1)[0]
            for line in lines if ' (compatibility version' in line]

def rpaths(path):
    data = run('/usr/bin/otool', '-l', str(path))
    return re.findall(r'cmd LC_RPATH\s+cmdsize \d+\s+path ([^\n]+?) \(offset \d+\)', data)

def expand(text, loader):
    text = text.replace('@loader_path', str(loader.parent))
    text = text.replace('@executable_path', str(EXECUTABLE.parent))
    return Path(text)

def resolve(name, loader):
    if name.startswith('/System/Library/') or name.startswith('/usr/lib/'):
        return None
    candidates = []
    if name.startswith('@rpath/'):
        leaf = name.removeprefix('@rpath/')
        candidates += [expand(rp, loader) / leaf for rp in rpaths(loader)]
        candidates += [directory / leaf for directory in SEARCH]
    elif name.startswith('@loader_path/') or name.startswith('@executable_path/'):
        candidates.append(expand(name, loader))
    else:
        candidates.append(Path(name))
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise RuntimeError(f'unresolved dependency {name} from {loader}: {candidates}')

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    global APP, EXECUTABLE, FRAMEWORKS, SEARCH
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--identity', required=True, help='codesign identity SHA-1 or exact name')
    parser.add_argument('--team-id', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--search-dir', action='append', default=[], type=Path)
    parser.add_argument('--development', action='store_true',
                        help='omit trusted timestamp for local Apple Development signing')
    args = parser.parse_args()
    APP = args.output.resolve()
    if APP.exists() or APP.name != 'Device Agent.app':
        raise RuntimeError('output must be a fresh path ending in Device Agent.app')
    EXECUTABLE = APP / 'Contents/MacOS/device-agent'
    FRAMEWORKS = APP / 'Contents/Frameworks'
    SEARCH = [p.resolve() for p in args.search_dir]
    EXECUTABLE.parent.mkdir(parents=True)
    shutil.copy2(args.binary, EXECUTABLE)
    info = {
        'CFBundleDevelopmentRegion': 'zh_CN',
        'CFBundleExecutable': 'device-agent',
        'CFBundleIdentifier': 'com.alcedo.deviceops.agent',
        'CFBundleInfoDictionaryVersion': '6.0',
        'CFBundleName': 'Device Agent',
        'CFBundlePackageType': 'APPL',
        'CFBundleShortVersionString': args.version,
        'CFBundleVersion': '1',
        'NSLocationUsageDescription': '经用户明确允许后读取当前 Wi-Fi BSSID，用于终端网络状态上报；不读取位置坐标。',
        'NSLocationWhenInUseUsageDescription': '经用户明确允许后读取当前 Wi-Fi BSSID，用于终端网络状态上报；不读取位置坐标。',
    }
    with (APP / 'Contents/Info.plist').open('wb') as stream:
        plistlib.dump(info, stream)
    FRAMEWORKS.mkdir(parents=True, exist_ok=True)
    queue = deque([(EXECUTABLE, None)])
    seen = set()
    sources = {}
    metadata = {}
    while queue:
        source, dest_name = queue.popleft()
        key = (source, dest_name)
        if key in seen:
            continue
        seen.add(key)
        original_deps = deps(source)
        if dest_name is not None:
            original_deps = original_deps[1:]  # LC_ID_DYLIB is not a load command.
        metadata[key] = (original_deps, rpaths(source))
        for old in original_deps:
            resolved = resolve(old, source)
            if resolved is None:
                continue
            name = Path(old).name
            prior = sources.get(name)
            if prior is not None and sha(prior) != sha(resolved):
                raise RuntimeError(f'nonidentical dylib basename collision: {name}: {prior}, {resolved}')
            sources[name] = resolved
            queue.append((resolved, name))

    for name, source in sorted(sources.items()):
        target = FRAMEWORKS / name
        shutil.copy2(source, target)
        target.chmod(target.stat().st_mode | 0o200)

    for (source, dest_name), (original_deps, old_rpaths) in metadata.items():
        target = EXECUTABLE if dest_name is None else FRAMEWORKS / dest_name
        changes = ['/usr/bin/install_name_tool']
        if target != EXECUTABLE:
            changes += ['-id', '@rpath/' + target.name]
        for old in original_deps:
            if resolve(old, source) is not None:
                replacement = '@rpath/' + Path(old).name
                if old != replacement:
                    changes += ['-change', old, replacement]
        wanted_rpath = '@executable_path/../Frameworks' if target == EXECUTABLE else '@loader_path'
        for old in old_rpaths:
            if old != wanted_rpath:
                changes += ['-delete_rpath', old]
        if wanted_rpath not in old_rpaths:
            changes += ['-add_rpath', wanted_rpath]
        changes.append(str(target))
        subprocess.run(changes, check=True)

    print(f'bundled {len(sources)} dylibs into {FRAMEWORKS}')
    for target in [EXECUTABLE, *sorted(FRAMEWORKS.glob('*.dylib'))]:
        for dependency in deps(target):
            if resolve(dependency, target) is not None and not dependency.startswith('@rpath/'):
                raise RuntimeError(f'external dependency remains: {target}: {dependency}')

    timestamp = '--timestamp=none' if args.development else '--timestamp'
    for dylib in sorted(FRAMEWORKS.glob('*.dylib')):
        subprocess.run(['/usr/bin/codesign', '--force', timestamp,
                        '--sign', args.identity, str(dylib)], check=True,
                       stdout=subprocess.DEVNULL)
    entitlements = Path(__file__).with_name('location.entitlements')
    subprocess.run(['/usr/bin/codesign', '--force', '--options', 'runtime', timestamp,
                    '--entitlements', str(entitlements), '--sign', args.identity,
                    str(APP)], check=True)
    subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(APP)], check=True)
    details = subprocess.run(['/usr/bin/codesign', '-dv', '--verbose=4', str(APP)],
                             capture_output=True, text=True, check=True)
    if f'TeamIdentifier={args.team_id}' not in details.stderr:
        raise RuntimeError('signed app Team ID mismatch')
    subprocess.run([str(EXECUTABLE), '--version'], check=True)
    print(f'signed app ready: {APP} ({len(sources)} bundled dylibs)')

if __name__ == '__main__':
    main()
