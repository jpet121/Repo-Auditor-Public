"""Explicit local builds for trusted trees. Do not run anything during scanning."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from repo_auditor.build_plans import fingerprint, pinned
from repo_auditor.build_signing import HOME, PRIVATE_INSTALL, sign, verify
from repo_auditor.inspect_project import inventory, need

KIT = HOME.parent / ('BuildKit' if PRIVATE_INSTALL else '.repo-auditor-buildkit')
PROFILES=json.loads((Path(__file__).resolve().parents[1]/'benchmark/build_profiles.json').read_text())
GENERIC={
    'CMake':('cmake -S . -B /tmp/b -DCMAKE_INSTALL_PREFIX=/tmp/local -DCMAKE_C_FLAGS="-Wall -Wextra" -DCMAKE_CXX_FLAGS="-Wall -Wextra"\ncmake --build /tmp/b -j2',
             'cmake --install /tmp/b','ctest --test-dir /tmp/b --output-on-failure --no-tests=error'),
    'Make':('make -j2','make install DESTDIR=/tmp/local','make test'),
    'Go':('go build ./...\ngo vet ./...','GOBIN=/tmp/local go install ./...','go test ./...'),
    'npm':('if test -f package-lock.json; then npm ci --ignore-scripts; fi\nnpm run build --if-present\nnpm pack --pack-destination /tmp/dist',
           'cd /tmp/local; npm install --ignore-scripts --no-package-lock /tmp/dist/*.tgz',
           """node --input-type=module -e 'import fs from "node:fs"; const name=JSON.parse(fs.readFileSync("/tmp/project/package.json")).name; if (!/^(?:@[a-z0-9_.-]+\\/)?[a-z0-9_.-]+$/i.test(name)) throw Error("package name"); await import(name)'"""),
    'Python':('pip wheel --no-deps --find-links=/wheels -w /tmp/dist .',
              'cd /tmp/local; pip install --find-links=/deps --find-links=/wheels --target=. /tmp/dist/*.whl',
              """python3 -I -c 'import glob,sys,os,importlib,email;sys.path.insert(0,os.getcwd()); info=email.message_from_bytes(open(glob.glob("/tmp/local/*.dist-info/METADATA")[0],"rb").read());name=info["Name"].replace("-","_"); m=importlib.import_module(name);assert m.__file__.startswith(os.getcwd()+"/")'""")
}


def profile(root):
    known = PROFILES.get(fingerprint(root)) if KIT.is_dir() else None
    if known:
        return known
    for filename,kind in [('CMakeLists.txt','CMake'),('go.mod','Go'),('pyproject.toml','Python'),
                          ('setup.py','Python'),('package.json','npm'),('Makefile','Make')]:
        if (root/filename).is_file():
            return dict(kind=kind,published=False)
    raise ValueError('No supported build manifest at project root')


def plan(root, selected):
    if 'name' in selected:
        if selected['published']:
            name=selected['name']+'.tgz' if selected['kind']=='npm' else selected['package_url'].split('/')[-1]
            need(hashlib.sha256((KIT/'deps'/name).read_bytes()).hexdigest()==selected['sha256'],'Pinned package drift')
        return pinned(root,selected)
    commands=GENERIC[selected['kind']]
    return """set -o pipefail
mkdir /tmp/home /tmp/local /tmp/dist
cp -a /input /tmp/project
cd /tmp/project
npm(){ if [ -f /tools/npm/package/bin/npm-cli.js ]; then node /tools/npm/package/bin/npm-cli.js "$@"; else command npm "$@"; fi; }
pip(){ PYTHONPATH=/tools/pip python3 -m pip "$@"; }
"""+'\n'.join(command+'\necho PASS-'+label for command,label in zip(commands,['build','local-install','local-test']))


def cmd(root,script):
 path='/tools/node-linux-x64/package/bin:/tools/cmake/cmake/data/bin:/tools/go/bin:/usr/bin:/bin'
 args=['/usr/bin/timeout','-k','5','180','/usr/bin/prlimit','--cpu=150','--nofile=1024','--fsize=536870912','--','/usr/bin/bwrap','--die-with-parent','--unshare-all','--new-session','--cap-drop','ALL','--clearenv','--ro-bind','/usr','/usr','--symlink','usr/bin','/bin','--symlink','usr/lib','/lib','--symlink','usr/lib64','/lib64','--ro-bind','/etc/alternatives','/etc/alternatives','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--ro-bind',str(root),'/input']
 for folder in ('wheels','tools','deps'):
  if KIT.is_dir():
   args += ['--ro-bind', str(KIT/folder), '/'+folder]
  else:
   args += ['--dir', '/'+folder]
 for k,v in dict(PATH=path,HOME='/tmp/home',LC_ALL='C.UTF-8',PYTHONNOUSERSITE='1',GOPROXY='off',GOTOOLCHAIN='local',GOMAXPROCS='3',npm_config_offline='true',npm_config_audit='false',npm_config_fund='false',npm_config_update_notifier='false',PIP_DISABLE_PIP_VERSION_CHECK='1',PIP_NO_INDEX='1').items():args+=['--setenv',k,v]
 with tempfile.TemporaryFile() as stream:
  p=subprocess.run(args+['--chdir','/tmp','/bin/bash','-ec',script],stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,env={'PATH':'/usr/bin:/bin'})
  stream.seek(0)
  return p.returncode,stream.read(8*1024*1024)


def run(root, data, target):
    root = Path(root).absolute()
    target = Path(target).absolute()
    _validate_location(data, root, target)

    def check():
        need(inventory(root)[0] == data["snapshot"], "Source changed. Rescan before building.")

    check()
    _check_links(data, root)
    target.mkdir(mode=0o700)
    selected, script, prefix, code, log = _build_copy(data, root)
    check()

    scope = "published" if selected["published"] else "local"
    result = _stage_results(code, log, prefix, scope)
    if code and all(v == "pass" for v in result.values()):
        result["smoke"] = "fail"
    log = log.replace(prefix.encode(), b"PASS-")
    receipt = sign(
        dict(
            snapshot=data["snapshot"],
            scope=scope,
            profile=selected["kind"],
            stages=result,
            exit_code=code,
            created=int(time.time()),
            recipe_sha256=hashlib.sha256(script.encode()).hexdigest(),
            log_sha256=hashlib.sha256(log).hexdigest(),
        )
    )
    verify(receipt, data["snapshot"], log)
    (target / "build.log").write_bytes(log)
    (target / "receipt.json").write_text(json.dumps(receipt, indent=2))
    return receipt


def _validate_location(data, root, target):
    need(sys.platform == "linux", "Offline builds require Linux")
    need(
        root.resolve() == root and not target.resolve().is_relative_to(root),
        "Choose a new output outside the project",
    )
    need(
        not HOME.is_relative_to(root) and not root.is_relative_to(HOME) and not KIT.is_relative_to(root),
        "Select a project outside the build runtime",
    )
    need(not data["exclusions"], "Build requires an unfiltered scan")


def _check_links(data, root):
    for name in data["gaps"]:
        link = root / name
        need(
            link.is_symlink() and link.resolve().is_relative_to(root) and link.resolve().is_file(),
            "Cannot build a tree with external links or unreadable files",
        )


def _build_copy(data, root):
    with tempfile.TemporaryDirectory() as d:
        project = Path(d) / "source"
        shutil.copytree(root, project, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        for name, row in data["files"].items():
            path = project / name
            need(
                path.resolve() == path and hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"],
                "Staged file drift",
            )
        selected = profile(project)
        script = plan(project, selected)
        prefix = secrets.token_hex(20) + "-"
        actual = script.replace("echo PASS-", "echo " + prefix)
        code, log = cmd(project, actual)

    return selected, script, prefix, code, log


def _stage_results(code, log, prefix, scope):
    result = {}
    labels = {"install": scope + "-install", "smoke": scope + "-test"}
    if scope == "local":
        labels = {"build": "build", **labels}
    stopped = False
    for stage, name in labels.items():
        ok = (prefix + name).encode() in log.splitlines()
        if stopped or code in (124, 126, 127, 137) or len(log) >= 8 * 1024 * 1024:
            result[stage] = "unverified"
        elif ok:
            result[stage] = "pass"
        else:
            stopped = True
            result[stage] = ("unverified", "fail")[bool(code)]

    return result
