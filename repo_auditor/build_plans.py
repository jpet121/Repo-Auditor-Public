"""Fixed, reviewed probe plans for exact archived trees only."""
import hashlib
import json
import os
import shlex
from repo_auditor.build_probes import JS, PYTHON

def fingerprint(root):
 h=hashlib.sha256()
 for p in sorted(root.rglob('*')):
  h.update(str(p.relative_to(root)).encode()+b'\0')
  h.update(b'L'+os.readlink(p).encode() if p.is_symlink() else b'D' if p.is_dir() else b'F'+hashlib.sha256(p.read_bytes()).digest())
 return h.hexdigest()
imports={'python-dateutil':'dateutil','python-dotenv':'dotenv','markdown-it-py':'markdown_it'}
def pinned(root,row):
 n,k,v=(row[x] for x in ('name','kind','version'))
 script="""set -o pipefail
mkdir /tmp/home /tmp/dist /tmp/installed
cp -a /input /tmp/project
cd /tmp/project
npm(){ node /tools/npm/package/bin/npm-cli.js "$@"; }
pip(){ PYTHONPATH=/tools/pip python3 -m pip "$@"; }
"""
 pub=''
 if k=='wheel':
  script,pub,install,test=_wheel(script,row,n,v)
 elif k=='npm':
  script,pub,install,test=_npm(script,root,row,n,v)
 else:
  script,install,test=_native(script,k)
 def stage(tag,art):
  return f"""cd /tmp
mkdir {tag}; cd {tag}
artifact={art}
{install}
echo PASS-{tag}-install
{test}
echo PASS-{tag}-test
"""
 if pub:
  built=script+'echo PASS-build\n'+stage('local','$(echo /tmp/dist/*)')
  published=script.split('pip(){')[0]+'pip(){ PYTHONPATH=/tools/pip python3 -m pip "$@"; }\n'+stage('published',pub)
  scripts=[built,published]
 else:scripts=[script+f'echo PASS-build\n{install}\necho PASS-local-install\n{test} || exit 1\necho PASS-local-test\n']
 return scripts[-1] if row['published'] else scripts[0]

def _native(script, k):
    if k == "C":
        script += "./configure --static --prefix=/tmp/installed && make -j3 && make test && gcc -Wall -Wextra -Wpedantic -fsyntax-only *.c || exit 1\n"
        install = "make install"
        test = """echo '#include <zlib.h>
int main(){return crc32(0,(const Bytef*)"abc",3)!=0x352441c2;}' >/tmp/use.c
gcc -I/tmp/installed/include /tmp/use.c /tmp/installed/lib/libz.a -o /tmp/use && /tmp/use"""
    elif k == "C++":
        script += "cmake -S . -B /tmp/b -DCMAKE_INSTALL_LIBDIR=lib -DFMT_TEST=OFF -DFMT_DOC=OFF -DCMAKE_INSTALL_PREFIX=/tmp/installed && cmake --build /tmp/b -j3 && g++ -std=c++17 -Wall -Wextra -Wpedantic -Iinclude -fsyntax-only src/format.cc src/os.cc || exit 1\n"
        install = "cmake --install /tmp/b"
        test = """echo '#include <fmt/format.h>
int main(){return fmt::format("{}",42)!="42";}' >/tmp/use.cpp
g++ -I/tmp/installed/include /tmp/use.cpp /tmp/installed/lib/libfmt.a -o /tmp/use && /tmp/use"""
    else:
        script += "go build -mod=vendor . && go test -mod=vendor ./... && go vet -mod=vendor ./... || exit 1\n"
        install = "GOBIN=/tmp/installed go install -mod=vendor ."
        test = '/tmp/installed/hey -h > /tmp/help 2>&1 || true; grep -i "usage" /tmp/help'
    return script, install, test

def _wheel(script, row, n, v):
    mod = imports.get(n, n.replace("-", "_"))
    script += f"""export SETUPTOOLS_SCM_PRETEND_VERSION={v}
pip wheel --no-deps --no-cache-dir --find-links=/wheels -w /tmp/dist .
"""
    pub = "/deps/" + row["package_url"].split("/")[-1]
    install = 'pip install --no-cache-dir --find-links=/deps --find-links=/wheels --target=. "$artifact"'
    test = f"""python3 -I -c 'import os,sys;sys.path.insert(0,os.getcwd());import {mod} as m;import importlib.metadata as md;assert md.version("{n}")=="{v}";assert m.__file__.startswith(os.getcwd()+"/"); print(m.__file__)'"""
    test += "\npython3 -I -c " + shlex.quote(
        f"import sys,os;sys.path.insert(0,os.getcwd());import {mod} as m\n" + PYTHON[n]
    )
    return script, pub, install, test

def _npm(script, root, row, n, v):
    data = {} if row["published"] else json.loads((root / "package.json").read_text())
    deps = row["deps"]
    if "build" in data.get("scripts", {}) or "prepack" in data.get("scripts", {}):
        script += "ln -s /tools/dev/node_modules node_modules\n"
    if "build" in data.get("scripts", {}):
        script += "npm run build\n"
    script += "npm pack --pack-destination /tmp/dist\n"
    pub = "/deps/" + n + ".tgz"
    install = 'npm install --no-package-lock --ignore-scripts --offline "$artifact" ' + " ".join(
        "/deps/" + x + ".tgz" for x in sorted(deps)
    )
    test = f"""node --input-type=module -e 'import fs from "node:fs"; const m=await import("{n}"); if (!Object.keys(m).length||JSON.parse(fs.readFileSync("node_modules/{n}/package.json")).version!=="{v}") throw Error("bad entry");console.log(Object.keys(m).slice(0,4))'"""
    if n == "type-fest":
        test = """echo "import type {JsonValue} from 'type-fest'; const x: JsonValue = [true, 7];" >consumer.ts
/tools/dev/node_modules/.bin/tsc --noEmit --strict --target es2022 --moduleResolution node consumer.ts"""
    else:
        test += "\nnode --input-type=module -e " + shlex.quote(
            f'const m=await import("{n}");const f=m.default??m;if(!('
            + JS[n]
            + '))throw Error("functional assertion failed")'
        )
    return script, pub, install, test
