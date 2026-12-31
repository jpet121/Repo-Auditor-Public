"""Opt-in offline documentation build for trusted projects and Python tools."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from repo_auditor.delivery import copy_verified, scan
from repo_auditor.evidence_checks import BuiltSite
from repo_auditor.inspect_project import inventory, need
from repo_auditor.transactions import outside


def build(root, config, dependencies, output):
    need(sys.platform=='linux' and os.getuid()!=0,'Use a non-root Linux host with Bubblewrap')
    root = root.absolute()
    output = output.absolute()
    outside(root, output)
    need(not output.exists(), 'Choose a new report directory')
    report = scan(root)
    need(not report['gaps'],'Use a complete source copy with no linked files or gaps')
    need(config.as_posix() in report['files'], 'Select a configuration inside the project')
    cmd,paths = _sandbox(dependencies, root)
    prefix,workdir,engine = _doc_engine(config)
    env = dict(PATH='/usr/bin',HOME='/home',LANG='C.UTF-8',PYTHONPATH=':'.join(paths),
               PYTHONDONTWRITEBYTECODE='1',NO_COLOR='1')
    with tempfile.TemporaryDirectory() as temp:
        project = Path(temp)/'input'
        site = Path(temp)/'site'
        site.mkdir()
        copy_verified(root,project,report,[])
        cmd += ['--bind',str(project),'/project','--bind',str(site),'/generated',
                '--chdir',workdir,'/usr/bin/python3','-sB',*engine]
        output.mkdir(mode=0o700)
        log = output/'build.log'
        with log.open('xb') as stream:
            result = subprocess.run(cmd,env=env,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT)
        need(inventory(root)[0]==report['snapshot'],'Original source changed, discard build evidence')
        body=log.read_bytes()
        record=dict(snapshot=report['snapshot'],config=config.as_posix(),exit_code=result.returncode,
                    log_sha256=hashlib.sha256(body).hexdigest(),error_lines=sum(b'ERROR' in line for line in body.splitlines()),
                    warning_lines=sum(b'WARNING' in line for line in body.splitlines()))
        if result.returncode==0:
            record['site']=BuiltSite(site).report(report,prefix)
        (output/'build.json').write_text(json.dumps(record,indent=2),encoding='utf8')
        print('Build exit',result.returncode,'error lines',record['error_lines'],'warnings',record['warning_lines'])
        return result.returncode or (2 if record['error_lines'] else 0)


def _sandbox(dependencies, root):
    cmd = ['/usr/bin/timeout','-k','5','180','/usr/bin/prlimit','--as=3221225472',
           '--fsize=134217728','--cpu=150','--nofile=512','--','/usr/bin/bwrap',
           '--die-with-parent','--new-session','--unshare-all','--cap-drop','ALL',
           '--ro-bind','/usr','/usr','--symlink','usr/lib','/lib','--symlink','usr/lib64','/lib64',
           '--symlink','usr/bin','/bin','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--dir','/home']
    paths = ['/project/src','/project']
    for i,directory in enumerate(dependencies):
        path=directory.absolute()
        need(path.is_dir() and path.resolve()==path,'Select unlinked Python dependency folders')
        outside(root,path)
        dest = '/tools'+str(i)
        cmd += ['--ro-bind',str(path),dest]
        paths.append(dest)

    return cmd,paths


def _doc_engine(config):
    if config.name == "conf.py":
        prefix = config.parent
        workdir = "/project"
        engine = ["-m", "sphinx", "-q", "-b", "html", str(prefix), "/generated"]
    else:
        need(config.suffix in {".yaml", ".yml"}, "Choose conf.py or a MkDocs YAML file")
        prefix = config.parent / "docs"
        workdir = str(Path("/project") / config.parent)
        engine = ["-m", "mkdocs", "build", "-f", config.name, "-d", "/generated"]

    return prefix, workdir, engine

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('project',type=Path)
    cli.add_argument('config',type=Path)
    cli.add_argument('output',type=Path)
    cli.add_argument('--dependencies',action='append',type=Path,default=[],required=True)
    args=cli.parse_args()
    sys.exit(build(args.project,args.config,args.dependencies,args.output))
