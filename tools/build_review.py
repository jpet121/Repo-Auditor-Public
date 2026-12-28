"""Optional adapter for a separately installed Build Quality and Cleanup engine."""
from pathlib import Path
import json,os,platform,subprocess,sys
from repo_auditor.transactions import outside,save
from repo_auditor.inspect_project import need

def self_scope(project):
    entries=[]
    for path in sorted(project.rglob('*')):
        relative=path.relative_to(project)
        if not path.is_file() or any(part.startswith(".") for part in relative.parts[:-1]):
            continue
        if relative.as_posix()=='app.py':
            kind='executable'
        elif relative.parent==Path('tests') and path.match('test_*.py'):
            kind='test'
        elif path.suffix in (".md",".txt") or path.name==".gitignore":
            kind='resource'
        else:
            continue
        entries.append(dict(path=relative.as_posix(),kind=kind,configs=['desktop']))
    suite=dict(id='cli-integration',cwd='.',argv=[sys.executable,'-B','-m','unittest','discover','-s','tests','-v'])
    facts=dict(platform=platform.system(),python_version=platform.python_version())
    return dict(version=1,maintained=['**/*'],protected=[],entrypoints=entries,
                configurations=[dict(id='desktop',facts=facts,tests=[suite])],
                document_globs=['**/*.md','**/*.txt'],embedded_prose=[],
                pointer_forms=['markdown-reference','file-hardlink'],readable_external=[])

def review(project,target,scope,mode):
    outside(project,target)
    need(mode in ('python','mixed','rust'),'Select a supported mode')
    location=os.environ.get('REPO_AUDITOR_BUILD')
    need(location,'Set REPO_AUDITOR_BUILD to the trusted external engine directory')
    engine=Path(location).resolve()
    need((engine/'audit.py').is_file(),'Missing external audit.py')
    target=target.absolute();target.mkdir()
    save(target/'scope.json',scope)
    args=['--project',project.resolve(),'--mode',mode,'--scope',target/'scope.json','--runs-dir',target]
    for action in ('audit','verify'):
        r=subprocess.run([sys.executable,'-B',engine/'audit.py',action,*args],capture_output=True,timeout=300,cwd=engine)
        (target/(action+'.json')).write_bytes(r.stdout)
        (target/(action+'.status')).write_text(str(r.returncode))
        need(r.returncode in (0,1,2),r.stderr.decode(errors='replace'))
        result=json.loads(r.stdout)
        args=['--run',result['ledger'],'--summary']
    return result

if __name__=='__main__':
    root=Path(__file__).resolve().parents[1]
    if len(sys.argv)!=2:raise SystemExit('Usage: python -B -m tools.build_review NEW_OUTPUT')
    try:
        result=review(root,Path(os.path.abspath(sys.argv[1])),self_scope(root),'python')
    except (ValueError,OSError) as error:
        raise SystemExit(str(error))
    print(result['compliance_status'])
    if result['compliance_status']!='pass':raise SystemExit(1)
