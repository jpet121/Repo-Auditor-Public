import json,tempfile,os
from contextlib import contextmanager
from pathlib import Path
from repo_auditor.inspect_project import scan,need,digest

def outside(root,dest):
    need(not dest.resolve().is_relative_to(root.resolve()) and dest.absolute()==dest.resolve(),'Choose a new destination outside the project')

@contextmanager
def stage(dest):
    need(not dest.exists(),'Choose a new destination')
    with tempfile.TemporaryDirectory(dir=dest.parent) as t:
        folder=Path(t)/'work'
        folder.mkdir(mode=0o700)
        yield folder
        need(not dest.exists(),'Choose a new destination')
        folder.rename(dest)

@contextmanager
def exclusive(root,dest):
    outside(root,dest)
    root=root.resolve()
    legacy=root.parent/('.audit-'+digest(str(root))[:20])
    if legacy.exists():raise FileExistsError(f'Check older operation lock: {legacy}')
    if os.name=='nt':
        import ctypes
        kernel=ctypes.WinDLL('kernel32',use_last_error=True)
        kernel.CreateMutexW.restype=ctypes.c_void_p
        name='Global\\RepoAuditor-'+digest(str(root).casefold())
        handle=kernel.CreateMutexW(None,False,name)
        error=ctypes.get_last_error()
        if not handle:raise ctypes.WinError(error)
        try:
            if error==183:raise BlockingIOError('Copy already running')
            yield
        finally:kernel.CloseHandle(ctypes.c_void_p(handle))
    else:
        import fcntl
        fd=os.open(root,os.O_RDONLY)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield
        finally:os.close(fd)

def save(path,data):
    with path.open('x',encoding='utf8') as f:json.dump(data,f,indent=2)

def load(path):
    need(path.resolve()==path.absolute(),'Unexpected link')
    return json.loads(path.read_bytes())

def decisions(report,ids,choice,reason):
    need(reason.strip() and choice in ('approve','reject','defer'),'Provide a decision and reason')
    byid={f['id']:f for f in report['findings']}
    need(set(ids)<=byid.keys(),'Unknown finding')
    for i in ids:byid[i].update(approval=choice,reason=reason)

def checkpoint(root,report,target):
    outside(root,target)
    with stage(target) as folder:save(folder/'review.json',dict(root=str(root.absolute()),report=report))

def resume(file):
    old=load(file);root=Path(old['root']);prior=old['report']
    current=scan(root,prior['exclusions'])
    current['private']=prior.get('private',False)
    matches={f['id']:f for f in prior['findings']}
    rows={f['id']:f for f in current['findings']}
    repeated=rows.keys()&matches.keys()
    if current['snapshot']==prior['snapshot']:
        for i in repeated:
            rows[i].update(approval=matches[i]['approval'],reason=matches[i].get('reason',''))
    current['trend']=dict(repeated=len(repeated))
    return root,current
