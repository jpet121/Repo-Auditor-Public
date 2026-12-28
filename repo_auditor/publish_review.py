import re,zipfile,hashlib,os
from repo_auditor.inspect_project import need,digest

def release_plan(operation,name,branch,head,description):
    need(re.fullmatch(r'[\w-]+/[\w.-]+',name) and branch and head and description,'Check release identity')
    from repo_auditor.delivery import verified
    record=verified(operation)
    need(record['plan']['policy']=='Distribution','Create a distribution copy')
    return dict(repository=name,branch=branch,head=head,description=description,tree=record['manifest'],folders=record['folders'])

def simulate(plan,approval,service):
    need(digest(plan)==approval and service['kind']=='local simulation','Review approval')
    need(service['public'] is True and service['writable'] is True and service['ci']==service['tests']=='passed','Check status')
    need(all(plan[k]==service[k] for k in ('repository','branch','head','tree')),'Identity changed')
    need(not compare(service['download'],plan['tree'],plan['folders']),'Archive changed')
    return dict(published=False,simulation='passed')


def compare(archive,expected,folders=None):
    from repo_auditor.delivery import archive_paths
    with zipfile.ZipFile(archive) as z:
        actual={};dirs=set()
        for m,k in archive_paths(z.infolist(),None,False):
            dirs.update(k[:part.start()] for part in re.finditer('/',k))
            if m.is_dir():dirs.add(k);continue
            mode=(m.external_attr>>16)&0o777
            if os.name=='nt':mode=0o666-0o222*(m.external_attr&1)
            actual[k]=[hashlib.sha256(z.read(m)).hexdigest(),mode]
    delta=dict.fromkeys(expected.keys()-actual.keys(),'missing')
    delta.update(dict.fromkeys(actual.keys()-expected.keys(),'extra'))
    for k in expected.keys()&actual.keys():
        if actual[k]!=expected[k]:delta[k]='changed'
    if folders is not None:delta.update(dict.fromkeys(map('{}/'.format,set(folders)^dirs),'folder mismatch'))
    return delta
