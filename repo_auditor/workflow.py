import json,re,subprocess,time
from repo_auditor import delivery
from pathlib import Path
from repo_auditor.transactions import stage,save,load,outside
from repo_auditor.delivery import approve,create,verified,manifest,digest,need,inventory

# Preserve the settings lookup for callers of the workflow API.
settings=delivery.settings

def prepare(root,report,policy,selected,dest,days,tested):
    need(1<=days<=3650,'Choose 1 to 3650 days')
    plan=approve(root,report,policy,selected,dest)
    path=dest.with_name(dest.name+'.review')
    with stage(path) as p:
        save(p/'plan.json',dict(plan=plan,approval=digest(plan),tested=tested,expires=time.time()+86400*days))
        save(p/'retention.json',dict(days=days,automatic_deletion=False))
    return path/'plan.json'

def continue_operation(file,check=None):
    job=load(file);plan=job['plan'];dest=Path(plan['dest'])
    need(time.time()<job['expires'] and job['approval']==digest(plan),'Renew approval')
    need(inventory(Path(plan['source']))[0]==plan['snapshot'],'Source changed')
    if dest.exists():
        rec=verified(dest);need(rec['plan']==plan,'Different operation');return rec
    need(not job['tested'] or check is not None,'Test required')
    return create(plan,job['approval'],check)

def regression(operation):
    verified(operation)
    return dict(status='passed',scope='copy integrity')

def signature(report):
    need(not report.get('private') and not report['gaps'],'Only complete public inventories')
    return digest(manifest(report))

def contract(report,entry,root=None):
    identity=signature(report)
    if root:need(inventory(root,report['exclusions'])[0]==report['snapshot'],'Rescan changed project')
    if entry is None:
        need(not any(k.endswith('.py') for k in report['files']),'Select the expected test')
        return dict(version=1,manifest=identity)
    need(entry in report['files'] and entry.endswith('.py'),'Select a project Python test')
    spec=dict(version=2,manifest=identity,folders=digest(report['folders']),test=entry,test_hash=report['files'][entry]['sha256'],options=['-I','-B'])
    return dict(spec,request=digest(spec))

def runner_request(root,report,target,entry=None):
    outside(root,target)
    request=contract(report,entry,root)
    with stage(target) as p:save(p/'runner.json',request)
    report['runner_entry']=entry

def evidence(report,path=None,reply=None,entry=None,root=None):
    data=load(path) if path else reply
    expected=contract(report,entry or report.get('runner_entry'),root)
    need(isinstance(data,dict) and all(data.get(k)==v for k,v in expected.items()),'Evidence mismatch')
    need(data.get('status') in ('passed','failed','blocked') and data.get('system') in ('Linux','Windows','Darwin'),'Evidence mismatch')
    status=data['status'] if 'test' in expected else 'unverified'
    return dict(expected,system=data['system'],status=status,origin='provided')

def remote(report,host,entry=None):
    need(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]*',host),'Check SSH alias')
    spec=contract(report,entry)
    payload=json.dumps(spec).encode().hex() if entry else spec['manifest']
    command=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',host,'repo-auditor-runner',payload]
    result=subprocess.run(command,capture_output=True,timeout=90,check=True)
    return evidence(report,reply=json.loads(result.stdout),entry=entry)
