import html
from contextlib import nullcontext
from repo_auditor.delivery import health,mask,need,inventory,settings
from repo_auditor.transactions import outside,stage,save

def templates(root,data,target,omit=None):
    outside(root,target)
    need(inventory(root)[0]==data['snapshot'],'Source changed')
    keys=settings(data)
    if omit is not None:keys.intersection_update(omit)
    with stage(target) if omit is None else nullcontext(target) as p:
        for k in keys:
            q=p/(k+'.example')
            q.parent.mkdir(parents=True,exist_ok=True)
            lines=[s+'=' for s in data['files'][k].get('settings',[])]
            if q.exists():
                need(q.read_text(encoding='utf8').splitlines()==lines,f'Check conflicting template: {k}.example')
                continue
            with q.open('x',encoding='utf8') as f:f.writelines(map('{}\n'.format,lines))

def suite(data):
    if data.get('private'):return {}
    test=data.get('test',{})
    ok=test.get('status')=='passed' and test.get('snapshot')==data['snapshot']
    return {'RepoBrief':dict(verified=ok),'LinkedInStudio':dict(verified_tests=ok)}

def portfolio(root,data,path,projects):
    outside(root,path)
    rows=[];active=None
    for name,(source,d) in projects.items():
        outside(source,path)
        if d.get('private'):continue
        rows.append(dict(name=mask(name),**health(d)))
        if source==root and d['snapshot']==data['snapshot']:active=d
    with stage(path) as p:
        save(p/'portfolio.json',dict(projects=rows))
        if active and not data.get('private'):save(p/'suite.json',suite(active))
        (p/'index.html').write_text('<meta charset=utf-8><h1>Project scores</h1>'+''.join(f"<p>{html.escape(r['name'])} {r['score']}/75 · static {r['static_score']}/40 · execution {html.escape(r['execution_status'])} · {r['documentation_targets']['unverified']} unverified documentation targets</p>" for r in rows),encoding='utf8')
