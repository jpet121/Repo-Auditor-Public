from repo_auditor import privacy as privacy_rules
import csv,html,json,os,re,shutil,stat,zipfile,ntpath,unicodedata
from repo_auditor.publish_review import compare
from pathlib import Path
from repo_auditor.inspect_project import digest,scan,need,mask,collect,inventory
from repo_auditor.transactions import outside,stage,exclusive,save,load

def manifest(report):
    return {k:[v['sha256'],v['mode']] for k,v in report['files'].items()}

def index_issues(data):
    groups={}
    for f in data['findings']:groups.setdefault(f['path'],[]).append(f)
    return groups

def safe_name(key):
    need(key and '\\' not in key and ':' not in key and not ntpath.isreserved(key) and all(s.lower() not in ('','.','..','.git') for s in key.split('/')),'Unsafe file name')
    return key

def archive_paths(members,target,strip):
    prefix=set();seen={};paths=[];size=0
    need(target is None or target.resolve()==target.absolute(),'Linked destination')
    need(len(members)<=100000,'Too many entries')
    for m in members:
        need(m.orig_filename==m.filename,"Archive name was normalized")
        key=safe_name(m.filename.removesuffix('/'))
        size+=m.file_size
        need(all((size<=512000000,m.file_size<=32000000,not stat.S_ISLNK(m.external_attr>>16))),'Unsupported archive entry')
        if strip:
            top,_,key=key.partition('/');prefix.add(top)
            need(len(prefix)==1 and any((key,m.is_dir())),'Expected a single parent')
            if not key:continue
        folded=unicodedata.normalize('NFC',key.casefold())
        need(folded not in seen,'Conflicting paths')
        seen[folded]=m.is_dir()
        paths.append((m,key))
    for k in seen:
        for parent in Path(k).parents:need(seen.get(parent.as_posix(),True),'Conflicting entry')
    return paths

def unpack(archive,target,strip=False):
    with zipfile.ZipFile(archive) as z,stage(target) as folder:
        for m,k in archive_paths(z.infolist(),folder,strip):
            p=folder/k
            if m.is_dir():p.mkdir(parents=True,exist_ok=True);continue
            p.parent.mkdir(parents=True,exist_ok=True)
            with p.open('xb') as out:out.write(z.read(m))
            if os.name=='posix' and m.create_system==3:p.chmod((m.external_attr>>16)&0o777)

POLICIES={'Conservative':set(),'Standard':{'Historical'},'Distribution':{'Historical','Private file'},
          'Aggressive':{'Historical','Duplicate'},'Custom':{'Historical','Duplicate'}}

def eligible(report,policy):
    choices=POLICIES[policy]|{'Temporary'}
    result=[]
    for key,group in index_issues(report).items():
        if key in report['references'] or 'Protected' in report['files'][key]['roles']:continue
        if any(f['approval'] in ('reject','defer') for f in group):continue
        if any(f['category'] in choices for f in group):result.append(key)
    return sorted(result)

def approve(root,report,policy,selected,destination):
    outside(root,destination)
    need(not report["gaps"],"Complete the inventory first")
    need(policy in POLICIES,'Unknown policy')
    need(policy!='Distribution' or not report.get('private'),'Private checkout')
    need(set(selected)<=set(eligible(report,policy)),'Protected selection')
    return dict(source=str(root.absolute()),dest=str(destination.absolute()),snapshot=report['snapshot'],omit=sorted(set(selected)),policy=policy,private=report.get('private',False))

def copy_verified(root,target,report,omit):
    target.mkdir()
    for k in report['folders']:(target/safe_name(k)).mkdir(parents=True,exist_ok=True)
    expected=manifest(report)
    for k in omit:expected.pop(k,None)
    for k in expected:
        p=root/safe_name(k)
        need(p.absolute()==p.resolve() and p.is_file(),'File changed')
        shutil.copy2(p,target/k)
    verify_copy(target,expected,report['folders'])

def verify_copy(root,expected,folders):
    files,dirs,gaps=collect(root)
    need(not gaps and dirs==folders and manifest(dict(files=files))==expected,'Copy changed')

def settings(report,policy='Distribution'):
    return {k for k in report['files'] if Path(k).name=='.env' and policy=='Distribution'}

def create(plan,approval,check=None):
    root=Path(plan['source']);dest=Path(plan['dest'])
    with exclusive(root,dest),stage(dest) as work:
        need(digest(plan)==approval,'Approval changed')
        d=scan(root)
        need((d['snapshot'],d['gaps'])==(plan['snapshot'],[]),'Rescan the complete source')
        omit=plan['omit'];release=plan['policy']=='Distribution'
        need(set(omit)<=set(eligible(d,plan['policy'])),'Review omissions again')
        project=work/'project'
        copy_verified(root,work/'private-backup',d,[])
        copy_verified(root,project,d,omit)
        if release:
            need(not plan['private'],'Private checkout')
            from repo_auditor.portfolio import templates
            templates(root,d,project,omit)
        current=scan(project)
        need(not (release and health(current)['vetoes']),'Resolve privacy issues before distribution')
        if check:need(check(project) is True,'Regression')
        record=dict(plan=plan,original=manifest(d),manifest=manifest(current),folders=d['folders'],approval=approval)
        if release:
            shutil.make_archive(str(work/'release'),'zip',project)
            safe=list(filter(re.compile(r'[\w ./-]+').fullmatch,omit))
            record['manual_export_review']=sorted(set(omit)-set(safe))
            rules=[json.dumps('/'+k,ensure_ascii=False)+' export-ignore\n' for k in safe]
            (work/'proposed.gitattributes').write_text(''.join(rules),encoding='utf8')
        save(work/'recovery.json',record)
        verified(work)
        need(inventory(root)[0]==d['snapshot'],'Source changed')
    return record

def verified(op):
    rec=load(op/'recovery.json')
    need(digest(rec['plan'])==rec['approval'],'Changed approval')
    verify_copy(op/'project',rec['manifest'],rec['folders'])
    verify_copy(op/'private-backup',rec['original'],rec['folders'])
    if rec['plan']['policy']=='Distribution':need(not compare(op/'release.zip',rec['manifest'],rec['folders']),'Archive changed')
    return rec

def restore(root,operation,destination,selected=None):
    rec=verified(operation)
    if root is None:root=Path(rec['plan']['source'])
    need(str(root.absolute())==rec['plan']['source'],'Wrong source')
    outside(root,destination);outside(operation,destination)
    backup=operation/'private-backup'
    keep=set(rec['plan']['omit'])
    if selected is not None:need(set(selected)<=keep,'Invalid selection')
    remain=[] if selected is None else sorted(keep-set(selected))
    data=scan(backup)
    plan=approve(backup,data,rec['plan']['policy'] if remain else 'Standard',remain,destination)
    return create(plan,digest(plan))

def health(data):
    veto, actionable, blockers = _categories(data)
    inventory, housekeeping, cleanliness = _cleanliness_score(blockers, data)
    privacy = not any((veto, data["gaps"])) and all(
        "Binary review" not in v["roles"] for v in data["files"].values()
    )
    docs, targets = _documentation_links(data)
    valid, broken, unknown, documentation = _documentation_score(actionable, docs, targets)
    test, passed, bound = _test_binding(data)
    parts = dict(
        cleanliness=cleanliness,
        privacy=15 * privacy,
        documentation=documentation,
        execution=passed * 25 + bound * 10,
    )
    return dict(
        score=round(sum(parts.values()), 2),
        components=parts,
        static_score=round(sum(parts.values()) - parts["execution"], 2),
        inventory_checks=dict(
            entries=inventory, flagged=len(housekeeping), gaps=len(data["gaps"]), blockers=sorted(blockers)
        ),
        documentation_targets=dict(resolved=valid, broken=broken, unverified=unknown),
        execution_status=test.get("status", "unverified")
        if test.get("snapshot") == data["snapshot"]
        else "unverified",
        privacy_summary=_privacy_counts(data),
        vetoes=sorted(veto),
        ready=False,
    )

def redact(obj):
    if isinstance(obj,dict):return {mask(k):redact(v) for k,v in obj.items()}
    if isinstance(obj,list):return list(map(redact,obj))
    return mask(obj) if isinstance(obj,str) else obj

def issue_label(f):
    label = f['category'] + (' · ' + f['kind'] if 'kind' in f else '')
    if 'reason_code' in f:
        label += ' · ' + f['reason_code']
    if 'copies' in f:
        label += f" ×{f['copies']} ({f['group'][:8]})"
    if 'target' in f:
        label += ' → ' + mask(f['target'])
    if f.get('context','source') != 'source':
        label += ' [' + f['context'] + ']'
    return label

def export(report,target):
    data=redact(dict(report,health=health(report)))
    text=json.dumps(data,indent=2,ensure_ascii=False)
    with stage(target) as p:
        for ext,body in [('json',text),('md','    '+text.replace('\n','\n    ')),('html','<meta charset=utf-8><h1>Private review</h1><pre>'+html.escape(text)+'</pre>')]:
            (p/f'report.{ext}').write_text(body,encoding='utf8')
        groups=index_issues(data)
        with (p/'report.csv').open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.writer(f);w.writerow(['Path','SHA256','Issues'])
            for k,v in data['files'].items():
                w.writerow(["'"*k.lstrip().startswith(('=','+','-','@'))+k,v['sha256'],', '.join(map(issue_label,groups.get(k,[])))])
    return data['health']


def _cleanliness_score(blockers, data):
    housekeeping = {
        f["path"]
        for f in data["findings"]
        if f.get("priority") != "context" and f["category"] in {"Historical", "Temporary"}
    }
    inventory = len(data["files"]) + len(data["gaps"])
    clean_files = len(data["files"]) - len(housekeeping)
    cleanliness = round(15 * clean_files / inventory, 2) if inventory and not blockers else 0

    return inventory, housekeeping, cleanliness


def _documentation_links(data):
    docs = [
        r
        for k, r in data["files"].items()
        if k.lower().endswith(".md") and r.get("context") not in {"fixture", "test", "example", "generated"}
    ]
    targets = {}
    for row in docs:
        for key, status in row.get("link_checks", {}).items():
            if key not in targets or status == "broken":
                targets[key] = status

    return docs, targets


def _documentation_score(actionable, docs, targets):
    valid = sum(status == "ok" for status in targets.values())
    broken = sum(status == "broken" for status in targets.values())
    unknown = len(targets) - valid - broken
    # Reserve full marks for a complete check. No local links is not a defect.
    documentation = 10 if docs and "Broken link" not in actionable else 0
    if targets:
        documentation = round(10 * valid / len(targets), 2)

    return valid, broken, unknown, documentation


def _test_binding(data):
    test = data.get("test", {})
    passed = test.get("snapshot") == data["snapshot"] and test.get("status") == "passed"
    bound = passed and any(
        r.get("sha256") == test.get("test_hash") for r in data["files"].values() if test.get("test_hash")
    )

    return test, passed, bound


def _privacy_counts(data):
    return {
        k: sum(f["category"] == k for f in data["findings"])
        for k in sorted(privacy_rules.VETO | {privacy_rules.PUBLIC, privacy_rules.CONTEXT})
    }


def _categories(data):
    labels = {f["category"] for f in data["findings"]}
    veto = labels & privacy_rules.VETO
    actionable = {f["category"] for f in data["findings"] if f.get("priority") != "context"}
    blockers = actionable.intersection({"Conflict", "Syntax"})

    return veto, actionable, blockers
