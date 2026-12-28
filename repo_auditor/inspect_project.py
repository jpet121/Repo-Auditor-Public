from operator import attrgetter
from functools import partial
from collections import Counter,defaultdict
from itertools import chain,pairwise
import unicodedata,ntpath,ast,fnmatch,hashlib,json,os,re,stat,subprocess,sys
from pathlib import Path
from repo_auditor import discovery as info

def digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()

def need(ok,msg):
    if not ok: raise ValueError(msg)

def skip(path,key,exclusions):
    return path.is_symlink() or path.is_junction() or path.name.lower()=='.git' or any(fnmatch.fnmatchcase(key,p) for p in exclusions)

def capture_file(path,root):
    need(path.parent==root or path.is_relative_to(root),'Outside project')
    st=path.lstat()
    if stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=32000000:
        return dict(size=st.st_size,mode=stat.S_IMODE(st.st_mode),sha256=hashlib.sha256(path.read_bytes()).hexdigest(),mtime=st.st_mtime_ns)

def collect(root,exclusions=(),cancel=bool):
    need(all((root.is_dir(),root.resolve()==root.absolute())),'Choose a regular folder without links')
    files={};folders=[];gaps=set()
    def fail(e):raise e
    for folder,dirs,names in root.walk(on_error=fail):
        prefix='/'.join((*folder.relative_to(root).parts,''))
        children=set(dirs)
        for n in dirs+names:
            if cancel():raise InterruptedError
            p=folder/n;k=prefix+n
            if skip(p,k,exclusions):
                children.discard(n)
                gaps.add(k)
                continue
            if n in children:folders.append(k);continue
            if row:=capture_file(p,root):files[k]=row
            else:gaps.add(k)
        dirs[:]=sorted(children)
    meta=root/'.git'
    if all((meta.is_dir(follow_symlinks=False),not meta.is_junction())):gaps.discard('.git')
    return dict(sorted(files.items())),sorted(folders),sorted(gaps)

def available_modules(root,files):
    if {'pyproject.toml','requirements.txt','setup.py'}&files.keys():return None
    local={Path(k).stem for k in files}|{k.partition('/')[0] for k in files}
    if 'modules.txt' in files:
        local.update((root/'modules.txt').read_text('utf8','replace').split())
    return local|sys.stdlib_module_names

def check_import(node,uses,available,flag):
    for a in node.names:
        if a.name!='*' and (a.asname or a.name.split('.')[0]) not in uses:flag('Unused import',node.lineno,a.name)
    if available is not None:
        for name in sorted(set(info.imports([node]))-available):flag('Dependency',node.lineno,name)

def python_review(text,row,available,flag):
    try:tree=ast.parse(text)
    except SyntaxError as e:
        flag('Syntax',e.lineno)
        info.local_settings(text,row,flag)
        return []
    groups=defaultdict(list)
    imports=[];bodies=[]
    for node in ast.walk(tree):
        groups[type(node)].append(node)
        if isinstance(node,(ast.Import,ast.ImportFrom)):imports.append(node)
        if isinstance(node,ast.stmt):bodies.extend(map(vars(node).get,('body','orelse','finalbody')))
    info.code_facts(tree,row,imports+groups[ast.Call]+groups[ast.Subscript])
    info.local_settings(text,row,flag,groups[ast.Compare])
    uses=set(map(attrgetter('id'),groups[ast.Name]))
    for node in imports:check_import(node,uses,available,flag)
    stops=(ast.Return,ast.Raise,ast.Break,ast.Continue)
    for a,b in chain.from_iterable(map(pairwise,filter(list.__instancecheck__,bodies))):
        if isinstance(a,stops):flag('Unreachable',b.lineno)
    return list(filter(str.__instancecheck__,map(attrgetter('value'),groups[ast.Constant])))

CREDENTIAL_PATTERN=re.compile(r'gh[pousr]_\w{12}|github_(?:pat|oauth)_|AKIA[A-Z0-9]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:password|token|cookie|secret|api_key)["\x27]?\s*[:=]\s*["\x27]?[\w./+-]{6}|://[^/\s:]+:[^/\s]+@',re.I)
PERSON=re.compile(r'[/\\](?:users|home)[/\\][\w.-]+|linkedin\.com/in/|192\.168\.\d+\.\d+|\+\d[\d -]{9,}|(?<=[\w.+-])@[\w.-]+\.\w+',re.I)
def mask(s):
    return 'masked-'+digest(s)[:12] if PERSON.search(s) or CREDENTIAL_PATTERN.search(s) or any(ord(c)<32 for c in s) else s

def text_review(text,flag):
    for label,regex in [('Credential risk',CREDENTIAL_PATTERN),('Personal data',PERSON),('Conflict',re.compile('^<<<<<<< ',re.M)),('Incomplete',re.compile(r'\bTODO\b|\bFIXME\b|^\s*#\s*(?:def |class )',re.M))]:
        m=regex.search(text)
        if m:flag(label,text.count('\n',0,m.start())+1)

def classify(key,flag,raw=b''):
    roles=[]
    if any((ntpath.isreserved(key),'\\' in key,':' in key)):flag('Nonportable path')
    for label,pattern in [('Temporary',r'__pycache__|\.pytest_cache|\.mypy_cache|\.DS_Store|Thumbs.db|\.py[co]$|~$'),('Historical',r'(^|/)(archive|old|backup|obsolete|prototype|legacy)([./_-]|$)|\.(old|bak)$')]:
        if re.search(pattern,key,re.I):roles.append(label);flag(label)
    if re.search('readme|license|notice|copying|test|plugin|fixture|hook|migration|template|skill|route',key,re.I):roles.append('Protected')
    if key.lower().endswith('.md'):roles.append('Documentation')
    if key.rpartition('/')[2]=='.env.example':
        private=not re.fullmatch(rb'(?:[A-Za-z_]\w*=\r?\n)*(?:[A-Za-z_]\w*=)?',raw)
    else:
        private=re.search(r'credential|id_rsa|\.(key|log|pem|db|sqlite3?|pfx)$|history|session|\.env(?:\.|$)',key,re.I)
    if private:flag('Private file')
    return roles

def review(root,key,files,available,flag):
    path=root/key;row=files[key];raw=path.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==row['sha256'],'File changed')
    roles=classify(key,flag,raw)
    suffix=path.suffix.lower()
    if any((b'\0' in raw,suffix in ('.png','.jpeg','.jpg','.pdf','.docx','.zip','.xlsx'))):
        return roles+['Binary review']
    text=raw.decode('utf8','replace')
    text_review(text,flag)
    info.configuration(path,text,row,flag)
    if raw.startswith(b'#!') and any((b'\r\n' in raw,all((os.name=='posix',not row['mode']&73)))):flag('Launcher')
    if suffix in ('.py','.pyw'):
        literals=python_review(text,row,available,flag)
        row['names']=map(os.path.basename,filter(lambda v:len(v)<512,literals))
        roles.append('Source')
    elif '.' in text:row['names']=re.findall(r'[\w.-]+',text)
    if 'Documentation' in roles:
        info.document(text,row,flag)
        row['links']=sorted(info.links(root,key,text,files,flag))
    return roles

def inventory(root,exclusions=(),cancel=bool):
    files,folders,gaps=collect(root,exclusions,cancel)
    result=dict(modified=[],staged=[],untracked=[])
    meta=root/'.git'
    if meta.is_dir(follow_symlinks=False) and not meta.is_junction():
        cmd=['git','--no-optional-locks','-c','core.fsmonitor=false','-C',str(root)]
        def listed(*args):
            raw=subprocess.check_output(cmd+list(args)+['-z'],timeout=20)
            return [os.fsdecode(v) for v in raw.split(b'\0') if v]
        result.update(modified=listed('ls-files','-m'),staged=listed('diff','--cached','--name-only','--no-ext-diff','--no-textconv'),untracked=listed('ls-files','-o','--exclude-standard'))
    return digest([str(root),files,folders,gaps,result,exclusions]),files,folders,gaps,result

def scan(root,exclusions=(),cancel=bool):
    root=Path(os.path.abspath(root))
    identity,files,folders,gaps,git=inventory(root,exclusions,cancel)
    available=available_modules(root,files)
    issues={};seen=set();names=defaultdict(set);refs=set()
    normalize=partial(unicodedata.normalize,'NFC')
    counts=Counter(map(normalize,map(str.casefold,chain(files,folders))))
    def emit(k,label,line=0,detail=''):
        identifier=digest([k,label,line,detail])
        item=dict(id=identifier,path=k,category=label,line=line,approval='pending')
        if label=='Broken link':
            item['target']='masked-'+identifier[:12] if re.search('[?%]',detail) else mask(detail)
        issues[identifier]=item
    for k,r in files.items():
        if cancel():raise InterruptedError
        r['roles']=review(root,k,files,available,partial(emit,k))
        refs.update(r.get('links',[]))
        for name in r.pop('names',[]):names[name.casefold()].add(k)
        if r['sha256'] in seen:emit(k,'Duplicate');r['roles'].append('Duplicate')
        seen.add(r['sha256'])
        if counts[normalize(k.casefold())]>1:emit(k,'Case collision')
    if names:refs.update(filter(lambda k:names[os.path.basename(k).casefold()]-{k},files))
    refs.update(filter(re.compile(r'\.py$').search,files))
    for k in info.compare_versions(files):emit(k,'Version mismatch')
    need(identity==inventory(root,exclusions,cancel)[0],'Source changed')
    return dict(snapshot=identity,files=files,folders=folders,gaps=gaps,findings=list(issues.values()),exclusions=list(exclusions),references=sorted(refs),facts=info.facts(files),vcs=git,untracked=git['untracked'],execution='Unverified',publication='Blocked')
