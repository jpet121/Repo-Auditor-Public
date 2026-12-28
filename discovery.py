import ast,json,re,sys
from pathlib import Path
from urllib.parse import unquote

def imports(nodes):
    for n in nodes:
        if isinstance(n,ast.Import):
            for a in n.names: yield a.name.partition('.')[0]
        if isinstance(n,ast.ImportFrom) and n.module and not n.level:
            yield n.module.split('.')[0]

def symbol(node):
    parts=[]
    while isinstance(node,ast.Attribute):
        parts.append(node.attr)
        node=node.value
    if not isinstance(node,ast.Name):return ''
    return '.'.join([node.id,*reversed(parts)])

def environment_call(n):
    return isinstance(n,ast.Call) and symbol(n.func) in ('os.getenv','os.environ.get','getenv')

def dev_commands(nodes):
    for n in nodes:
        match n:
            case ast.Call(func=f,args=[arg,*_]) if symbol(f).startswith('subprocess.'):
                if isinstance(arg,(ast.List,ast.Tuple)) and arg.elts:arg=arg.elts[0]
                v=getattr(arg,'value',None)
                if isinstance(v,str) and v.strip():yield v.split()[0]

def code_facts(tree,row,nodes=None):
    if nodes is None:nodes=list(ast.walk(tree))
    names=set()
    for n in nodes:
        arg=None
        if environment_call(n) and n.args: arg=n.args[0]
        if isinstance(n,ast.Subscript) and symbol(n.value)=='os.environ':arg=n.slice
        match arg:
            case ast.Constant(value=str(v)):names.add(v)
    row.update(environment=sorted(names),commands=sorted(set(dev_commands(nodes))),imports=sorted(set(imports(nodes))))

def document(text,row,flag):
    titles=re.findall(r'^#+\s+(.+)',text,re.M)
    if len(titles)!=len(set(titles)):flag('Repeated heading')
    row['purpose_line']=next((i for i,s in enumerate(text.splitlines(),1) if s.strip() and not s.startswith('#')),None)
    v=re.search(r'\bv?(\d+\.\d+\.\d+)',' '.join(titles))
    if v:row['document_version']=v[1]

def valid_target(root,path,fragment,files):
    if path not in files:return False
    if not fragment:return True
    headings=re.findall(r'^#+ +(.+)',(root/path).read_text('utf8','replace'),re.M)
    return fragment in {re.sub(r'[^\w -]','',h.lower()).replace(' ','-') for h in headings}

def links(root,key,text,files,flag):
    refs=set()
    for i,line in enumerate(text.splitlines(),1):
        for url in re.findall(r'\]\(([^)]+)\)',line):
            if re.match(r'\w+:|//',url):continue
            path,_,anchor=unquote(url).partition('#')
            target=(root/key).parent/path if path else root/key
            try: name=target.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:name=''
            if name in files:refs.add(name)
            if not valid_target(root,name,anchor,files):flag('Broken link',i,url)
    return refs

def compare_versions(files):
    versions={r['document_version'] for r in files.values() if 'document_version' in r}
    for k,r in files.items():
        if versions and 'version' in r and r['version'] not in versions:yield k

FEATURE=re.compile('enable_|feature_|disable_',re.I)

def declarations(key,text,row):
    if key.endswith('.json'):
        try:data=json.loads(text)
        except ValueError:row['invalid_manifest']=True;return
        if isinstance(data,dict):
            if isinstance(data.get('version'),str):row['version']=data['version']
            row['flags']=list(filter(FEATURE.match,data))
    if key.endswith('requirements.txt'):
        row['pins']=re.findall(r'^([\w.-]+)==(\S+)',text,re.M)

def configuration(path,text,row,flag):
    declarations(path.name,text,row)
    if path.name.endswith('.env'):
        flag('Private file')
        row['settings']=re.findall(r'^([A-Za-z_]\w*)=',text,re.M)
        row['flags']=list(filter(FEATURE.match,row['settings']))

def local_settings(text,row,flag=None,nodes=None):
    if nodes is None:
        try:nodes=ast.walk(ast.parse(text))
        except SyntaxError:pass
    lines=set()
    if nodes is None:
        regex=r"""(?m)^.*?\b(?:login|username|account|user)\s*==\s*['"]"""
        lines.update(text.count('\n',0,m.start())+1 for m in re.finditer(regex,text))
    else:
        for n in nodes:
            match n:
                case ast.Compare(left=ast.Name(id='login'|'user'|'username'|'account'),
                                 ops=[ast.Eq(),*_],comparators=[ast.Constant(value=str()),*_]):
                    lines.add(n.lineno)
    row['account_assumptions']=sorted(lines)
    if flag:
        for i in row['account_assumptions']:flag('Account assumption',i)

def resources(files,imported):
    local={Path(k).stem for k in files} if imported else set()
    return dict(external_imports=sorted(set(imported)-sys.stdlib_module_names-local),
                licenses=sorted(filter(re.compile('license|notice|copying',re.I).search,files)))

def values(files,k):
    return {v for row in files.values() for v in row.get(k,[])}

def readiness(files,result):
    env=values(files,'environment')
    settings=values(files,'settings')
    result.update(unconfirmed_settings=sorted(settings-env),undocumented_environment=sorted(env-settings),
                  feature_flags=sorted(values(files,'flags')),development_tools=sorted(values(files,'commands')))

def facts(files):
    pins={}
    for row in files.values():
        for k,v in row.get('pins',[]):pins.setdefault(k,set()).add(v)
    result=resources(files,values(files,'imports'))
    result['version_conflicts']=sorted(k for k in pins if len(pins[k])>1)
    readiness(files,result)
    return result
