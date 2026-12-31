from repo_auditor import privacy
from repo_auditor.dynamic_review import dynamic_sites
from repo_auditor.review_rules import context, scoped_reads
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

def check_import(node, uses, available, flag, suppressed=False):
    if isinstance(node, ast.ImportFrom) and node.module == "__future__":
        return
    _check_aliases(flag, node, suppressed, uses)
    if available is not None:
        for name in sorted(set(info.imports([node])) - available):
            flag("Dependency", node.lineno, name)

def python_review(text, row, available, flag, raw=None):
    try:
        source = text if raw is None else raw
        tree = ast.parse(source)
    except SyntaxError as e:
        flag("Syntax", e.lineno or 0)
        info.local_settings(text, row, flag)
        return []
    try:
        compile(source, "<review>", "exec", dont_inherit=True)
    except SyntaxError as error:
        flag("Syntax", error.lineno or 0)
    groups, imports, bodies = _group_nodes(tree)
    info.code_facts(tree, row, imports + groups[ast.Call] + groups[ast.Subscript])
    info.local_settings(text, row, flag, groups[ast.Compare])
    uses = set(map(attrgetter("id"), groups[ast.Name]))
    reads = scoped_reads(tree, source)
    _runtime_sites(flag, row, tree)
    _review_imports(available, flag, imports, reads, text, uses)
    stops = (ast.Return, ast.Raise, ast.Break, ast.Continue)
    for a, b in chain.from_iterable(map(pairwise, filter(list.__instancecheck__, bodies))):
        if isinstance(a, stops):
            flag("Unreachable", b.lineno)
    return list(filter(str.__instancecheck__, map(attrgetter("value"), groups[ast.Constant])))

SECRET=re.compile(r'gh[pousr]_\w{12}|github_pat_|AKIA[A-Z0-9]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:password|token|cookie|secret|api_key)["\x27]?\s*[:=]\s*["\x27]?[\w./+-]{6}|://[^/\s:]+:[^/\s]+@',re.I)
PERSON=re.compile(r'[/\\](?:users|home)[/\\][\w.-]+|linkedin\.com/in/|192\.168\.\d+\.\d+|\+\d[\d -]{9,}|(?<=[\w.+-])@[\w.-]+\.\w+',re.I)
def mask(s):
    return 'masked-'+digest(s)[:12] if PERSON.search(s) or SECRET.search(s) or privacy.BEARER.search(s) or privacy.ASSIGN.search(s) or privacy.KEY.search(s) or any(ord(c)<32 for c in s) else s

def _marker_text(key, text):
    """Keep Python comments and code at their original line numbers."""
    if Path(key).suffix.lower() not in {".py", ".pyw", ".pyi"}:
        return text
    import io
    import tokenize

    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        return tokenize.untokenize(
            t._replace(string=re.sub(r"[^\r\n]", " ", t.string))
            if t.type in (tokenize.STRING, tokenize.FSTRING_MIDDLE) else t
            for t in tokens
        )
    except (tokenize.TokenError, SyntaxError, ValueError):
        return text


def text_review(text,flag,key='',files=None):
    # The original text-only API reports category and line without a file context.
    report = flag if key else lambda category, line, reason: flag(category, line)
    privacy.inspect_text(key,text,PERSON,SECRET,report,files)
    for label,regex in [('Conflict',re.compile('^<<<<<<< ',re.M)),('Incomplete',re.compile(r'\b(?:TODO|FIXME)\b|^\s*#\s*(?:def |class )',re.M))]:
        m=regex.search(_marker_text(key, text) if label == "Incomplete" and regex.search(text) else text)
        if m:flag(label,m.string.count('\n',0,m.start())+1)

def classify(key,flag,raw=b''):
    roles=[]
    if any((ntpath.isreserved(key),'\\' in key,':' in key)):flag('Nonportable path')
    for label,pattern in [('Temporary',r'__pycache__|\.pytest_cache|\.mypy_cache|\.DS_Store|Thumbs.db|\.py[co]$|~$'),('Historical',r'(^|/)(archive|old|backup|obsolete|prototype|legacy)([./_-]|$)|\.(old|bak)$')]:
        if re.search(pattern,key,re.I):roles.append(label);flag(label)
    if re.search('readme|license|notice|copying|test|plugin|fixture|hook|migration|template|skill|route',key,re.I):roles.append('Protected')
    if key.lower().endswith('.md'):roles.append('Documentation')
    policy = privacy.file_policy(key, raw)
    if policy == privacy.PUBLIC:
        flag(policy,0,'public key or certificate')
        roles.append('Protected')
    elif policy:
        flag(policy)
    return roles

def review(root, key, files, available, flag, site=None):
    path = root / key
    row = files[key]
    raw = path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == row["sha256"], "File changed")
    roles = classify(key, flag, raw)
    row["context"] = context(key, raw)
    python = path.suffix.lower() in (".py", ".pyw", ".pyi")
    if python and b"\0" in raw:
        flag("Syntax", 0)
    suffix = path.suffix.lower()
    if any((b"\0" in raw, suffix in (".png", ".jpeg", ".jpg", ".pdf", ".docx", ".zip", ".xlsx"))):
        _binary_markers(flag, raw)
        return roles + ["Binary review"]
    text = raw.decode("utf8", "replace")
    text_review(text, flag, key, files)
    info.configuration(path, text, row, flag)
    if raw.startswith(b"#!") and any((b"\r\n" in raw, all((os.name == "posix", not row["mode"] & 73)))):
        flag("Launcher")
    _review_names(available, flag, python, raw, roles, row, text)
    if "Documentation" in roles:
        info.document(text, row, flag)
        row["links"] = sorted(info.links(root, key, text, files, flag, site, row.setdefault("link_checks", {})))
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
    site = info.Site(root,files)
    issues={};seen=defaultdict(list);names=defaultdict(set);refs=set()
    normalize=partial(unicodedata.normalize,'NFC')
    counts=Counter(map(normalize,map(str.casefold,chain(files,folders))))
    def emit(k,label,line=0,detail=''):
        identifier=digest([k,label,line,detail])
        item=dict(id=identifier,path=k,category=label,line=line,approval='pending')
        if label in privacy.VETO | {privacy.PUBLIC, privacy.CONTEXT} and detail:
            item['reason_code'] = detail
        if label == 'Runtime review':
            item['kind'] = detail
        if label in {'Broken link','Generated target unverified','Translation fallback unverified'}:
            item['target']='masked-'+identifier[:12] if re.search('[?%]',detail) else mask(detail)
        issues[identifier]=item
    _review_files(available, cancel, counts, emit, files, names, normalize, refs, root, seen, site)
    from repo_auditor.native_review import analyze
    native=analyze(root,files,emit)
    for k in info.compare_versions(files):emit(k,"Version mismatch")
    duplicates = {h: paths for h, paths in seen.items() if len(paths) > 1}
    _classify_issues(duplicates, files, issues)
    order = {'review':0, 'normal':1, 'context':2}
    findings = sorted(issues.values(), key=lambda f: (order[f['priority']], f.get('group','')))
    if names:refs.update(filter(lambda k:names[os.path.basename(k).casefold()]-{k},files))
    refs.update(filter(re.compile(r'\.py[wi]?$').search,files))
    need(identity==inventory(root,exclusions,cancel)[0],'Source changed')
    return dict(snapshot=identity,native_review=native,files=files,folders=folders,gaps=gaps,findings=findings,duplicate_groups=duplicates,exclusions=list(exclusions),references=sorted(refs),facts=info.facts(files),vcs=git,untracked=git['untracked'],execution='Unverified',publication='Blocked')


def _check_aliases(flag, node, suppressed, uses):
    for a in node.names:
        if (
            not suppressed
            and a.name != "*"
            and a.name != a.asname
            and (a.asname or a.name.split(".")[0]) not in uses
        ):
            flag("Unused import", node.lineno, a.name)


def _group_nodes(tree):
    groups = defaultdict(list)
    imports = []
    bodies = [tree.body]
    for node in ast.walk(tree):
        groups[type(node)].append(node)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imports.append(node)
        if isinstance(node, ast.stmt):
            bodies.extend(map(vars(node).get, ("body", "orelse", "finalbody")))

    return groups, imports, bodies


def _runtime_sites(flag, row, tree):
    sites = list(dynamic_sites(tree))
    if sites:
        row["runtime_sites"] = [{"line": line, "kind": kind} for line, kind in sites]
        for line, kind in sites:
            if kind != "literal import":
                flag("Runtime review", line, kind)


def _review_imports(available, flag, imports, reads, text, uses):
    lines = text.split("\n")
    for node in imports:
        statement = "\n".join(lines[node.lineno - 1 : node.end_lineno])
        suppressed = bool(re.search(r"#\s*noqa(?:\s*:[^\n]*\bF401\b|\s*(?:$|\n))", statement, re.I))
        check_import(node, reads.get(node, uses), available, flag, suppressed)


def _binary_markers(flag, raw):
    if b"PRIVATE KEY" in raw or b"github_pat_" in raw or b"ghp_" in raw:
        flag("Credential risk", 0, "binary credential marker")


def _review_names(available, flag, python, raw, roles, row, text):
    if python:
        literals = python_review(text, row, available, flag, raw)
        row["names"] = map(os.path.basename, filter(lambda v: len(v) < 512, literals))
        roles.append("Source")
    elif "." in text:
        row["names"] = re.findall(r"[\w.-]+", text)


def _review_files(available, cancel, counts, emit, files, names, normalize, refs, root, seen, site):
    for k, r in files.items():
        if cancel():
            raise InterruptedError
        r["roles"] = review(root, k, files, available, partial(emit, k), site)
        refs.update(r.get("links", []))
        for name in r.pop("names", []):
            names[name.casefold()].add(k)
        group = seen[r["sha256"]]
        if group and r["size"]:
            emit(k, "Duplicate")
            r["roles"].append("Duplicate")
        group.append(k)
        if counts[normalize(k.casefold())] > 1:
            emit(k, "Case collision")


def _set_priority(item):
    if item["category"] in {privacy.PUBLIC, privacy.CONTEXT}:
        item["priority"] = "context"
    elif item["category"] in privacy.VETO | {"Conflict"}:
        item["priority"] = "review"
    elif item["context"] in {
        "fixture",
        "generated",
        "example",
        "test",
        "possible re-export",
        "runtime",
    } or item["category"] in {"Duplicate", "Generated target unverified", "Translation fallback unverified"}:
        item["priority"] = "context"
    else:
        item["priority"] = "normal"


def _classify_issues(duplicates, files, issues):
    for item in issues.values():
        record = files[item["path"]]
        item["context"] = record["context"]
        if item["category"] == "Runtime review":
            item["context"] = "runtime"
        if item["category"] == "Unused import" and Path(item["path"]).name in {"__init__.py", "__init__.pyi"}:
            item["context"] = "possible re-export"
        if item["category"] == "Duplicate":
            item["group"] = record["sha256"]
            item["copies"] = len(duplicates[item["group"]])
        _set_priority(item)
