import io,json,re,urllib.request
from repo_auditor.delivery import need,unpack
API='https://api.github.com/'
ZIP='https://codeload.github.com/'
NAME=re.compile(r'[\w-]+/(?!\.{1,2}$)[\w.-]+',re.ASCII)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):raise ValueError(f'{type(self).__name__} refused HTTP {args[2]}')

def fetch(url):
    need(url.startswith((API,ZIP)),'Unsupported host')
    with urllib.request.build_opener(NoRedirect).open(url,timeout=30) as stream:
        data=stream.read(64000001)
        need(len(data)<=64000000 and not stream.length,'Incomplete response')
        return data if url.startswith(ZIP) else json.loads(data)

def pages(url,get,key=None):
    for page in range(1,1001):
        data=get(url+('&' if '?' in url else '?')+f'per_page=100&page={page}')
        rows=data[key] if key else data
        need(isinstance(rows,list),'Incomplete page')
        yield from rows
        if len(rows)<100:return
    raise ValueError('Incomplete listing')

def repositories(value,excluded=(),get=fetch):
    names={}
    for raw in value.split(','):
        s=raw.strip().removeprefix('https://github.com/').rstrip('/')
        if NAME.fullmatch(s):names[s.lower()]=s;continue
        need(re.fullmatch('[A-Za-z0-9_-]+',s),'Enter an owner or owner/repo')
        for row in pages(API+'users/'+s+'/repos?type=owner',get):
            k=row.get('full_name','')
            if repository(k,None,row) and row['owner']['login'].lower()==s.lower()==k.split('/')[0].lower():names[k.lower()]=k
    return sorted(map(names.get,names.keys()-map(str.lower,excluded)))

def repository(name,get,item=None):
    url=API+'repos/'+name
    if get:
        need(NAME.fullmatch(name),'Invalid name')
        item=get(url)
    ok=all((item.get('private') is False,item.get('visibility')=='public',
            not item.get('fork'),not item.get('archived'),NAME.fullmatch(name)))
    if not get:return ok
    need(ok and item['full_name'].lower()==name.lower(),'Public project unavailable')
    return url,item

def download(name,folder,get=fetch):
    url,_=repository(name,get)
    sha=get(url+'/commits/HEAD')['sha']
    need(re.fullmatch('[0-9a-f]{40}',sha),'Invalid revision')
    data=get(ZIP+name+'/zip/'+sha)
    need(get(url+'/commits/HEAD')['sha']==sha,'Changed revision')
    repository(name,get)
    unpack(io.BytesIO(data),folder,True)
    return sha

def metadata(name,head,get=fetch):
    url,row=repository(name,get)
    result={k:row.get(k) for k in ('name','topics','default_branch','license','pushed_at','open_issues_count')}
    result['releases']=[x['tag_name'] for x in pages(url+'/releases',get)]
    result['branches']=[x['name'] for x in pages(url+'/branches',get)]
    result['actions']=[x['conclusion'] for x in pages(url+'/actions/runs?head_sha='+head,get,'workflow_runs') if x['head_sha']==head]
    need(get(url+'/commits/HEAD')['sha']==head,'Changed revision')
    return result
