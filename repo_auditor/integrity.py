import ctypes,os,platform,struct,subprocess,tempfile
from pathlib import Path
from repo_auditor.delivery import scan,copy_verified,need,manifest

def events(fd,watched):
    paths=set();loss=set()
    while True:
        try:buf=os.read(fd,65536)
        except BlockingIOError:break
        if not buf:loss.add('Event loss');break
        index=0
        while index<len(buf):
            watch,bits,length=struct.unpack_from('iI4xI',buf,index)
            index+=16
            name=os.fsdecode(buf[index:index+length].partition(b'\0')[0])
            index+=length
            if any((watch not in watched,bits&0xe000)):loss.add('Event loss');continue
            paths.add((watched[watch]/name).as_posix())
            if bits&0x40000000 and bits&0x180:loss.add('New directory')
    return sorted(paths),sorted(loss)

def exercise(folder,entry,expected=None):
    result=dict(system=platform.system(),status='blocked')
    if result['system']!='Linux':return result
    if not os.getuid():return result
    data=scan(folder)
    need(all((expected in (None,data['snapshot']),not data['gaps'],entry in data['files'],entry.endswith('.py'))),'Choose a trusted project script')
    with tempfile.TemporaryDirectory(dir='/tmp') as t:
        p=Path(t)/'project'
        copy_verified(folder,p,data,[])
        lib=ctypes.CDLL(None)
        fd=lib.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC)
        if fd<0:return result
        try:
            watches={lib.inotify_add_watch(fd,os.fsencode(p/key),0xfce):Path('project')/key
                     for key in ['']+data['folders']}
            if -1 in watches:return result
            args='/usr/bin/bwrap --die-with-parent --new-session --unshare-all --cap-drop ALL --ro-bind /usr /usr --dev /dev --proc /proc --tmpfs /tmp --tmpfs /home --setenv HOME /home'.split()
            args+=['--bind',p,'/project','--chdir','/project']
            args+='--symlink usr/lib /lib --symlink usr/lib64 /lib64 /usr/bin/python3 -I -B'.split()
            args+=['./'+entry]
            code=subprocess.run(args,env={'LANG':'C.UTF-8','PATH':'/usr/bin'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT,timeout=45).returncode
            changed,gaps=events(fd,watches)
            after=scan(p)
            result.update(observed=changed,gaps=gaps,exit=code,test_hash=data['files'][entry]['sha256'],snapshot=data['snapshot'])
            if any((gaps,after['gaps'],scan(folder)['snapshot']!=data['snapshot'])):return result
            failed=any((changed,code,manifest(after)!=manifest(data)))
            result['status']=('passed','failed')[failed]
        except (OSError,subprocess.TimeoutExpired):pass
        finally:os.close(fd)
    return result

def verdict(before,after):
    if 'blocked' in (before['status'],after['status']):return 'blocked'
    if before['status']=='failed':return 'pre-existing failure'
    if before['test_hash']!=after['test_hash']:return 'coverage changed'
    return 'regression' if after['status']=='failed' else 'passed'
