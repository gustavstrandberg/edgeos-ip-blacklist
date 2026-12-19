#!/usr/bin/env python3
"""EdgeOS reviewed blacklist updates. Default mode creates a preview only."""
import argparse, fcntl, hashlib, ipaddress as ip, os, re, secrets, shutil
import subprocess as sp
import sys, tempfile, time
from pathlib import Path
from urllib.parse import urlsplit
if sys.version_info < (3, 10): raise SystemExit("Python 3.10+ required")

DATA = Path('/config/user-data')
ROOT = Path('/run/edgeos-blacklist')
CAP = 262144
VERS = (4, 6)
PROTECT = """0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8
169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4
::/128 ::1/128 fc00::/7 fe80::/10 ff00::/8"""
def log(msg, error=False):
    print(msg,flush=True)
    sp.run(['/usr/bin/logger','-p','user.err' if error else 'user.notice',
            '-t','edgeos-blacklist','--',msg],check=False)
def check(ok,msg):
    if not ok: raise ValueError(msg)
def name(v): return f'Nets{v}-BlackList'
def net(token):
    check(re.fullmatch(r'[a-fA-F0-9:.]+(?:/[0-9]{1,3})?',token),'invalid address syntax')
    n=ip.ip_network(token)
    check(n.prefixlen>0,'default route refused')
    a=int(n.network_address)
    return n.version,(a,a+n.num_addresses-1)
def parse(path,local=False):
    with path.open(encoding='utf-8-sig',errors='replace') as f:
        for i,line in enumerate(f,1):
            t=re.split('[#;]',line,maxsplit=1)[0].strip()
            if not t or t.startswith('//'): continue
            if t.startswith('ALL:'): t=t[4:].strip()
            try: yield net(t)
            except ValueError:
                raise ValueError(f'line {i} invalid in '+(path.name if local else 'feed')) from None
def merge(values):
    out=[]
    for a,b in sorted(values):
        if out and a<=out[-1][1]+1:
            out[-1]=(out[-1][0],max(b,out[-1][1]))
        else: out.append((a,b))
    return out
def subtract(data,exclude):
    j=0
    for a,b in merge(data):
        while j<len(exclude) and exclude[j][1]<a: j+=1
        while j<len(exclude) and exclude[j][0]<=b:
            x,y=exclude[j]
            if x>a: yield a,x-1
            a=max(a,y+1)
            if a>b: break
            j+=1
        if a<=b: yield a,b
def prefixes(v,data,white):
    addr=ip.IPv4Address if v==4 else ip.IPv6Address
    for a,b in subtract(data,merge(white)):
        yield from ip.summarize_address_range(addr(a),addr(b))
def inputs():
    urls=[]
    for line in (DATA/'fw-BlackList-URLs.txt').read_text().splitlines():
        u=line.split('#')[0].strip()
        if not u: continue
        p=urlsplit(u)
        check(p.scheme=='https' and p.hostname and not p.username and not any(c.isspace() for c in u),'Only HTTPS feeds allowed. Check URL list')
        if u not in urls: urls.append(u)
    check(0<len(urls)<=40,'check feed count')
    return urls
def fetch(u):
    key=hashlib.sha256(u.encode()).hexdigest()
    cached=ROOT/key
    with tempfile.TemporaryDirectory(dir=ROOT) as td:
        tmp=Path(td)/'feed'
        result=sp.run(['/usr/bin/curl','-q','-4','-fsL','--proto','=https',
            '--proto-redir','=https','--max-redirs','3','--connect-timeout','10',
            '--max-time','60','--max-filesize','8388608','-o',str(tmp),
            '-w','%{http_code}','--',u],capture_output=True,timeout=70)
        host=urlsplit(u).hostname
        if result.returncode or result.stdout!=b'200':
            check(cached.exists() and 0<=time.time()-cached.stat().st_mtime<86400,
                  f'curl={result.returncode} HTTP={result.stdout[:3]!r}, no fresh cache')
            log(f'{host} using previously validated cache after download failure',True)
            tmp=cached
        check(tmp.stat().st_size <= 8388608,'feed too large')
        rows=[]
        for v,r in parse(tmp):
            check(len(rows)<400000,'too many rows')
            if host not in ('www.team-cymru.org','team-cymru.org'):
                width=r[1]-r[0]+1
                if width > (2**24 if v==4 else 2**108):
                    addr=ip.IPv4Address if v==4 else ip.IPv6Address
                    cidr=f'{addr(r[0])}/{addr(0).max_prefixlen-width.bit_length()+1}'
                    if (u=='https://iplists.firehol.org/files/firehol_level1.netset'
                            and v==4 and r[0]>=0xe0000000):
                        log(f'{host}: skipped {cidr} inside protected 224.0.0.0/3')
                        continue
                    raise ValueError(f'oversized prefix {cidr} outside bogon feed')
            rows.append((v,r))
        check(rows,'no usable entries (possibly empty feed)')
        if tmp!=cached: os.replace(tmp,cached)
        log(f'{host}: {len(rows)} entries')
        return rows
def digest(folder):
    h=hashlib.sha256()
    for v in VERS:
        with (folder/str(v)).open('rb') as f:
            for chunk in iter(lambda:f.read(65536),b''): h.update(chunk)
    return h.hexdigest()
def preview():
    (ROOT/'ready').unlink(missing_ok=True)
    data={4:[],6:[]}
    white={4:[],6:[]}
    for t in PROTECT.split():
        v,r=net(t)
        white[v].append(r)
    for fn,target in [('LocalWhiteList.txt',white),('LocalBlackList.txt',data)]:
        path=DATA/fn
        if fn.startswith('LocalWhite') or path.exists():
            for v,r in parse(path,True): target[v].append(r)
    failed=0
    for u in inputs():
        try:
            for v,r in fetch(u): data[v].append(r)
        except (ValueError,OSError,sp.TimeoutExpired) as e:
            log(f'{urlsplit(u).hostname}: {e}',True)
            failed+=1
    check(not failed,f'{failed} feed failures, preview rejected')
    for v in VERS:
        count=total=0
        with (ROOT/str(v)).open('w') as f:
            for n in prefixes(v,data[v],white[v]):
                count+=1
                check(count<=CAP,'entry cap exceeded')
                total+=n.num_addresses
                print(n,file=f)
        check(count>=100,'unexpectedly small list')
        log(f'IPv{v}: {count} prefixes, {total} addresses. Review {ROOT/str(v)}')
    token=digest(ROOT)
    (ROOT/'ready').write_text(token)
    with open('/proc/self/status') as status:
        for line in status:
            if line.startswith('VmHWM:'): log('Python peak RSS '+line.split(':')[1].strip())
    log('Candidate SHA256 '+token)
def command(*args,**kw):
    sp.run(['/usr/sbin/ipset',*args],check=True,**kw)
import json
STORE=DATA/'blacklist-v3'

def policy():
    h=hashlib.sha256(PROTECT.encode())
    for fn in ('LocalWhiteList.txt','LocalBlackList.txt','fw-BlackList-URLs.txt'):
        p=DATA/fn
        h.update(b'\0'+(p.read_bytes() if p.exists() else b''))
    return h.hexdigest()

def inspect_pair(folder):
    h=hashlib.sha256()
    stats=[]
    for v in VERS:
        count=total=0
        with (folder/str(v)).open('rb') as f:
            for line in f:
                check(line.endswith(b'\n'),'incomplete row')
                family,(a,b)=net(line[:-1].decode('ascii'))
                check(family==v,'wrong family')
                count+=1
                total+=b-a+1
                h.update(line)
        check(100<=count<=CAP,'snapshot size outside limits')
        stats.append((count,total))
    return h.hexdigest(),stats

def dump(v,target,path):
    with (ROOT/'dump').open('wb') as out:
        command('save',target,stdout=out)
    with (ROOT/'dump').open() as src,path.open('w') as dst:
        check(next(src).startswith(f'create {target} hash:net '),'unexpected type')
        for line in src:
            op,key,value=line.split()
            check(op=='add' and key==target,'unexpected save row')
            print(value,file=dst)

def store_pair(folder,key):
    dst=STORE/key
    if not dst.exists():
        with tempfile.TemporaryDirectory(dir=STORE) as td:
            for v in VERS:
                with (folder/str(v)).open('rb') as src,(Path(td)/str(v)).open('wb') as out:
                    shutil.copyfileobj(src,out)
                    out.flush()
                    os.fsync(out.fileno())
            check(digest(Path(td))==key,'copy mismatch')
            os.rename(td,dst)
    check(digest(dst)==key,'snapshot corrupt')

def switch(folder,stats,index=None,test=False):
    stage={}
    done=[]
    retain=False
    try:
        for v,(count,_) in zip(VERS,stats):
            tmp='eosbl_'+secrets.token_hex(5)
            command('create',tmp,'hash:net','family','inet' if v==4 else 'inet6',
                    'hashsize','65536' if v==4 else '131072','maxelem',str(CAP))
            stage[v]=tmp
            with (ROOT/'batch').open('w') as batch,(folder/str(v)).open() as src:
                for line in src: batch.write(f'add {tmp} {line}')
            command('-f',str(ROOT/'batch'),'restore')
            dump(v,tmp,ROOT/'check')
            with (ROOT/'check').open() as f:
                check(sum(1 for _ in f)==count,'kernel count mismatch')
            log(f'IPv{v} staged {count}')
        if test: return
        if index:
            with (STORE/'pending').open('w') as f:
                json.dump(index,f)
                f.flush()
                os.fsync(f.fileno())
        for v in VERS:
            command('swap',stage[v],name(v))
            done.append(v)
        if index: os.replace(STORE/'pending',STORE/'index')
    except BaseException:
        for v in reversed(done):
            try: command('swap',stage[v],name(v))
            except BaseException: retain=True
        if retain: log('Manual recovery required, retained '+str(stage),True)
        raise
    finally:
        if not retain:
            for tmp in stage.values():
                try: command('destroy',tmp)
                except Exception: log('Check leftover '+tmp,True)
        for fn in ('batch','dump','check'): (ROOT/fn).unlink(missing_ok=True)

def checked(key):
    check(re.fullmatch('[a-f0-9]{64}',key),'bad snapshot ID')
    digest_value,stats=inspect_pair(STORE/key)
    check(digest_value==key,'bad snapshot digest')
    return stats

def run(args):
    idx=STORE/'index'
    if args.restore or args.rollback:
        state=json.loads(idx.read_text())
        key=state['previous' if args.rollback else 'current']
        stats=checked(key)
        new=None
        if args.rollback:
            new=dict(current=key,previous=state['current'],policy=None)
        switch(STORE/key,stats,new)
        log('Restored '+key)
        return
    config=policy()
    state=json.loads(idx.read_text()) if idx.exists() else None
    if args.auto:
        check(state and state['policy']==config,'manual approval required')
        baseline=checked(state['current'])
    if args.apply is None:
        (ROOT/'policy').unlink(missing_ok=True)
        preview()
        check(config==policy(),'inputs changed during preview')
        (ROOT/'policy').write_text(config)
        if not (args.stage_test or args.auto): return
    ready=ROOT/'ready'
    check(ready.is_file(),'No pending preview. Run --stage-test first')
    log('Checking candidate and policy')
    key,stats=inspect_pair(ROOT)
    check(key==ready.read_text() and 0<=time.time()-ready.stat().st_mtime<3600
          and config==(ROOT/'policy').read_text() and policy()==config,'stale preview or policy')
    if args.stage_test:
        switch(ROOT,stats,test=True)
        log('Stage test passed. Live sets unchanged. SHA256 '+key)
        return
    if args.auto:
        for v,(count,total),(old,coverage) in zip(VERS,stats,baseline):
            check(abs(count-old)*4<=old and abs(total-coverage)*10<=coverage,
                  f'IPv{v} change exceeds automatic limits')
        if state['current']==key:
            log('Unchanged')
            return
    else: check(args.apply==key,'wrong approval token')
    STORE.mkdir(mode=0o700,exist_ok=True)
    check(not STORE.is_symlink() and STORE.stat().st_uid==os.geteuid() and STORE.stat().st_mode&0o077==0,'unsafe store')
    if state:
        previous=state['current']
        if not args.auto: checked(previous)
        if previous==key: previous=state['previous']
    else:
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            for v in VERS: dump(v,name(v),Path(td)/str(v))
            previous=inspect_pair(Path(td))[0]
            store_pair(Path(td),previous)
    log('Verifying persistent copy '+key)
    store_pair(ROOT,key)
    log('Staging both address families')
    switch(STORE/key,stats,dict(current=key,previous=previous,policy=config))
    ready.unlink()
    log('Activated '+key)
    for p in STORE.iterdir():
        if re.fullmatch('[a-f0-9]{64}',p.name) and p.name not in (key,previous):
            shutil.rmtree(p)

def main():
    parser=argparse.ArgumentParser(description='Default is preview only. Use one writer only.')
    group=parser.add_mutually_exclusive_group()
    group.add_argument('--apply',metavar='PREVIEW_SHA256')
    for flag in ('stage-test','restore','rollback','auto'):
        group.add_argument('--'+flag,action='store_true')
    check(os.geteuid()==0,'run as root')
    os.umask(0o077)
    ROOT.mkdir(mode=0o700,exist_ok=True)
    check(not ROOT.is_symlink() and ROOT.stat().st_uid==os.geteuid() and ROOT.stat().st_mode&0o077==0,'unsafe work directory')
    with (ROOT/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        args=parser.parse_args()
        start=time.monotonic()
        mode=next((k for k,v in vars(args).items() if v),'preview')
        log('Starting '+mode)
        try:
            run(args)
        except BaseException as e:
            log(f'{mode} failed after {time.monotonic()-start:.1f}s ({type(e).__name__})',True)
            raise
        log(f'{mode} completed in {time.monotonic()-start:.1f}s')
if __name__=='__main__':
    try: main()
    except Exception as exc:
        log(str(exc),True)
        sys.exit(1)
