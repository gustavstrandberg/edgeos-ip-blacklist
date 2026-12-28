#!/usr/bin/env python3
"""EdgeOS reviewed blacklist updates. Default mode creates a preview only."""
import argparse, fcntl, hashlib, ipaddress as ip, os, re, secrets, shutil
import subprocess as sp
import heapq, io, json, stat
from typing import NamedTuple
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
def parse_lines(lines, label='feed'):
    for i,line in enumerate(lines,1):
        t=re.split('[#;]',line,maxsplit=1)[0].strip()
        if not t or t.startswith('//'): continue
        if t.startswith('ALL:'): t=t[4:].strip()
        try: yield net(t)
        except ValueError:
            raise ValueError(f'line {i} invalid in {label}') from None

def parse(path,local=False):
    with path.open(encoding='utf-8-sig') as f:
        yield from parse_lines(f,path.name if local else 'feed')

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
def digest(folder):
    h=hashlib.sha256()
    for v in VERS:
        with (folder/str(v)).open('rb') as f:
            for chunk in iter(lambda:f.read(65536),b''): h.update(chunk)
    return h.hexdigest()
# Keep the persistent snapshot format unchanged; feed caches are independent.
CACHE = DATA/'blacklist-feed-cache'
MAX_FEED = 8 * 1024 * 1024
MAX_CACHE = 64 * 1024 * 1024
MAX_ROWS = 600000
HOUR = 3600
SPAMHAUS = {
    'https://www.spamhaus.org/drop/drop_v4.json': 'spamhaus-v4',
    'https://www.spamhaus.org/drop/drop_v6.json': 'spamhaus-v6',
    'https://www.spamhaus.org/drop/drop.txt': 'text',
    'https://www.spamhaus.org/drop/dropv6.txt': 'text',
}

class Feed(NamedTuple):
    url: str
    format: str = 'text'
    interval: int = 11 * HOUR
    max_age: int = 48 * HOUR
    mode: str = 'required'
    max_data_age: int | None = None

class FeedResult(NamedTuple):
    rows: list
    status: str
    age: int
    metadata: dict

def feed_id(feed):
    return hashlib.sha256(feed.url.encode()).hexdigest()

def feed_label(feed):
    # Avoid exposing URL query parameters in logs or reports.
    p=urlsplit(feed.url)
    return p.scheme+'://'+p.netloc+p.path+(' [id '+feed_id(feed)[:12]+']' if p.query else '')

def hours(value,maximum=168):
    check(re.fullmatch(r'[1-9][0-9]{0,2}h',value),
          'duration must be whole hours, e.g. 24h')
    n=int(value[:-1])
    check(1<=n<=maximum,f'duration outside 1h..{maximum}h')
    return n*HOUR

def inputs():
    feeds=[]
    seen=set()
    for i,line in enumerate((DATA/'fw-BlackList-URLs.txt').read_text().splitlines(),1):
        fields=line.split('#',1)[0].split()
        if not fields: continue
        u,*opts=fields
        p=urlsplit(u)
        check(p.scheme=='https' and p.hostname and not p.username and not p.password
              and not p.fragment and not any(ord(c)<33 or ord(c)>126 for c in u),
              f'line {i}: only HTTPS feeds allowed')
        check(u not in seen,f'line {i}: duplicate feed URL')
        seen.add(u)
        options={}
        for field in opts:
            k,sep,value=field.partition('=')
            check(sep and k in ('format','interval','max-age','max-data-age','mode') and k not in options,
                  f'line {i}: invalid or duplicate feed option')
            options[k]=value
        fmt=options.get('format',SPAMHAUS.get(u,'text'))
        check(fmt in ('text','spamhaus-v4','spamhaus-v6'),f'line {i}: invalid format')
        check(u not in SPAMHAUS or fmt==SPAMHAUS[u],f'line {i}: wrong Spamhaus format')
        # Restrict specialized formats to the documented provider endpoints.
        check(fmt=='text' or SPAMHAUS.get(u)==fmt,f'line {i}: unexpected JSON feed URL')
        interval=hours(options.get('interval','24h' if u in SPAMHAUS else '11h'))
        max_age=hours(options.get('max-age','48h'))
        check(max_age>interval,f'line {i}: max-age must exceed interval')
        check(u not in SPAMHAUS or interval>=24*HOUR,f'line {i}: Spamhaus interval must be >=24h')
        mode=options.get('mode','required')
        check(mode in ('required','optional','monitor'),f'line {i}: invalid feed mode')
        max_data_age=None
        if 'max-data-age' in options:
            check(fmt in ('spamhaus-v4','spamhaus-v6'),
                  f'line {i}: max-data-age requires Spamhaus JSON')
            max_data_age=hours(options['max-data-age'],720)
        feeds.append(Feed(u,fmt,interval,max_age,mode,max_data_age))
    check(0<len(feeds)<=40,'check feed count')
    check(any(f.mode=='required' for f in feeds),'at least one required feed needed')
    return feeds

def json_object(pairs):
    out={}
    for k,v in pairs:
        check(k not in out,'duplicate JSON field')
        out[k]=v
    return out

def spamhaus_rows(lines,version,now,max_data_age=None):
    """Official DROP NDJSON: CIDR records followed by a metadata record."""
    rows=[]
    metadata=None
    for i,line in enumerate(lines,1):
        if not line.strip(): continue
        check(metadata is None,'data after Spamhaus metadata')
        obj=json.loads(line,object_pairs_hook=json_object)
        check(isinstance(obj,dict),f'Spamhaus line {i}: expected object')
        if 'cidr' in obj:
            check(obj.get('type') is None and isinstance(obj['cidr'],str)
                  and '/' in obj['cidr'],'invalid Spamhaus CIDR record')
            v,r=net(obj['cidr'])
            check(v==version,'wrong Spamhaus address family')
            rows.append((v,r))
            check(len(rows)<=400000,'too many rows')
        else:
            stamp=obj.get('timestamp')
            copyright=obj.get('copyright')
            # The provider timestamp describes the dataset, not the age of
            # our download. An unchanged DROP list may legitimately be old.
            check(type(stamp) in (int,float) and 0<stamp<float('inf'),
                  'missing or invalid Spamhaus timestamp')
            check(stamp<=now+300,'future Spamhaus timestamp')
            if max_data_age is not None:
                check(now-stamp<=max_data_age,
                      'Spamhaus timestamp exceeds configured max-data-age')
            check(isinstance(copyright,str) and 0<len(copyright)<=2048
                  and 'spamhaus' in copyright.lower(),'invalid Spamhaus attribution')
            check(obj.get('type')=='metadata','unexpected Spamhaus metadata type')
            if 'records' in obj:
                check(type(obj['records']) is int and obj['records']==len(rows),
                      'Spamhaus record count mismatch')
            metadata=obj
    check(rows and metadata is not None,'missing Spamhaus rows or final metadata')
    return rows,metadata

def validate_payload(feed,payload,now):
    check(0<len(payload)<=MAX_FEED,'empty or oversized feed')
    # Strict decoding avoids silently ignoring corrupted inputs.
    lines=io.StringIO(payload.decode('utf-8-sig'))
    if feed.format=='text':
        rows=parse_lines(lines)
        metadata={}
    else:
        rows,metadata=spamhaus_rows(lines,int(feed.format[-1]),now,feed.max_data_age)
    checked_rows=[]
    expected={
        'https://www.team-cymru.org/Services/Bogons/fullbogons-ipv4.txt':4,
        'https://www.team-cymru.org/Services/Bogons/fullbogons-ipv6.txt':6,
        'https://www.nubi-network.com/list.txt':4,
    }.get(feed.url)
    host=urlsplit(feed.url).hostname
    for v,r in rows:
        check(expected is None or v==expected,'wrong feed address family')
        check(len(checked_rows)<400000,'too many rows')
        if host not in ('www.team-cymru.org','team-cymru.org'):
            width=r[1]-r[0]+1
            if width>(2**24 if v==4 else 2**108):
                addr=ip.IPv4Address if v==4 else ip.IPv6Address
                cidr=f'{addr(r[0])}/{addr(0).max_prefixlen-width.bit_length()+1}'
                if (feed.url=='https://iplists.firehol.org/files/firehol_level1.netset'
                        and v==4 and r[0]>=0xe0000000):
                    log(f'{host}: skipped {cidr} inside protected 224.0.0.0/3')
                    continue
                raise ValueError(f'oversized prefix {cidr} outside bogon feed')
        checked_rows.append((v,r))
    check(checked_rows,'no usable entries (possibly empty feed)')
    return checked_rows,metadata

def private_cache():
    CACHE.mkdir(mode=0o700,exist_ok=True)
    check(not CACHE.is_symlink() and CACHE.stat().st_uid==os.geteuid()
          and CACHE.stat().st_mode&0o077==0,'unsafe feed cache directory')

def private_file(path):
    st=path.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode&0o077==0,
          'unsafe feed cache file')
    return st

def atomic_write(path,content):
    # Same-filesystem atomic replacement; a crash cannot leave half a cache file.
    fd,tmp=tempfile.mkstemp(prefix='.new-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,path)
        dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        Path(tmp).unlink(missing_ok=True)

def cache_read(feed,now):
    path=CACHE/(feed_id(feed)+'.cache')
    st=private_file(path)
    age=now-st.st_mtime
    check(0<=age<feed.max_age,'cache expired or clock moved backwards')
    check(st.st_size<=MAX_FEED+65,'oversized cache')
    with path.open('rb') as f:
        checksum=f.readline(65)
        payload=f.read(MAX_FEED+1)
    check(checksum==hashlib.sha256(payload).hexdigest().encode()+b'\n',
          'cache checksum mismatch')
    rows,metadata=validate_payload(feed,payload,now)
    return FeedResult(rows,'cached',int(age),metadata)

def save_cache(feed,payload):
    path=CACHE/(feed_id(feed)+'.cache')
    content=hashlib.sha256(payload).hexdigest().encode()+b'\n'+payload
    size=sum(private_file(p).st_size for p in CACHE.glob('*.cache') if p!=path)
    check(size+len(content)<=MAX_CACHE,'persistent feed cache exceeds 64 MiB')
    # Do not rewrite large unchanged feeds on flash.
    if path.exists():
        private_file(path)
        with path.open('rb') as f:
            previous=f.read(MAX_FEED+66)
        if previous==content:
            os.utime(path,None)
            return
    atomic_write(path,content)

def prune_cache(feeds):
    keep={feed_id(f) for f in feeds}
    for path in CACHE.iterdir():
        if re.fullmatch(r'[a-f0-9]{64}\.(cache|attempt)',path.name):
            if path.name.split('.')[0] not in keep:
                private_file(path)
                path.unlink()

def download(feed):
    with tempfile.TemporaryDirectory(dir=ROOT) as td:
        tmp=Path(td)/'feed'
        result=sp.run(['/usr/bin/curl','-q','-4','-fsL','--proto','=https',
            '--proto-redir','=https','--max-redirs','3','--connect-timeout','10',
            '--max-time','60','--max-filesize',str(MAX_FEED),'-o',str(tmp),
            '-w','%{http_code}','--',feed.url],capture_output=True,timeout=70)
        check(result.returncode==0 and result.stdout==b'200',
              f'curl={result.returncode} HTTP={result.stdout[:3]!r}')
        check(tmp.stat().st_size<=MAX_FEED,'feed too large')
        return tmp.read_bytes()

def fetch(feed):
    private_cache()
    now=time.time()
    key=feed_id(feed)
    attempt=CACHE/(key+'.attempt')
    cached=CACHE/(key+'.cache')

    def read_cached(status):
        return cache_read(feed,time.time())._replace(status=status)

    # Persistent attempt marker enforces the minimum download interval even
    # after failure or reboot. A bad clock must not bypass the rate limit.
    if attempt.exists() or attempt.is_symlink():
        age=now-private_file(attempt).st_mtime
        check(age>=0,'feed attempt timestamp is in the future; check system time')
        if age<feed.interval:
            try: return read_cached('scheduled-cache')
            except (ValueError,OSError) as exc:
                raise ValueError(f'no valid cache; next download not yet due ({exc})') from exc
    if cached.exists() or cached.is_symlink():
        # A successful download can finish later than its attempt marker.
        age=now-private_file(cached).st_mtime
        check(age>=0,'feed cache timestamp is in the future; check system time')
        if age<feed.interval:
            return read_cached('scheduled-cache')
    atomic_write(attempt,b'attempt\n')
    try:
        payload=download(feed)
    except (ValueError,OSError,sp.TimeoutExpired) as exc:
        try: result=read_cached('fallback-cache')
        except (ValueError,OSError) as cache_exc:
            raise ValueError(f'download failed ({exc}); no valid cache ({cache_exc})') from exc
        log(f'{feed_label(feed)}: download failed ({exc}); using validated cache',True)
        return result
    # A syntactically or semantically bad downloaded payload is not trusted.
    # Required feeds reject the whole candidate; optional/monitor may reuse
    # their validated cache. Never overwrite a cache with invalid bytes.
    try:
        rows,metadata=validate_payload(feed,payload,time.time())
    except ValueError as exc:
        if feed.mode=='required': raise
        try: result=read_cached('fallback-cache')
        except (ValueError,OSError): raise exc
        log(f'{feed_label(feed)}: invalid download; using validated cache',True)
        return result
    save_cache(feed,payload)
    return FeedResult(rows,'downloaded',0,metadata)

def coverage(ranges):
    return sum(b-a+1 for a,b in ranges)

def exclusive_counts(sources):
    """Count addresses appearing in exactly one active source, not rows."""
    counts=[0]*len(sources)
    def events(ranges,i):
        for a,b in ranges:
            yield a,i,True
            yield b+1,i,False
    active=set()
    last=0
    for point,i,start in heapq.merge(*(events(r,i) for i,r in enumerate(sources))):
        if len(active)==1:
            counts[next(iter(active))]+=point-last
        if start: active.add(i)
        else: active.remove(i)
        last=point
    return counts

def preview():
    for marker in ('ready','feed-stats.json'):
        (ROOT/marker).unlink(missing_ok=True)
    white={4:[],6:[]}
    local={4:[],6:[]}
    for t in PROTECT.split():
        v,r=net(t)
        white[v].append(r)
    for fn,target in [('LocalWhiteList.txt',white),('LocalBlackList.txt',local)]:
        path=DATA/fn
        if fn.startswith('LocalWhite') or path.exists():
            for v,r in parse(path,True): target[v].append(r)
    white={v:merge(white[v]) for v in VERS}
    local={v:list(subtract(local[v],white[v])) for v in VERS}
    feeds=inputs()
    private_cache()
    prune_cache(feeds)
    sources=[local]
    report=[{'source':'LocalBlackList.txt','mode':'local','status':'local'}]
    failed=0
    total_rows=0
    monitors=[]
    for feed in feeds:
        entry={'source':feed_label(feed),'id':feed_id(feed),'mode':feed.mode,'format':feed.format}
        try:
            result=fetch(feed)
            total_rows+=len(result.rows)
            check(total_rows<=MAX_ROWS,'combined feed row cap exceeded')
            ranges={v:list(subtract([r for f,r in result.rows if f==v],white[v])) for v in VERS}
            entry.update(status=result.status,cache_age_seconds=result.age,rows=len(result.rows))
            if result.metadata:
                entry['provider_timestamp']=result.metadata['timestamp']
                entry['provider_copyright']=result.metadata['copyright']
                age=max(0,int(time.time()-result.metadata['timestamp']))
                entry['provider_age_seconds']=age
                if age>48*HOUR:
                    log(f'{feed_label(feed)}: provider timestamp is {age}s old; '
                        'review dataset age (cache freshness checked separately)')
            log(f'{feed_label(feed)}: {len(result.rows)} entries ({result.status}, age={result.age}s)')
            if feed.mode=='monitor':
                monitors.append((entry,ranges))
            else:
                sources.append(ranges)
                report.append(entry)
        except (ValueError,OSError,sp.TimeoutExpired) as exc:
            log(f'{feed_label(feed)}: {exc} ({feed.mode})',True)
            entry['status']='unavailable'
            entry['error']=str(exc)
            report.append(entry)
            if feed.mode=='required': failed+=1
    check(not failed,f'{failed} required feed failures, preview rejected')
    check(total_rows<=MAX_ROWS,'combined feed row cap exceeded')
    for v in VERS:
        ranges=[s[v] for s in sources]
        # Failed optional/monitor feeds are appended later, so active reports
        # are tracked by identity rather than relying on source row indices.
        active=[e for e in report if e['status']!='unavailable']
        unique=exclusive_counts(ranges)
        union=merge(r for source in ranges for r in source)
        for e,r,only in zip(active,ranges,unique):
            e[f'ipv{v}_addresses']=coverage(r)
            e[f'ipv{v}_exclusive_addresses']=only
        for e,r in monitors:
            e[f'ipv{v}_addresses']=coverage(r[v])
            e[f'ipv{v}_additional_addresses']=coverage(subtract(r[v],union))
        count=total=0
        addr=ip.IPv4Address if v==4 else ip.IPv6Address
        with (ROOT/str(v)).open('w') as f:
            for a,b in union:
                for n in ip.summarize_address_range(addr(a),addr(b)):
                    count+=1
                    check(count<=CAP,'entry cap exceeded')
                    total+=n.num_addresses
                    print(n,file=f)
        check(count>=100,'unexpectedly small list')
        log(f'IPv{v}: {count} prefixes, {total} addresses. Review {ROOT/str(v)}')
    report.extend(e for e,r in monitors)
    token=digest(ROOT)
    atomic_write(ROOT/'feed-stats.json',json.dumps(
        {'candidate_sha256':token,'feeds':report},indent=2).encode()+b'\n')
    (ROOT/'ready').write_text(token)
    with open('/proc/self/status') as status:
        for line in status:
            if line.startswith('VmHWM:'): log('Python peak RSS '+line.split(':')[1].strip())
    log('Feed statistics: '+str(ROOT/'feed-stats.json'))
    log('Candidate SHA256 '+token)
def command(*args,**kw):
    sp.run(['/usr/sbin/ipset',*args],check=True,**kw)
STORE=DATA/'blacklist-v3'

def policy():
    h=hashlib.sha256(b"edgeos-blacklist-v3.2-feed-policy-v2\0"+PROTECT.encode())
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
    # Retain source provenance (including provider attribution) with each
    # newly activated snapshot; boot/rollback still need only files 4 and 6.
    stats_report=(ROOT/'feed-stats.json').read_bytes()
    check(json.loads(stats_report)['candidate_sha256']==key,'feed report mismatch')
    atomic_write(STORE/key/'feed-stats.json',stats_report)
    log('Staging both address families')
    switch(STORE/key,stats,dict(current=key,previous=previous,policy=config))
    ready.unlink()
    log('Activated '+key)
    for p in STORE.iterdir():
        if re.fullmatch('[a-f0-9]{64}',p.name) and p.name not in (key,previous):
            shutil.rmtree(p)

def main():
    parser=argparse.ArgumentParser(description='EdgeOS Blacklist Manager v3.2 development. Default is preview only. Use one writer only.')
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
