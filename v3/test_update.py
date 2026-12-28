"""Offline smoke test. No network, root access or real ipsets required."""
import importlib.util
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock
import json
import os
import random
import time

spec = importlib.util.spec_from_file_location('updater', Path(__file__).with_name('edgeos-blacklist.py'))
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)


class UpdateTest(unittest.TestCase):
    def test_rotation(self):
        originals = {k:getattr(u,k) for k in ('DATA','ROOT','STORE','CACHE','log','fetch','command')}
        self.addCleanup(lambda: [setattr(u,k,v) for k,v in originals.items()])
        with tempfile.TemporaryDirectory() as d:
            u.DATA = Path(d)
            u.ROOT = u.DATA/'run'
            u.ROOT.mkdir()
            u.STORE = u.DATA/'store'
            u.CACHE = u.DATA/'cache'
            u.log = lambda *a: None
            (u.DATA/'LocalWhiteList.txt').write_text('192.0.2.0/24\n')
            (u.DATA/'fw-BlackList-URLs.txt').write_text('https://example.org/list\n')
            generation = 1

            def feed(url):
                for i in range(110):
                    yield u.net(f'198.51.{generation}.{2*i}')
                    yield u.net(f'2001:db8:{generation}::{2*i}')
                yield u.net('192.0.2.1')

            u.fetch = lambda f: u.FeedResult(list(feed(f)),'downloaded',0,{})
            live = {u.name(v): [str(n) for n in u.prefixes(v,
                    [r for f,r in feed(None) if f == v], [])] for v in u.VERS}
            initial = live.copy()
            fail = False

            def kernel(op, x, *args, stdout=None):
                if op == 'create':
                    live[x] = []
                elif op == 'save':
                    stdout.write((f'create {x} hash:net family inet\n' +
                                  ''.join(f'add {x} {n}\n' for n in live[x])).encode())
                elif op == '-f':
                    for line in Path(x).read_text().splitlines():
                        _, key, value = line.split()
                        live[key].append(value)
                elif op == 'swap':
                    y = args[0]
                    if fail and y == u.name(6):
                        raise RuntimeError('simulated failure')
                    live[x], live[y] = live[y], live[x]
                elif op == 'destroy':
                    del live[x]
                else:
                    self.fail(op)

            u.command = kernel

            def run(**kwargs):
                defaults = dict(apply=None, restore=False, rollback=False, stage_test=False, auto=False)
                u.run(SimpleNamespace(**(defaults | kwargs)))

            generation = 2
            run(stage_test=True)
            self.assertEqual(live, initial)
            run(apply=u.digest(u.ROOT))
            self.assertEqual(len(live[u.name(4)]), 110)
            second = live.copy()
            generation = 3
            fail = True
            with self.assertRaises(RuntimeError):
                run(auto=True)
            self.assertEqual(live, second)
            fail = False
            run(auto=True)
            self.assertNotEqual(live, second)
            run(auto=True)
            run(rollback=True)
            self.assertEqual(live, second)
            live[u.name(4)] = []
            run(restore=True)
            self.assertEqual(live, second)
            with self.assertRaises(ValueError):
                run(auto=True)


class FeedTest(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        base=Path(td.name)
        for key,value in dict(DATA=base,ROOT=base/'run',STORE=base/'store',
                              CACHE=base/'cache',log=lambda *a: None).items():
            patch=mock.patch.object(u,key,value)
            patch.start()
            self.addCleanup(patch.stop)
        u.ROOT.mkdir(mode=0o700)
        (u.DATA/'LocalWhiteList.txt').write_text('192.0.2.0/24\n')
        self.url='https://example.org/list'
        self.feed=u.Feed(self.url)
        self.clock=time.time()

    def age(self,feed,hours):
        for suffix in ('.attempt','.cache'):
            path=u.CACHE/(u.feed_id(feed)+suffix)
            if path.exists():
                t=time.time()-hours*3600
                os.utime(path,(t,t))

    def test_config_compatibility_and_validation(self):
        file=u.DATA/'fw-BlackList-URLs.txt'
        file.write_text(self.url+'\nhttps://www.spamhaus.org/drop/drop_v4.json\n'
                        'https://example.net/list mode=monitor interval=2h max-age=4h\n')
        a,b,c=u.inputs()
        self.assertEqual(a.mode,'required')
        self.assertEqual(a.interval,11*3600)
        self.assertEqual(b.format,'spamhaus-v4')
        self.assertEqual(b.interval,24*3600)
        self.assertIsNone(b.max_data_age)
        self.assertEqual(c.mode,'monitor')
        file.write_text('https://www.spamhaus.org/drop/drop_v6.json max-data-age=336h\n')
        self.assertEqual(u.inputs()[0].max_data_age,336*3600)
        for bad in (
            self.url+' interval=0h',
            self.url+' max-age=1h',
            self.url+' format=spamhaus-v6',
            self.url+' mode=monitor',
            'http://example.org/list',
            self.url+' mode=required mode=optional',
            self.url+'\n'+self.url,
            'https://www.spamhaus.org/drop/drop_v4.json interval=12h',
            'https://www.spamhaus.org/drop/drop_v4.json format=text',
            self.url+' max-data-age=48h',
            'https://www.spamhaus.org/drop/drop_v6.json max-data-age=721h',
            'https://www.spamhaus.org/drop/drop_v6.json max-data-age=0h',
        ):
            with self.subTest(bad=bad):
                file.write_text(bad+'\n')
                with self.assertRaises(ValueError): u.inputs()

    def spamhaus(self,version=4,**changes):
        rows=[{'cidr':'198.51.100.0/24' if version==4 else '2001:db8::/32',
               'sblid':'SBL123','rir':'arin'}]
        meta={'type':'metadata','timestamp':int(self.clock),'records':1,
              'copyright':'(c) The Spamhaus Project','terms':'https://www.spamhaus.org/drop/terms/'}
        meta.update(changes)
        return ('\n'.join(json.dumps(x) for x in rows+[meta])+'\n').encode()

    def test_spamhaus_json_and_attribution(self):
        for v in (4,6):
            f=u.Feed(f'https://www.spamhaus.org/drop/drop_v{v}.json',f'spamhaus-v{v}')
            data=self.spamhaus(v)
            rows,meta=u.validate_payload(f,data,self.clock)
            self.assertEqual(rows[0][0],v)
            self.assertIn('Spamhaus',meta['copyright'])
            for bad in (data.splitlines()[0],data+b'{}\n',
                        self.spamhaus(10-v),
                        self.spamhaus(v,timestamp=self.clock+1000),
                        self.spamhaus(v,timestamp=None),
                        self.spamhaus(v,timestamp=True),
                        self.spamhaus(v,timestamp=0),
                        self.spamhaus(v,timestamp=float('inf')),
                        self.spamhaus(v,timestamp=float('nan')),
                        self.spamhaus(v,records=2),
                        self.spamhaus(v,copyright='unattributed'),
                        self.spamhaus(v,type='unknown'),
                        data.replace(b'"cidr":',b'"cidr":"8.8.8.0/24","cidr":')):
                with self.subTest(v=v,bad=bad):
                    with self.assertRaises(ValueError):
                        u.validate_payload(f,bad,self.clock)

    def test_spamhaus_data_age_independent_of_cache_age(self):
        f=u.Feed('https://www.spamhaus.org/drop/drop_v6.json','spamhaus-v6',
                 interval=24*3600,max_age=48*3600)
        old=self.spamhaus(6,timestamp=int(self.clock-6*86400))
        rows,meta=u.validate_payload(f,old,self.clock)
        self.assertEqual(len(rows),1)
        self.assertGreater(self.clock-meta['timestamp'],f.max_age)
        with self.assertRaisesRegex(ValueError,'max-data-age'):
            u.validate_payload(f._replace(max_data_age=48*3600),old,self.clock)
        self.assertEqual(u.validate_payload(f._replace(max_data_age=336*3600),
                                            old,self.clock),(rows,meta))
        with mock.patch.object(u,'download',return_value=old) as dl:
            self.assertEqual(u.fetch(f).status,'downloaded')
            self.assertEqual(u.fetch(f).status,'scheduled-cache')
            self.assertEqual(dl.call_count,1)
            self.age(f,25)
            dl.side_effect=OSError('offline')
            self.assertEqual(u.fetch(f).status,'fallback-cache')
            self.age(f,49)
            with self.assertRaisesRegex(ValueError,'cache expired'):
                u.fetch(f)
            self.assertEqual(dl.call_count,3)

    def test_spamhaus_provider_age_reporting(self):
        url='https://www.spamhaus.org/drop/drop_v6.json'
        (u.DATA/'fw-BlackList-URLs.txt').write_text(self.url+'\n'+url+'\n')
        base=[u.net(f'198.51.100.{2*i}') for i in range(110)]
        base.extend(u.net(f'3fff:1::{2*i}') for i in range(110))
        stamp=int(self.clock-6*86400)
        def fetch(feed):
            if feed.url==url:
                rows,meta=u.validate_payload(feed,self.spamhaus(6,timestamp=stamp),self.clock)
                return u.FeedResult(rows,'downloaded',0,meta)
            return u.FeedResult(base,'downloaded',0,{})
        with mock.patch.object(u,'fetch',side_effect=fetch), mock.patch.object(u,'log') as log:
            u.preview()
        report=json.loads((u.ROOT/'feed-stats.json').read_text())
        entry=next(e for e in report['feeds'] if e['source']==url)
        self.assertEqual(entry['provider_timestamp'],stamp)
        self.assertGreaterEqual(entry['provider_age_seconds'],6*86400)
        self.assertEqual(entry['cache_age_seconds'],0)
        self.assertTrue(any('review dataset age' in c.args[0] for c in log.call_args_list))

    def test_persistent_rate_limit_fallback_and_expiry(self):
        data=b'198.51.100.1\n'
        with mock.patch.object(u,'download',return_value=data) as dl:
            a=u.fetch(self.feed)
            self.assertEqual(a.status,'downloaded')
            self.assertEqual(dl.call_count,1)
            # New runtime directory simulates /run loss on reboot.
            u.ROOT=u.DATA/'new-run'
            u.ROOT.mkdir(mode=0o700)
            self.assertEqual(u.fetch(self.feed).status,'scheduled-cache')
            self.assertEqual(dl.call_count,1)
            self.age(self.feed,13)
            dl.side_effect=OSError('offline')
            self.assertEqual(u.fetch(self.feed).status,'fallback-cache')
            self.assertEqual(dl.call_count,2)
            self.assertEqual(u.fetch(self.feed).status,'scheduled-cache')
            self.assertEqual(dl.call_count,2)
            self.age(self.feed,49)
            with self.assertRaises(ValueError): u.fetch(self.feed)
            self.assertEqual(dl.call_count,3)

    def test_failed_attempt_rate_limited_without_cache(self):
        with mock.patch.object(u,'download',side_effect=OSError('offline')) as dl:
            for _ in range(2):
                with self.assertRaises(ValueError): u.fetch(self.feed)
            self.assertEqual(dl.call_count,1)

    def test_invalid_download_keeps_validated_cache(self):
        with mock.patch.object(u,'download',return_value=b'198.51.100.1\n') as dl:
            u.fetch(self.feed)
            path=u.CACHE/(u.feed_id(self.feed)+'.cache')
            saved=path.read_bytes()
            self.age(self.feed,13)
            dl.return_value=b'<html>bad</html>'
            with self.assertRaises(ValueError): u.fetch(self.feed)
            self.assertEqual(path.read_bytes(),saved)
            self.age(self.feed,13)
            optional=self.feed._replace(mode='optional')
            self.assertEqual(u.fetch(optional).status,'fallback-cache')
            self.assertEqual(path.read_bytes(),saved)

    def test_checksum_corruption_rejected(self):
        with mock.patch.object(u,'download',return_value=b'198.51.100.1\n'):
            u.fetch(self.feed)
            path=u.CACHE/(u.feed_id(self.feed)+'.cache')
            path.write_bytes(path.read_bytes().replace(b'100.1',b'100.2'))
            with self.assertRaises(ValueError): u.fetch(self.feed)

    def test_oversize_and_wrong_family(self):
        for payload in (b'0.0.0.0/0\n',b'128.0.0.0/1\n',b'\xff'):
            with self.assertRaises(ValueError): u.validate_payload(self.feed,payload,self.clock)
        f=u.Feed('https://www.team-cymru.org/Services/Bogons/fullbogons-ipv6.txt')
        with self.assertRaises(ValueError): u.validate_payload(f,b'198.51.100.1\n',self.clock)
        f=u.Feed('https://iplists.firehol.org/files/firehol_level1.netset')
        rows,_=u.validate_payload(f,b'224.0.0.0/3\n198.51.100.1\n',self.clock)
        self.assertEqual(len(rows),1)

    def test_exclusive_counts_against_small_set_oracle(self):
        rng=random.Random(1234)
        for _ in range(100):
            sets=[{rng.randrange(64) for _ in range(rng.randrange(32))}
                  for _ in range(rng.randrange(1,8))]
            ranges=[u.merge((n,n) for n in group) for group in sets]
            expected=[len(group-set().union(*(s for i,s in enumerate(sets) if i!=j)))
                      for j,group in enumerate(sets)]
            self.assertEqual(u.exclusive_counts(ranges),expected)
        # IPv6 end boundary cannot overflow or truncate Python integers.
        top=2**128-1
        self.assertEqual(u.exclusive_counts([[(top-5,top)],[(top,top)]]),[5,0])

    def test_monitor_and_optional_do_not_break_candidate(self):
        (u.DATA/'fw-BlackList-URLs.txt').write_text(
            self.url+'\nhttps://example.net/monitor mode=monitor\n'
            'https://example.net/optional mode=optional\n')
        base=[]
        for i in range(110):
            base+=[u.net(f'198.51.100.{2*i}'),u.net(f'2001:db8:1::{2*i}')]
        def fetch(feed):
            if feed.mode=='monitor':
                return u.FeedResult([u.net('198.51.100.0'),u.net('198.51.100.1'),
                              u.net('192.0.2.1')],'downloaded',0,{})
            if feed.mode=='optional': raise OSError('offline')
            return u.FeedResult(base,'downloaded',0,{})
        with mock.patch.object(u,'fetch',side_effect=fetch):
            u.preview()
        report=json.loads((u.ROOT/'feed-stats.json').read_text())
        self.assertEqual(report['candidate_sha256'],u.digest(u.ROOT))
        m=next(e for e in report['feeds'] if e['mode']=='monitor')
        self.assertEqual(m['ipv4_additional_addresses'],1)
        self.assertEqual(m['ipv4_addresses'],2) # whitelist removed
        self.assertNotIn('198.51.100.1/32',(u.ROOT/'4').read_text().splitlines())
        self.assertTrue(any(e['status']=='unavailable' for e in report['feeds']))
        with mock.patch.object(u,'fetch',side_effect=OSError('offline')):
            with self.assertRaises(ValueError): u.preview()
        self.assertFalse((u.ROOT/'ready').exists())
        self.assertFalse((u.ROOT/'feed-stats.json').exists())

    def test_cache_size_and_permissions(self):
        with mock.patch.object(u,'download',return_value=b'198.51.100.1\n'):
            u.fetch(self.feed)
        cache=u.CACHE/(u.feed_id(self.feed)+'.cache')
        self.assertEqual(cache.stat().st_mode&0o777,0o600)
        self.assertEqual(u.CACHE.stat().st_mode&0o777,0o700)
        cache.chmod(0o644)
        with self.assertRaises(ValueError): u.fetch(self.feed)
        cache.chmod(0o600)
        other=u.Feed('https://example.net/list')
        with mock.patch.object(u,'MAX_CACHE',1), mock.patch.object(
                u,'download',return_value=b'198.51.100.2\n'):
            with self.assertRaises(ValueError): u.fetch(other)
        self.assertFalse((u.CACHE/(u.feed_id(other)+'.cache')).exists())
        self.assertTrue(cache.exists())

    def test_previous_policy_cannot_auto_apply(self):
        (u.DATA/'fw-BlackList-URLs.txt').write_text(self.url+'\n')
        u.STORE.mkdir()
        (u.STORE/'index').write_text(json.dumps({'policy':'v3.1-old-policy'}))
        with mock.patch.object(u,'preview') as preview:
            with self.assertRaisesRegex(ValueError,'manual approval required'):
                u.run(SimpleNamespace(apply=None,restore=False,rollback=False,
                                      stage_test=False,auto=True))
            preview.assert_not_called()

    def test_policy_change_requires_review(self):
        file=u.DATA/'fw-BlackList-URLs.txt'
        file.write_text(self.url+'\n')
        one=u.policy()
        file.write_text(self.url+' mode=optional\n')
        self.assertNotEqual(one,u.policy())


if __name__ == '__main__':
    unittest.main()
