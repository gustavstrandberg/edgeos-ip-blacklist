"""Offline smoke test. No network, root access or real ipsets required."""
import importlib.util
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest

spec = importlib.util.spec_from_file_location('updater', Path(__file__).with_name('edgeos-blacklist.py'))
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)


class UpdateTest(unittest.TestCase):
    def test_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            u.DATA = Path(d)
            u.ROOT = u.DATA/'run'
            u.ROOT.mkdir()
            u.STORE = u.DATA/'store'
            u.log = lambda *a: None
            (u.DATA/'LocalWhiteList.txt').write_text('192.0.2.0/24\n')
            (u.DATA/'fw-BlackList-URLs.txt').write_text('https://example.org/list\n')
            generation = 1

            def feed(url):
                for i in range(110):
                    yield u.net(f'198.51.{generation}.{2*i}')
                    yield u.net(f'2001:db8:{generation}::{2*i}')
                yield u.net('192.0.2.1')

            u.fetch = feed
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


if __name__ == '__main__':
    unittest.main()
