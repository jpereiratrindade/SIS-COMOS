#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]

class Core(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.bin = Path(cls.temp.name) / 'comos-core'
        subprocess.run([os.environ.get('CXX','g++'), '-std=c++17', '-O2', '-Wall', '-Wextra', '-Wpedantic', '-Werror', str(ROOT/'package/comos-core/src/comos.cpp'), '-o', str(cls.bin)], check=True)
    def invoke(self, *args):
        return subprocess.run([str(self.bin), *map(str,args)], text=True, capture_output=True)
    def job(self):
        return tempfile.TemporaryDirectory(dir=self.temp.name)
    def test_inventory(self):
        r=self.invoke('inventory'); self.assertEqual(r.returncode,0,r.stderr)
        d=json.loads(r.stdout); self.assertEqual(d['schema'],1); self.assertGreater(d['cpu_online'],0)
        self.assertGreater(d['ram_pages'],0); self.assertTrue(all(not x['runtime_validated'] for x in d['gpu_devices']))
    def test_resume_matches_uninterrupted(self):
        with self.job() as a,self.job() as b:
            for job,n in [(a,10),(a,40),(b,50)]:
                r=self.invoke('train',job,n); self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual((Path(a)/'checkpoint').read_bytes(),(Path(b)/'checkpoint').read_bytes())
            d=json.loads(r.stdout); self.assertEqual(d['step'],50); self.assertLess(d['loss'],1e-8)
    def test_corrupt_checkpoint_refused(self):
        with self.job() as a:
            p=Path(a)/'checkpoint';p.write_text('bad\n')
            r=self.invoke('train',a,1); self.assertNotEqual(r.returncode,0);self.assertEqual(p.read_text(),'bad\n')
    def test_symlink_checkpoint_refused(self):
        with self.job() as a,self.job() as b:
            target=Path(b)/'target';target.write_text('protected');(Path(a)/'checkpoint').symlink_to(target)
            self.assertNotEqual(self.invoke('train',a,1).returncode,0);self.assertEqual(target.read_text(),'protected')
    def test_lock_refuses_concurrent_writer(self):
        import fcntl
        with self.job() as a, open(Path(a)/'.lock','w') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.assertNotEqual(self.invoke('train',a,1).returncode,0)
            self.assertFalse((Path(a)/'checkpoint').exists())
    def test_invalid_steps(self):
        with self.job() as a:
            for n in ('0','-1','1x','1000001'):
                self.assertNotEqual(self.invoke('train',a,n).returncode,0)
    def test_namespace_probe(self):
        before=os.uname().nodename
        r=self.invoke('namespace-probe')
        if r.returncode==77:self.skipTest(r.stderr.strip())
        self.assertEqual(r.returncode,0,r.stderr); self.assertEqual(os.uname().nodename,before)
        self.assertEqual(json.loads(r.stdout)['pid_child'],1)

if __name__=='__main__':unittest.main(verbosity=2)
