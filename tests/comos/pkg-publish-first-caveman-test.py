#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('publisher', ROOT/'scripts/comos-pkg-publish-first-caveman.py')
pub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pub)
from pkg_manager import keygen, pack_package, verify_package


class PublishTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base = Path(t.name)
        self.repo = self.base/'data/pkg-repo'
        self.incoming = self.base/'data/pkg-repo-staging/incoming'
        for p in (self.repo/'trust', self.incoming, self.base/'data/pkg-repo-staging/validated',
                  self.base/'data/pkg-repo-admin'):
            p.mkdir(parents=True)
        keys = keygen('trial', self.base/'keys')
        key = Path(keys['public_key']).read_bytes()
        (self.repo/'trust/trial.pub.pem').write_bytes(key)
        self.pin = pub.digest(key)
        self.old = b'{"schema":"comos.pkg.index.v1","created_unix":0,"packages":[]}\n'
        (self.repo/'index.json').write_bytes(self.old)
        payload = self.base/'payload'
        (payload/'bin').mkdir(parents=True)
        (payload/'bin/sis-caveman').write_text('#!/usr/bin/env python3\nprint("fixture")\n')
        self.archive = self.incoming/pub.NAME
        pack_package(dict(name='sis-caveman', version='0.1.0-comos.1', arch='noarch',
                          abi='comos-abi-1', role='shared', category='app',
                          license='GPL-3.0-only', signer='trial', dependencies=[],
                          exports=['bin/sis-caveman']), payload, Path(keys['private_key']), self.archive)
        self.hash = pub.digest(self.archive.read_bytes())

    def run_publish(self, archive_hash=None):
        return pub.publish(self.base, pub.digest(self.old), archive_hash or self.hash, self.pin, 'trial')

    def test_first_publish_and_replay_rejected(self):
        out = self.run_publish()
        self.assertEqual(out['state'], 'PUBLISHED')
        index = json.loads((self.repo/'index.json').read_text())
        self.assertEqual(index['packages'][0]['archive_sha256'], self.hash)
        verify_package(self.repo/pub.NAME, self.repo/'trust', expect_role='server')
        with self.assertRaises(ValueError): self.run_publish()
        self.assertEqual(pub.digest((self.repo/pub.NAME).read_bytes()), self.hash)

    def test_tampering_no_publication(self):
        with self.archive.open('ab') as f: f.write(b'tamper')
        with self.assertRaises(ValueError): self.run_publish()
        self.assertEqual((self.repo/'index.json').read_bytes(), self.old)
        self.assertFalse((self.repo/pub.NAME).exists())

    def test_wrong_signature_even_with_matching_archive_hash(self):
        # Replace key with another valid key; pin follows that key only in fixture.
        key = keygen('other', self.base/'other')
        raw = Path(key['public_key']).read_bytes()
        (self.repo/'trust/trial.pub.pem').write_bytes(raw)
        self.pin = pub.digest(raw)
        with self.assertRaises(ValueError): self.run_publish()
        self.assertEqual((self.repo/'index.json').read_bytes(), self.old)
        self.assertFalse((self.repo/pub.NAME).exists())


if __name__ == '__main__':
    unittest.main()
