#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'foundation/python'))
import part_image
import build_state


class Image(unittest.TestCase):
    def test_install_into_real_ext4_copy_preserves_auth_and_binary(self):
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp); seed=root/'seed'; seed.mkdir()
            for name in part_image.AUTH_FILES:
                p=seed/name.lstrip('/'); p.parent.mkdir(parents=True,exist_ok=True); p.write_text('synthetic-'+p.name+'\n')
            p=seed/'usr/bin/session'; p.parent.mkdir(parents=True); p.write_text('old session')
            (seed/'usr/bin/sis-graph-wayland').write_text('cached GRAPH binary')
            source=root/'session.sh'; source.write_text('#!/bin/sh\necho updated\n')
            out=root/'output'; images=out/'images'; images.mkdir(parents=True)
            original=images/'rootfs.ext4'
            with original.open('wb') as stream:stream.truncate(32*1024*1024)
            subprocess.run(['mkfs.ext4','-q','-F','-d',str(seed),str(original)],check=True)
            before=build_state.sha(original)
            dest=root/'candidate'; dest.mkdir()
            result=part_image.candidate(root,out,dest,[{'source':'session.sh','target':'usr/bin/session','mode':'0755'}],['target/usr/bin/sis-graph-wayland'])
            self.assertEqual(before,build_state.sha(original))
            self.assertTrue(result['authentication_recovery_unchanged'])
            self.assertEqual(result['installed_files']['/usr/bin/session']['uid'],0)
            self.assertNotEqual(result['sha256'],before)
            self.assertTrue(all(c[0]=='debugfs' for c in result['commands']))

if __name__=='__main__':unittest.main(verbosity=2)
