#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
from pathlib import Path
import sys,tempfile,unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'foundation/python'))
import elf_closure

class Closure(unittest.TestCase):
    def test_target_runpath_is_honored(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'usr/bin').mkdir(parents=True);(root/'usr/bin/weston').touch()
            (root/'usr/lib/weston').mkdir(parents=True);(root/'usr/lib/weston/libexec_weston.so.0').touch()
            def inspect(command,**kwargs):
                return ' (NEEDED) Shared library: [libexec_weston.so.0]\n (RUNPATH) Library runpath: [$ORIGIN/../lib/weston]' if command[-1].endswith('/weston') else ''
            with patch.object(elf_closure.subprocess,'check_output',side_effect=inspect):
                result=elf_closure.verify(root,['/usr/bin/weston'])
            self.assertIn('/usr/lib/weston/libexec_weston.so.0',result)
    def test_missing_runtime_dependency_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'usr/bin').mkdir(parents=True);(root/'usr/bin/client').touch()
            with patch.object(elf_closure.subprocess,'check_output',return_value=' (NEEDED) Shared library: [libsis_graph_vector.so]'):
                with self.assertRaisesRegex(ValueError,'missing runtime library libsis_graph_vector.so'):
                    elf_closure.verify(root,['/usr/bin/client'])
    def test_absolute_links_resolve_in_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'usr/lib').mkdir(parents=True);(root/'lib').symlink_to('/usr/lib')
            (root/'usr/lib/runtime.so').touch()
            self.assertEqual(elf_closure.resolve(root,'/lib/runtime.so'),root/'usr/lib/runtime.so')
            (root/'usr/lib/bad').symlink_to('../../../etc/passwd')
            with self.assertRaises(ValueError):elf_closure.resolve(root,'/lib/bad')

if __name__=='__main__':unittest.main(verbosity=2)
