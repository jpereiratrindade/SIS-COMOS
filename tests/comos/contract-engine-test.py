#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'foundation/python'))
import part_contracts as engine
import build_state


class Contracts(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        (self.root/'.gitignore').write_text('output/\n.cache/\n')
        (self.root/'defconfig').write_text('BR2_x86_64=y\n')
        (self.root/'source').write_text('one')
        part = dict(sources=['source'], depends_on=[], authority='host only', failure='refuse', recovery='retry', acceptance=['hash'],
                    artifacts=['parts/a.tar'], operations=[dict(kind='stage', artifact='parts/a.tar', files=[dict(source='source', target='etc/a', mode='0644')])])
        self.spec = dict(schema=engine.SCHEMA, profile='sample', output='sample', buildroot_version='test', defconfig='defconfig', identity_inputs=['defconfig'], parts={'a':part})
        self.contract = self.root/'contract.json'; self.save()
        self.e = engine.Engine(self.root, self.contract)
        self.e.out.mkdir(parents=True); (self.e.out/'.config').write_text('BR2_x86_64=y\n')
        build_state.write_json(self.e.out/'.comos-configured-v2.json', {'identity': self.e.identity()})

    def save(self): self.contract.write_text(json.dumps(self.spec))
    def reload(self): self.save(); self.e = engine.Engine(self.root, self.contract)

    def test_stage_reuse_and_corruption(self):
        record = self.e.execute('a'); self.assertEqual(record['state'], 'succeeded')
        self.assertTrue(self.e.plan()['parts']['a']['reusable'])
        self.assertEqual(self.e.execute('a')['state'], 'reused')
        (self.e.out/'parts/a.tar').write_text('corrupt')
        self.assertFalse(self.e.plan()['parts']['a']['reusable'])

    def test_source_change_invalidates_dependents_only(self):
        self.spec['parts']['b'] = copy.deepcopy(self.spec['parts']['a'])
        (self.root/'secondary').write_text('independent')
        self.spec['parts']['b'].update(depends_on=['a'], sources=['secondary'], artifacts=['parts/b.tar'])
        self.spec['parts']['b']['operations'][0]['files'][0]['source']='secondary'
        self.spec['parts']['b']['operations'][0]['artifact']='parts/b.tar'
        self.reload()
        self.e.execute('a'); self.e.execute('b')
        (self.root/'source').write_text('two')
        p=self.e.plan(); self.assertFalse(p['parts']['a']['reusable']); self.assertFalse(p['parts']['b']['reusable'])
        self.assertEqual(p['configuration'], 'compatible')

    def test_dependency_order_and_absence(self):
        self.spec['parts']['a']['depends_on']=['missing']
        with self.assertRaisesRegex(ValueError,'Unknown dependency'):self.reload()
        self.spec['parts']['a']['depends_on']=['a']
        with self.assertRaisesRegex(ValueError,'cycle'):self.reload()

    def test_changed_configuration_rejects_reuse(self):
        (self.e.out/'.config').write_text('BR2_aarch64=y\n')
        with self.assertRaisesRegex(ValueError,'identity incompatible'):self.e.execute('a')

    def test_existing_unreceipted_artifact_not_admitted(self):
        self.e.stage(self.spec['parts']['a']['operations'][0])
        self.assertFalse(self.e.plan()['parts']['a']['reusable'])

    def test_contract_operation_change_invalidates_part(self):
        self.e.execute('a')
        self.spec['parts']['a']['operations'][0]['files'][0]['mode']='0755'
        self.reload()
        self.assertFalse(self.e.plan()['parts']['a']['reusable'])
        self.assertEqual(self.e.plan()['configuration'],'compatible')

    def test_broad_build_refused_before_execution(self):
        self.spec['parts']['a']['operations']=[dict(kind='make',targets=[],broad=True)];self.reload()
        with patch.object(subprocess,'run') as run:
            with self.assertRaisesRegex(ValueError,'explicit'):self.e.execute('a')
            run.assert_not_called()

    def test_unbounded_make_must_be_declared_broad(self):
        self.spec['parts']['a']['operations']=[dict(kind='make',targets=[])]
        with self.assertRaisesRegex(ValueError,'explicitly broad'): self.reload()

    def test_failed_command_keeps_failure_evidence(self):
        script=self.root/'fail';script.write_text('#!/bin/sh\nexit 9\n');script.chmod(0o755)
        self.spec['parts']['a']['operations']=[dict(kind='command',argv=['{workspace}/fail'])];self.reload()
        with self.assertRaises(subprocess.CalledProcessError):self.e.execute('a')
        record=json.loads(next((self.e.out/'comos-build-evidence-v2').glob('*.json')).read_text())
        self.assertEqual(record['state'],'failed')
        self.assertFalse((self.e.out/'.comos-part-a.json').exists())

    def test_source_race_has_no_success_receipt(self):
        original=self.e.stage
        def race(operation):
            original(operation);(self.root/'source').write_text('race')
        with patch.object(self.e,'stage',side_effect=race):
            with self.assertRaisesRegex(ValueError,'Source changed'):self.e.execute('a')
        self.assertFalse((self.e.out/'.comos-part-a.json').exists())

    def test_paths_symlinks_and_archive_escape(self):
        (self.root/'source').unlink();(self.root/'source').symlink_to('/etc/passwd')
        with self.assertRaisesRegex(ValueError,'Symlink|escapes'):self.e.execute('a')
        (self.root/'source').unlink();(self.root/'source').write_text('one')
        self.spec['parts']['a']['operations'][0]['files'][0]['target']='../escape';self.reload()
        with self.assertRaisesRegex(ValueError,'relative'):self.e.execute('a')

    def test_undeclared_operation_and_missing_identity(self):
        self.spec['parts']['a']['operations'][0]['kind']='shell'
        with self.assertRaisesRegex(ValueError,'Unknown operation'):self.reload()
        self.spec['parts']['a']['operations'][0]['kind']='stage'
        self.spec['identity_inputs']=['absent'];self.reload()
        with self.assertRaisesRegex(ValueError,'Missing identity'):self.e.plan()

    def test_artifact_permissions_and_effective_checks_invalidate_reuse(self):
        self.e.execute('a')
        (self.e.out/'parts/a.tar').chmod(0o777)
        self.assertFalse(self.e.plan()['parts']['a']['reusable'])
        (self.root/'fragment').write_text('CONFIG_TMPFS=y\n')
        config=self.e.out/'build/component/.config';config.parent.mkdir(parents=True)
        config.write_text('CONFIG_TMPFS=y\n')
        self.spec['parts']['a']['sources'].append('fragment')
        self.spec['parts']['a']['checks']=[dict(kind='kconfig-fragments',config='build/component/.config',fragments=['fragment'])]
        self.reload();self.e.execute('a')
        config.write_text('# CONFIG_TMPFS is not set\n')
        self.assertFalse(self.e.plan()['parts']['a']['reusable'])

    def test_undeclared_stage_inputs_and_outputs_refused(self):
        self.spec['parts']['a']['operations'][0]['artifact']='parts/other.tar'
        with self.assertRaisesRegex(ValueError,'Undeclared stage artifact'):self.reload()
        self.spec['parts']['a']['operations'][0]['artifact']='parts/a.tar'
        self.spec['parts']['a']['operations'][0]['files'][0]['source']='other'
        with self.assertRaisesRegex(ValueError,'Undeclared stage input'):self.reload()

    def test_misspelled_authority_and_unknown_checks_refused(self):
        self.spec['parts']['a']['operations'][0]['briad'] = True
        with self.assertRaisesRegex(ValueError,'contract fields'):self.reload()
        del self.spec['parts']['a']['operations'][0]['briad']
        self.spec['parts']['a']['checks']=[{'kind':'assume-valid'}]
        with self.assertRaisesRegex(ValueError,'Unknown declared check'):self.reload()

    def composition_script(self, action):
        target=self.e.out/'target';target.mkdir();(target/'installed').write_text('raw')
        script=self.root/'compose.py'
        script.write_text('#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\n'
                          'target=Path(sys.argv[1].split("=",1)[1])\n'+action)
        script.chmod(0o755)
        self.spec['parts']['a'].update(sources=['compose.py'],artifacts=['image-proof'],operations=[dict(kind='make',targets=[],broad=True,isolated_target=True)])
        self.reload()
        return script,target

    def test_finalization_uses_a_private_target_copy(self):
        script,target=self.composition_script('(target/"installed").write_text("finalized")\n(target.parents[2]/"image-proof").write_text("image")\n')
        with patch.object(self.e,'make',return_value=[str(script)]):record=self.e.execute('a',allow_broad=True)
        self.assertEqual((target/'installed').read_text(),'raw')
        self.assertEqual((Path(record['composition_target'])/'installed').read_text(),'finalized')
        self.assertEqual(record['state'],'succeeded')

    def test_finalization_refuses_original_cache_mutation(self):
        script,target=self.composition_script('(target.parents[2]/"target/installed").write_text("bad")\n')
        with patch.object(self.e,'make',return_value=[str(script)]):
            with self.assertRaisesRegex(ValueError,'original target'):self.e.execute('a',allow_broad=True)
        self.assertFalse((self.e.out/'.comos-part-a.json').exists())

    def test_finalization_does_not_admit_unbuilt_target_dependencies(self):
        script,target=self.composition_script('stamp=target.parents[2]/"build/new-package/.stamp_target_installed"\nstamp.parent.mkdir(parents=True)\nstamp.touch()\n')
        with patch.object(self.e,'make',return_value=[str(script)]):
            with self.assertRaisesRegex(ValueError,'target dependencies'):self.e.execute('a',allow_broad=True)
        self.assertFalse((self.e.out/'.comos-part-a.json').exists())

    def test_download_cache_is_not_buildroot_source_identity(self):
        br=self.e.br;br.mkdir(parents=True)
        (br/'Makefile').write_text('source')
        before=self.e.vendor_identity()
        (br/'dl').mkdir();(br/'dl/archive').write_text('download')
        self.assertEqual(before,self.e.vendor_identity())
        (br/'Makefile').write_text('modified source')
        self.assertNotEqual(before,self.e.vendor_identity())

    def test_private_input_changes_invalidate_receipt_without_exposing_contents(self):
        private=self.root/'credential';private.write_text('first-private-value');private.chmod(0o600)
        self.spec['parts']['a']['private_inputs']=['credential'];self.reload()
        record=self.e.execute('a')
        self.assertNotIn('first-private-value',json.dumps(record))
        private.write_text('changed-private-value')
        self.assertFalse(self.e.plan()['parts']['a']['reusable'])

    def test_other_output_not_reused(self):
        with self.assertRaisesRegex(ValueError,'dedicated output'):
            engine.Engine(self.root,self.contract,output=self.root/'output/old-offline')

    def test_server_contract_has_no_external_dependencies(self):
        spec=engine.validate(json.loads((ROOT/'contracts/server-physical-parts.json').read_text()))
        self.assertEqual(set(engine.order(spec)),{'base-packages','kernel','foundation',
                         'system-packages','operational-config','initialization','image'})
        self.assertTrue(spec['parts']['image']['operations'][0]['broad'])


if __name__=='__main__': unittest.main(verbosity=2)
