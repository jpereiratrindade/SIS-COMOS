# SPDX-License-Identifier: GPL-3.0-only
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]

def load(name):
    loader=importlib.machinery.SourceFileLoader(name,str(BASE/name))
    spec=importlib.util.spec_from_loader(name,loader)
    m=importlib.util.module_from_spec(spec); loader.exec_module(m); return m

D=load('comos-deploy'); B=load('comos-build')
ROOT='11111111-1111-1111-1111-111111111111'
DATA='22222222-2222-2222-2222-222222222222'
ESP='33333333-3333-3333-3333-333333333333'
OLD=f'''set default="0"
set timeout="5"
menuentry "COMOS-W Live UEFI (volatile RAM session - read-only media)" {{
    linux /bzImage root=PARTUUID={ROOT} rootwait ro console=tty0 console=ttyS0,115200n8
}}

menuentry "COMOS-W Live UEFI (USB persistent data partition)" {{
    linux /bzImage root=PARTUUID={ROOT} rootwait ro comos.data_partuuid={DATA} console=tty0 console=ttyS0,115200n8
}}
'''.encode()
RAM=f'''set default="0"
menuentry "COMOS-W Live UEFI - compatibility (RAM, volatile)" {{
    linux /bzImage ro console=tty0 nomodeset comos.boot=ram
    initrd /comos-w-ram.cpio.gz
}}
menuentry "COMOS-W Live UEFI - USB root" {{
    linux /bzImage root=PARTUUID={ROOT} rootwait ro rootflags=noload console=tty0 nomodeset comos.boot=usb
}}
'''.encode()

class Deploy(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.esp=Path(self.tmp.name); (self.esp/'EFI/BOOT').mkdir(parents=True)
        (self.esp/'bzImage').touch(); (self.esp/'comos-w-ram.cpio.gz').touch()
        self.cfg=self.esp/D.CFG; self.cfg.write_bytes(OLD)
        self.id=dict(esp=str(self.esp),device='/dev/fake1',disk='/dev/fake',esp_partuuid=ESP,root_partuuid=ROOT,data_partuuid=DATA)
    def test_legacy_edit(self):
        changed=D.edit(OLD,self.id,0,'compatibility','local')
        _,entries=D.parse(changed,self.id)
        self.assertEqual(len(entries),3)
        self.assertIn('console=tty0 nomodeset',entries[0].group())
        self.assertNotIn('ttyS0',entries[0].group())
        self.assertIn('ttyS0',entries[2].group())
        self.assertIn('comos.data_partuuid='+DATA,entries[1].group())
        self.assertEqual(D.edit(changed,self.id,0,'compatibility','local'),changed)
    def test_ram_edit(self):
        changed=D.edit(RAM,self.id,0,'native','local')
        _,entries=D.parse(changed,self.id)
        self.assertNotIn('nomodeset',entries[0].group())
        self.assertIn('initrd /comos-w-ram.cpio.gz',entries[0].group())
        self.assertIn('nomodeset',entries[-1].group())
    def test_mismatched_root(self):
        with self.assertRaises(ValueError): D.parse(OLD.replace(ROOT.encode(),ESP.encode()),self.id)
    def test_mismatched_data(self):
        with self.assertRaises(ValueError): D.parse(OLD.replace(DATA.encode(),ESP.encode()),self.id)
    def test_missing_payload(self):
        (self.esp/'comos-w-ram.cpio.gz').unlink()
        with self.assertRaises(ValueError): D.parse(RAM,self.id)
    def test_invalid_policy(self):
        with self.assertRaises(ValueError): D.edit(OLD,self.id,0,'bad','local')
    def test_readonly_plan(self):
        with patch.object(D,'identify',return_value=(self.id,False)):
            p,b,a,rw=D.plan(self.esp,0,'compatibility','local')
        self.assertFalse(rw); self.assertEqual(self.cfg.read_bytes(),OLD); self.assertNotEqual(p['before_sha256'],p['after_sha256'])
    def test_stale_plan(self):
        with patch.object(D,'identify',return_value=(self.id,True)):
            p,*_=D.plan(self.esp,0,'compatibility','local')
            saved=self.esp/'plan.json'; saved.write_text(json.dumps(p))
            self.cfg.write_bytes(OLD+b'\n# changed\n')
            with self.assertRaisesRegex(ValueError,'stale'): D.apply(saved,self.esp)
    def test_rollback_plan(self):
        with patch.object(D,'identify',return_value=(self.id,True)):
            p,b,a,_=D.plan(self.esp,0,'compatibility','local')
            self.cfg.write_bytes(a)
            (self.esp/'before.cfg').write_bytes(b)
            tx=self.esp/'transaction.json'; tx.write_text(json.dumps({'schema':'comos.boot.transaction.v1','state':'APPLIED','plan':p}))
            rp,_,desired,_=D.plan(self.esp,rollback=tx)
            self.assertEqual(desired,OLD); self.assertEqual(rp['after_sha256'],D.sha(OLD))
    def test_atomic_regular_file(self):
        D.write_atomic(self.cfg,b'test'); self.assertEqual(self.cfg.read_bytes(),b'test')
    def test_reject_same_fs_backup(self):
        with patch.object(D,'identify',return_value=(self.id,True)),patch.object(D,'checker'):
            p,*_=D.plan(self.esp,0,'compatibility','local'); saved=self.esp/'plan.json'; saved.write_text(json.dumps(p))
            with self.assertRaisesRegex(ValueError,'different filesystem'): D.apply(saved,self.esp)
    @unittest.skipUnless(Path('/dev/shm').is_dir(), 'separate tmpfs unavailable')
    def test_apply_and_rollback_files(self):
        with tempfile.TemporaryDirectory(dir='/dev/shm') as d:
            backup=Path(d)
            if backup.stat().st_dev==self.esp.stat().st_dev: self.skipTest('same filesystem')
            with patch.object(D,'identify',return_value=(self.id,True)),patch.object(D,'checker'):
                p,_,changed,_=D.plan(self.esp,0,'compatibility','local')
                saved=backup/'plan.json';saved.write_text(json.dumps(p))
                tx=Path(D.apply(saved,backup));self.assertEqual(self.cfg.read_bytes(),changed)
                self.assertEqual((tx.parent/'before.cfg').read_bytes(),OLD)
                self.assertEqual(json.loads(tx.read_text())['state'],'APPLIED')
                rp,*_=D.plan(self.esp,rollback=tx);saved.write_text(json.dumps(rp))
                D.apply(saved,backup);self.assertEqual(self.cfg.read_bytes(),OLD)
    def test_identify_reject_internal_disk(self):
        fs={'filesystems':[{'source':'/dev/null','target':str(self.esp),'fstype':'vfat','options':'ro'}]}
        dev={'blockdevices':[{'name':'/dev/fake','type':'disk','tran':'sata','pttype':'gpt','children':[{'name':'/dev/null'}]}]}
        with patch.object(D,'query',side_effect=[fs,dev]):
            with self.assertRaisesRegex(ValueError,'USB'): D.identify(self.esp)
    def test_identify_valid(self):
        fs={'filesystems':[{'source':'/dev/null','target':str(self.esp),'fstype':'vfat','options':'ro'}]}
        def part(name,kind,ident,label,fs,label_fs=None,mounts=None):
            return dict(name=name,parttype=kind,partuuid=ident,partlabel=label,fstype=fs,label=label_fs,mountpoints=mounts)
        parts=[part('/dev/null',D.ESP_TYPE,ESP,'boot','vfat',mounts=[str(self.esp)]),part('/dev/fake2',D.ROOT_TYPE,ROOT,'comos-w-root','ext4'),part('/dev/fake3',D.DATA_TYPE,DATA,'comos-w-data','ext4','COMOS_W_DATA')]
        dev={'blockdevices':[dict(name='/dev/fake',type='disk',tran='usb',pttype='gpt',children=parts)]}
        with patch.object(D,'query',side_effect=[fs,dev]):
            ident,rw=D.identify(self.esp); self.assertFalse(rw); self.assertEqual(ident['root_partuuid'],ROOT)

class Build(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        d=Path(self.tmp.name); self.w=d/'W'; self.br=d/'br'; self.out=d/'out'
        for p in (self.w/'package/sis-example',self.br,self.out):p.mkdir(parents=True)
        (self.w/'package/sis-example/sis-example.mk').write_text('SIS_EXAMPLE_SITE_METHOD = local\n')
        (self.br/'Makefile').write_text('export BR2_VERSION := 2026.08.1\n')
        (self.out/'.config').write_text('BR2_TARGET_GENERIC_HOSTNAME="comos-w-live"\nBR2_x86_64=y\nBR2_PACKAGE_SIS_EXAMPLE=y\n')
        (self.out/'.comos-foundation-pin').write_text('abc\n')
    def git(self,repo,*args):
        if args[0]=='ls-files':return '160000 abc 0 dependencies/SIS-COMOS'
        if args[0]=='rev-parse':return 'abc'
        return ''
    def plan(self,component,profile='live',**kwargs):
        with patch.object(B,'git',side_effect=self.git),patch.object(B.subprocess,'check_output',return_value=b''):
            return B.make_plan(self.w,self.br,self.out,profile,component,4,**kwargs)
    def test_package(self):
        p=self.plan('package',package='sis-example'); self.assertEqual(p['command'][-1],'sis-example-rebuild'); self.assertTrue(p['assembly_required']); self.assertNotIn('all',p['command'])
    def test_package_missing(self):
        with self.assertRaisesRegex(ValueError,'not enabled'):self.plan('package',package='sis-unknown')
    def test_explicit_override(self):
        p=self.plan('package',package='sis-example',source_dir=self.w/'package/sis-example',operation='reconfigure'); self.assertIn(f'SIS_EXAMPLE_OVERRIDE_SRCDIR={self.w / "package/sis-example"}',p['command']); self.assertEqual(p['command'][-1],'sis-example-reconfigure')
    def test_reject_unknown_recipe(self):
        (self.w/'package/sis-example/sis-example.mk').unlink()
        with self.assertRaisesRegex(ValueError,'recipe missing'):self.plan('package',package='sis-example')
    def test_kernel(self): self.assertEqual(self.plan('kernel')['command'][-1],'linux-rebuild')
    def test_assembly(self):
        p=self.plan('assemble'); self.assertEqual(p['command'][-1],'build'); self.assertFalse(p['assembly_required'])
    def test_profile_mismatch(self):
        with self.assertRaisesRegex(ValueError,'profile mismatch'):self.plan('kernel','qemu')
    def test_pin_mismatch(self):
        (self.out/'.comos-foundation-pin').write_text('different')
        with self.assertRaisesRegex(ValueError,'matching output'):self.plan('kernel')
    def test_inventory_graph_and_legacy(self):
        graph=self.w/'package/sis-graph';graph.mkdir();(graph/'sis-graph.mk').touch()
        with (self.out/'.config').open('a') as f:f.write('BR2_PACKAGE_SIS_GRAPH=y\nBR2_PACKAGE_QT6BASE=y\n')
        inv=B.inventory(self.w,self.br,self.out)
        self.assertEqual(inv['legacy_qt_symbols'],['BR2_PACKAGE_QT6BASE'])
        self.assertEqual([p['package'] for p in inv['sis_graph_recipe_matches']],['sis-graph'])
        self.assertIn('sis-example',[p['package'] for p in inv['direct_recipe_matches']])
    def graph_setup(self):
        self.out=self.w/'output/live-uefi-x86_64-comos-w-graph'
        self.out.mkdir(parents=True)
        (self.out/'.comos-graph-profile').write_text('abc\n')
        (self.out/'.config').write_text('BR2_TARGET_GENERIC_HOSTNAME="comos-w-graph"\nBR2_x86_64=y\nBR2_PACKAGE_SIS_GRAPH=y\nBR2_PACKAGE_QT6_ARCH_SUPPORTS=y\n')
        recipe=self.w/'package/sis-graph';recipe.mkdir();(recipe/'sis-graph.mk').touch()
    def test_graph_package(self):
        self.graph_setup();p=self.plan('package','graph',package='sis-graph')
        self.assertEqual(p['preflight'],[str(self.w/'scripts/graph-live-build.sh'),'check'])
        self.assertEqual(p['command'][-1],'sis-graph-rebuild')
        self.assertFalse(B.inventory(self.w,self.br,self.out)['legacy_qt_symbols'])
    def test_graph_reject_qt(self):
        self.graph_setup()
        with (self.out/'.config').open('a') as f:f.write('BR2_PACKAGE_QT6=y\n')
        with self.assertRaisesRegex(ValueError,'legacy'): self.plan('kernel','graph')
    def test_graph_reject_mixed_boot_assembly(self):
        self.graph_setup();p=self.w/'board/comos-w-live/post-image-efi.sh';p.parent.mkdir(parents=True);p.write_text('build-ram-initramfs.py')
        with self.assertRaisesRegex(ValueError,'predates RAM'):self.plan('assemble','graph')
    def test_graph_assembly(self):
        self.graph_setup();p=self.plan('assemble','graph')
        self.assertEqual(p['command'],[str(self.w/'scripts/graph-live-build.sh'),'build'])
    def test_stamps(self):
        p=self.out/'build/ui/.stamp_built';p.parent.mkdir(parents=True);p.touch();self.assertIn('build/ui/.stamp_built',B.stamps(self.out))

if __name__=='__main__': unittest.main(verbosity=2)
