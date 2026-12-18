import hashlib,importlib.util,json,pathlib,secrets,shlex,shutil,subprocess,tempfile,uuid,tarfile,io,traceback
R=pathlib.Path.cwd(); E=R/'development/evidence/COMOS-CAVEMAN-PKG-EXP01-QEMU-2026-12-18'
spec=importlib.util.spec_from_file_location('m1',R/'tests/comos/m1-qemu-verify.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
A=R/'build/pkg-caveman-exp01/sis-caveman-0.1.0-comos.1.comos-pkg.tar'; expected='d24c7eb1326380bf03f226be65c5c8c2fa4d765e0a3dbe237ff548f053a2ca0b'
report={'state':'FAIL','package_sha256':sha(A),'physical_modified':False,'published':False,'private_key_transferred':False,'checks':{}}
assert sha(A)==expected
source=R/'build/comos-pkg-integration-01/root-after.ext2'; report['root_source_sha256']=sha(source)
assert report['root_source_sha256']==json.loads((source.parent/'receipt.json').read_text())['root_after_sha256']
try:
 with tempfile.TemporaryDirectory(prefix='caveman-qemu-') as tmp:
  w=pathlib.Path(tmp);o=w/'output';(o/'images').mkdir(parents=True);(o/'host').symlink_to(R/'output/comos-s-physical-m1/host',target_is_directory=True)
  (o/'images/rootfs.ext2').symlink_to(source)
  for n in ('efi-part','bzImage'):(o/'images'/n).symlink_to(R/'output/comos-s-physical-m1/images'/n,target_is_directory=n=='efi-part')
  bundle=w/'input';bundle.mkdir();shutil.copyfile(A,bundle/'caveman.tar')
  pub=R/'build/comos-repo-official-01/repo/trust/comos-official-exp01.pub.pem';assert sha(pub)=='4fd22347b50e397863257a16a0bcb2847dd7d3a944f981c205fe3cb020a17ab5';shutil.copyfile(pub,bundle/pub.name)
  for n in ('comos-cdk-core-0.1.0.comos-pkg.tar','nano-8.3.1-fc42.comos-pkg.tar'):shutil.copyfile(R/'build/comos-repo-official-01/repo'/n,bundle/n)
  for variant,member in [('payload','payload.tar.gz'),('signature','manifest.sig')]:
   with tarfile.open(A) as src,tarfile.open(bundle/(variant+'-tampered.tar'),'w') as dst:
    for item in src.getmembers():
     data=src.extractfile(item).read()
     if item.name==member:data=bytes([data[0]^1])+data[1:]
     dst.addfile(item,io.BytesIO(data))
  password=secrets.token_hex(12);disk=m.build_test_disk(o,w,str(uuid.uuid4()),str(uuid.uuid4()),password,repo_bundle=bundle)
  conf=w/'dev-disabled';conf.write_text('COMOS_DEV_MODE=disabled\n');m.debugfs_replace(w/'rootfs.ext2','/etc/comos/devarea.conf',conf,'0644')
  parts=json.loads(subprocess.check_output(['sfdisk','--json',str(disk)]))['partitiontable']
  offset=parts['partitions'][1]['start']*parts['sectorsize']
  with disk.open('r+b') as dst,(w/'rootfs.ext2').open('rb') as src:
   dst.seek(offset);shutil.copyfileobj(src,dst)
  code,vars_src=m.find_ovmf();vars=w/'vars.fd';shutil.copyfile(vars_src,vars)
  cmd=m.qemu_cmd(code,vars,disk,False);(E/'qemu-command.json').write_text(json.dumps(cmd,indent=2)+'\n')
  with m.SerialSession(cmd,E/'serial.log',420) as vm:
   vm.login_root(password)
   def run(name,body,operator=True,expect=0):
    command='su -s /bin/sh operator -c '+shlex.quote('set -eu; '+body) if operator else body
    rc,out=vm.run(name,command,expect_rc=expect);(E/(name+'.log')).write_text(out);report['checks'][name]='PASS';return out
   run('fixture','mount -t tmpfs -o size=256m tmpfs /opt/comos-dev; mkdir -p /opt/comos-dev/packages; chown 1001:1001 /opt/comos-dev/packages; sha256sum /dev/vda2 > /run/root-before.sha; grep " / " /proc/mounts; ! touch /root/caveman-ro-test',False)
   run('runtime','uname -a; python3 --version; command -v comos-pkg; (command -v comos-pkg-verify || true); ! command -v ollama; ! command -v llama-cli; sha256sum /data/repo-input/caveman.tar')
   run('init','comos-pkg init --key /data/repo-input/comos-official-exp01.pub.pem --signer comos-official-exp01')
   for name in ('comos-cdk-core-0.1.0','nano-8.3.1-fc42'):run('baseline-'+name,'comos-pkg install /data/repo-input/'+name+'.comos-pkg.tar --activate')
   before=json.loads(run('baseline-status','comos-pkg status').strip());gen=before['current_generation']; baseline=set(before['active_packages'])
   run('signature-integrity','comos-pkg verify /data/repo-input/caveman.tar')
   for variant in ('payload','signature'):
    out=run('reject-'+variant,'comos-pkg install /data/repo-input/'+variant+'-tampered.tar --activate',expect=1)
    assert 'comos-pkg:' in out,out
   after=json.loads(run('after-rejections','comos-pkg status').strip());assert before==after
   run('install-activate','comos-pkg install /data/repo-input/caveman.tar --activate')
   active=json.loads(run('active-status','comos-pkg status').strip()); assert set(active['active_packages'])>baseline;activegen=active['current_generation']
   bin='/opt/comos-dev/packages/user-store/current/bin/sis-caveman'
   run('native-runtime',bin+' --comos-runtime')
   run('raw',"printf '  Olá COMOS!\n' > /tmp/raw.in; "+bin+' --raw --stats < /tmp/raw.in > /tmp/raw.out 2>/tmp/raw.stats; cmp /tmp/raw.in /tmp/raw.out; cat /tmp/raw.out /tmp/raw.stats; grep -q LLM=BYPASSED /tmp/raw.stats')
   run('tech',"printf 'operator@comos:~$ git status\nERROR 42 /data/test\n\n' > /tmp/tech.in; printf '$ git status\nERROR 42 /data/test\n' > /tmp/tech.expected; "+bin+' --tech --stats < /tmp/tech.in > /tmp/tech.out 2>/tmp/tech.stats; cmp /tmp/tech.expected /tmp/tech.out; cat /tmp/tech.out /tmp/tech.stats; grep -q LLM=BYPASSED /tmp/tech.stats')
   run('deactivate','comos-pkg deactivate sis-caveman; test ! -e '+bin)
   state=json.loads(run('deactivated-status','comos-pkg status').strip());assert set(state['active_packages'])==baseline
   run('rollback-active','comos-pkg rollback '+str(activegen)+'; '+bin+' --comos-runtime')
   state=json.loads(run('rollback-active-status','comos-pkg status').strip());assert state['active_packages']==active['active_packages']
   run('rollback-baseline','comos-pkg rollback '+str(gen)+'; test ! -e '+bin)
   final=json.loads(run('final-status','comos-pkg status').strip());assert set(final['active_packages'])==baseline
   for sid in baseline:run('preserved-'+sid,'comos-pkg verify-installed '+sid)
   run('baseline-execution','/opt/comos-dev/packages/user-store/current/bin/comos-cdk-ext; /opt/comos-dev/packages/user-store/current/bin/nano --version')
   run('root-preserved','sha256sum /dev/vda2 > /run/root-after.sha; cmp /run/root-before.sha /run/root-after.sha; cat /run/root-after.sha; grep -q " / ext4 ro," /proc/mounts; ! touch /root/caveman-ro-test',False)
   run('generations','comos-pkg generations')
   vm.send('poweroff');vm.wait_poweroff()
  assert sha(source)==report['root_source_sha256'];assert sha(A)==expected
  report.update(state='PASS',baseline_packages=sorted(baseline),initial_generation=gen,fixture='COMOS-S official repository integration root; disposable data and tmpfs development store; two real official baseline packages; no network')
except Exception as exc:
 report['error']=str(exc);(E/'failure.log').write_text(traceback.format_exc());raise
finally:
 (E/'summary.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n');print(json.dumps(report,indent=2,ensure_ascii=False))
