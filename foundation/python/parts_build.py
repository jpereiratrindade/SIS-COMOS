# SPDX-License-Identifier: GPL-3.0-only
"""Independent part staging/builds, conservative cache migration and evidence."""
import argparse
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tarfile
import time
import build_state as state
import provenance


def read(path):
    return json.loads(path.read_text()) if path.is_file() else None


def effective(config):
    result = {}
    for line in config.read_text().splitlines():
        if line.startswith('# ') and line.endswith(' is not set'):
            result[line[2:-11]] = 'n'
        elif line.startswith(('BR2_', 'CONFIG_')) and '=' in line:
            key, value = line.split('=', 1); result[key] = value
    return result


def config_changes(before, after):
    # Removed disabled symbols have the same meaning as absent Kconfig symbols.
    return {key: {'before': before.get(key, 'n'), 'after': after.get(key, 'n')}
            for key in before.keys() | after.keys() if before.get(key, 'n') != after.get(key, 'n')}


VERSION_METADATA = frozenset(('BR2_EXTERNAL_COMOS_W_VERSION', 'BR2_EXTERNAL_ELO_OS_VERSION'))


def behavioral_changes(before, after):
    return {key: value for key, value in config_changes(before, after).items() if key not in VERSION_METADATA}


def observed(out, patterns):
    result = {}
    for pattern in patterns:
        for path in sorted(out.glob(pattern)):
            if path.is_file() and not path.is_symlink():
                st = path.stat()
                result[str(path.relative_to(out))] = {
                    'sha256': state.sha(path), 'mtime_ns': st.st_mtime_ns, 'size': st.st_size}
    return result


def changed(before, after):
    return sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))


def commands_for(part, make):
    if part == 'graph':
        return [make+['sis-graph-dirclean'], make+['sis-graph']]
    if part == 'kernel':
        return [make+['linux-reconfigure']]
    if part == 'assembly':
        return [make]
    return []


def source_groups(spec):
    return {name: part['sources'] for name, part in spec['parts'].items()}


def source_snapshot(root, spec):
    return {name: state.inventory(root, patterns) for name, patterns in source_groups(spec).items()}


def runtime_foundation_delta(common, old, new):
    names = state.git(common, 'diff', '--name-only', old, new).decode().splitlines()
    host_prefixes = ('build-system/', 'docs/', 'tests/')
    host_modules = {'foundation/python/build_state.py', 'foundation/python/provenance.py', 'foundation/python/part_image.py',
                    'foundation/python/parts_build.py', 'foundation/python/elf_closure.py', 'scripts/check-target-elf.py'}
    return [n for n in names if not n.startswith(host_prefixes) and n not in host_modules]


def boot_gaps(out):
    required = {
        'linux-*/.config': ('BLK_DEV_INITRD', 'RD_GZIP', 'BLK_DEV_LOOP', 'DEVTMPFS', 'TMPFS', 'EXT4_FS'),
        'busybox-*/.config': ('ASH', 'MOUNT', 'FEATURE_MOUNT_FLAGS', 'LOSETUP', 'SWITCH_ROOT', 'POWEROFF', 'SLEEP'),
    }
    gaps = []
    for pattern, symbols in required.items():
        paths = list((out/'build').glob(pattern))
        if len(paths) != 1:
            gaps.append('missing/ambiguous '+pattern); continue
        values = effective(paths[0])
        gaps.extend(str(paths[0].relative_to(out))+':CONFIG_'+s for s in symbols if values.get('CONFIG_'+s) != 'y')
        if pattern.startswith('linux') and values.get('CONFIG_BLK_DEV_LOOP_MIN_COUNT') != '8':
            gaps.append('linux:CONFIG_BLK_DEV_LOOP_MIN_COUNT=8')
    return gaps


def fragment_gaps(root, out):
    gaps = []
    for source, pattern in [('board/comos-w-live/linux.fragment', 'linux-*/.config'),
                            ('board/comos-w/busybox.fragment', 'busybox-*/.config'),
                            ('board/comos-w-live/busybox-boot.fragment', 'busybox-*/.config')]:
        fragment = root/source
        configs = list((out/'build').glob(pattern))
        if not fragment.is_file() or len(configs) != 1: continue
        compiled = effective(configs[0])
        for key, value in effective(fragment).items():
            if compiled.get(key, 'n') != value:
                gaps.append(source+':'+key+'='+value)
    return gaps


def migration_plan(root, common, out, spec, br):
    config = out/'.config'
    if not config.is_file():
        raise ValueError('No existing configuration to migrate')
    values = effective(config)
    if values.get('BR2_PACKAGE_SIS_GRAPH') != 'y':
        raise ValueError('Only an existing GRAPH cache can be migrated')
    policy = root/spec['policy']
    subprocess.run([sys.executable, '-B', str(policy), str(config)], check=True, stdout=subprocess.DEVNULL)
    old_file = out/'.comos-graph-profile'
    if not old_file.is_file():
        raise ValueError('Missing original Foundation identity')
    old = old_file.read_text().strip()
    pin = state.revision(common)
    if pin['dirty']:
        raise ValueError('Pinned Foundation must be clean, including untracked files')
    delta = runtime_foundation_delta(common, old, pin['commit'])
    desired = effective(root/spec['defconfig'])
    differences = {k: {'before': values.get(k, 'n'), 'after': v}
                   for k, v in desired.items() if values.get(k, 'n') != v}
    permitted = 'BR2_PACKAGE_BUSYBOX_CONFIG_FRAGMENT_FILES'
    blocked = [key for key in differences if key != permitted]
    if permitted in differences:
        old_value = differences[permitted]['before'].strip('"').split()
        new_value = differences[permitted]['after'].strip('"').split()
        if new_value != old_value + ['$(BR2_EXTERNAL_COMOS_W_PATH)/board/comos-w-live/busybox-boot.fragment']:
            blocked.append(permitted)
    graph_dir = list((out/'build').glob('sis-graph-*'))
    graph_changes = []
    for name in state.inventory(root, ['graph/src/*', 'graph/include/*', 'graph/CMakeLists.txt']):
        cached = graph_dir[0]/name.removeprefix('graph/') if len(graph_dir) == 1 else None
        if not cached or not cached.is_file() or state.sha(root/name) != state.sha(cached):
            graph_changes.append(name)
    cached_options = {}
    if len(graph_dir) == 1 and (graph_dir[0]/'CMakeCache.txt').is_file():
        for line in (graph_dir[0]/'CMakeCache.txt').read_text().splitlines():
            if ':' in line and '=' in line and not line.startswith('//'):
                key, value = line.split('=', 1)
                cached_options[key.split(':', 1)[0]] = value
    option_changes = {key: {'before': cached_options.get(key), 'after': value}
                      for key,value in spec.get('graph_cache_options', {}).items()
                      if cached_options.get(key) != value}
    gaps = sorted(set(boot_gaps(out) + fragment_gaps(root, out)))
    return {
        'schema': 'comos.cache.migration.v1', 'buildroot': str(br), 'output': str(out),
        'old_foundation_commit': old, 'foundation_commit': pin['commit'],
        'foundation_runtime_changes': delta, 'config_sha256': state.sha(config),
        'configuration_differences': differences, 'unsupported_changes': blocked,
        'graph_source_differences': graph_changes, 'graph_configuration_differences': option_changes,
        'boot_gaps': gaps,
        'admission': 'refused' if delta or blocked else 'parts-only' if gaps or differences else 'assembly-eligible',
        'allowed_operations': [] if delta or blocked else ['session', 'graph', 'kernel'],
        'required_followup': ([] if not gaps and not differences else
                              ['reconcile BusyBox fragment', 'reconfigure/build only affected BusyBox/kernel', 'verify BOOT before ASSEMBLY']),
        'protected': observed(out, spec['protected']), 'sources': source_snapshot(root, spec),
        'validation': 'cache inspection only; no runtime acceptance',
    }


def package_part(root, out, spec, part, candidate_rootfs=False):
    entry = spec['parts'][part]
    run_id = str(time.time_ns())
    dest = out/'comos-parts'/part/run_id
    dest.mkdir(parents=True, mode=0o700)
    archive = dest/(part+'.tar')
    with tarfile.open(archive, 'w', format=tarfile.PAX_FORMAT) as tar:
        for mapping in entry.get('files', []):
            source = root/mapping['source']
            name = mapping['target']
            if (source.is_symlink() or not source.is_file() or not source.resolve().is_relative_to(root.resolve())
                    or name.startswith('/') or '..' in Path(name).parts):
                raise ValueError('Only regular declared source files and relative target paths are allowed')
            data = source.read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(data); info.mode = int(mapping.get('mode', '0755'), 8)
            info.uid = info.gid = 0; info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
    candidate = None
    artifacts = {archive.name: state.sha(archive)}
    if candidate_rootfs:
        import part_image
        candidate = part_image.candidate(root, out, dest, entry['files'], observed(out, spec['protected']))
        artifacts['session-rootfs.ext4'] = candidate['sha256']
    result = provenance.describe(root, root/'dependencies/SIS-COMOS', spec['profile'], entry['sources'],
                                 [out/'.config'], artifacts)
    result.update(part=part, depends_on=entry['depends_on'], authority=entry['authority'],
                  activation='staged-only; not installed into target or running system', archive=str(archive))
    if candidate: result['candidate_rootfs'] = candidate
    state.write_json(dest/'manifest.json', result)
    result = {'archive': str(archive), 'sha256': state.sha(archive), 'manifest': str(dest/'manifest.json')}
    if candidate: result['candidate_rootfs'] = candidate
    return result


def execute_logged(root, out, spec, part, commands, operation, command_cwd=None):
    evidence = out/'comos-build-evidence'; evidence.mkdir(mode=0o700, exist_ok=True)
    run_id = str(time.time_ns()); start = time.monotonic()
    before = observed(out, spec['protected'])
    source_before = source_snapshot(root, spec)
    artifact_before = observed(out, ['images/*', 'comos-parts/*/*/*.tar', 'comos-parts/*/*/*.ext4', 'comos-parts/*/*/manifest.json'])
    rc, result = 1, None
    record_path = evidence/(run_id+'.json')
    log_path = evidence/(run_id+'.log')
    try:
        with log_path.open('x') as log:
            os.chmod(log_path, 0o600)
            for command in commands:
                print('+', *command, flush=True)
                env = dict(os.environ)
                # No credential contents or full environment is ever recorded.
                with subprocess.Popen(command, cwd=command_cwd or root, env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True, errors='replace', start_new_session=True) as proc:
                    try:
                        for line in proc.stdout:
                            print(line, end='', flush=True); log.write(line); log.flush()
                        rc = proc.wait()
                    except BaseException:
                        os.killpg(proc.pid, signal.SIGTERM)
                        try: proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            os.killpg(proc.pid, signal.SIGKILL); proc.wait()
                        raise
                if rc: raise subprocess.CalledProcessError(rc, command)
            rc = 1
            result = operation()
            if source_snapshot(root, spec) != source_before:
                raise ValueError('Sources changed during operation; no success receipt')
            if part == 'session' and observed(out, spec['protected']) != before:
                raise ValueError('Protected cache changed during SESSION operation')
            rc = 0
    finally:
        after = observed(out, spec['protected'])
        artifacts = observed(out, ['images/*', 'comos-parts/*/*/*.tar', 'comos-parts/*/*/*.ext4', 'comos-parts/*/*/manifest.json'])
        record = {
            'schema': 'comos.part.execution.v1', 'part': part, 'depends_on': spec['parts'][part]['depends_on'],
            'state': 'failed' if rc else 'staged' if part == 'session' else 'built',
            'cache_identity': {k: v for k, v in (read(out/'.comos-cache-migration.json') or {}).items()
                               if k in ('foundation_commit', 'old_foundation_commit', 'config_sha256', 'buildroot', 'admission')},
            'commands': commands, 'command_cwd': str(command_cwd or root),
            'exit_code': rc, 'elapsed_seconds': round(time.monotonic()-start, 6),
            'protected_before': before, 'protected_after': after, 'protected_changes': changed(before, after),
            'artifact_changes': changed(artifact_before, artifacts), 'artifact_hashes': artifacts,
            'source_inputs': source_before, 'result': result, 'log': str(log_path),
            'validation': 'host execution/staging only; no graphical or hardware acceptance',
        }
        state.write_json(record_path, record)
        print('Part evidence:', record_path, flush=True)
    if rc == 0:
        state.write_json(out/('.comos-'+part+'-receipt.json'), record)
    return record


def validate_context(root, br, out, spec):
    if spec.get('schema') != 'comos.parts.v1':
        raise ValueError('Unsupported composition schema')
    if out.parent != root/'output' or not out.name.startswith(spec['output_prefix']):
        raise ValueError('Use a dedicated GRAPH output directory')
    if any(re.search(r'[\s:$#\\]', str(p)) for p in (root, br, out)):
        raise ValueError('Unsupported make path characters')
    if 'export BR2_VERSION := '+spec['buildroot_version'] not in (br/'Makefile').read_text().splitlines():
        raise ValueError('Buildroot version mismatch')
    subprocess.run([str(root/'scripts/check-foundation.sh')], check=True, stdout=subprocess.DEVNULL)


def migration_valid(root, common, out, spec, br):
    saved = read(out/'.comos-cache-migration.json')
    if not saved or saved['admission'] == 'refused':
        raise ValueError('Run migrate-plan and migrate before reusing this cache')
    now = migration_plan(root, common, out, spec, br)
    for field in ('foundation_commit', 'config_sha256', 'foundation_runtime_changes', 'unsupported_changes'):
        if saved[field] != now[field]: raise ValueError('Migration receipt is stale: '+field)
    if saved.get('sources', {}).get('configuration') != now.get('sources', {}).get('configuration'):
        raise ValueError('Migration receipt is stale: composition/recipes')
    if saved.get('admission') == 'new-output':
        now['admission'] = 'new-output'
    return now


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--workspace', required=True, type=Path)
    p.add_argument('--spec', required=True, type=Path)
    p.add_argument('--allow-full-build', action='store_true', help='explicit first build in a new empty output only')
    p.add_argument('--candidate-rootfs', action='store_true', help='SESSION only: install into a private disposable EXT4 copy with debugfs')
    p.add_argument('action', choices=['plan', 'inspect', 'check', 'config', 'source', 'build', 'session', 'graph', 'graph-verify', 'rebuild-graph', 'kernel', 'boot', 'assembly', 'verify', 'migrate-plan', 'migrate', 'reconcile'])
    a = p.parse_args(argv)
    if a.candidate_rootfs and a.action != 'session': raise ValueError('--candidate-rootfs is SESSION-only')
    root = a.workspace.resolve(); spec = json.loads(a.spec.read_text())
    common = root/'dependencies/SIS-COMOS'
    br = Path(os.environ.get('BUILDROOT_DIR', str(root/'.cache'/('buildroot-'+spec['buildroot_version'])))).resolve()
    out = Path(os.environ.get('OUTPUT_DIR', str(root/'output'/spec['output_prefix']))).resolve()
    validate_context(root, br, out, spec)
    jobs = int(os.environ.get('JOBS', '4'))
    if not 1 <= jobs <= 256: raise ValueError('JOBS outside 1..256')
    make = ['make', '-C', str(br), f'O={out}', f'BR2_EXTERNAL={common}:{root}', f'-j{jobs}']
    if a.action in ('migrate-plan', 'inspect', 'plan'):
        result = migration_plan(root, common, out, spec, br)
        print(json.dumps(result, indent=2)); return
    if a.action == 'config':
        if out.exists(): raise ValueError('Preserve existing output; use migrate or select new output')
        if os.geteuid() == 0: raise ValueError('Build as a normal user')
        out.mkdir(parents=True)
        subprocess.run(make+['comos_w_graph_live_x86_64_defconfig'], check=True)
        (out/'.comos-graph-profile').write_text(state.revision(common)['commit']+'\n')
        # New configurations still require effective boot checks after compilation.
        result = migration_plan(root, common, out, spec, br)
        result['admission'] = 'new-output'
        state.write_json(out/'.comos-cache-migration.json', result); return
    if a.action == 'migrate':
        result = migration_plan(root, common, out, spec, br)
        if result['admission'] == 'refused': raise ValueError('Cache migration refused; inspect migrate-plan')
        evidence = out/'comos-build-evidence'; evidence.mkdir(mode=0o700, exist_ok=True)
        with (evidence/'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = migration_plan(root, common, out, spec, br)
            if result['admission'] == 'refused': raise ValueError('Cache changed during migration')
            state.write_json(out/'.comos-cache-migration.json', result)
        print('Cache admitted:', result['admission'], '(no config, target or image changed)'); return
    admission = migration_valid(root, common, out, spec, br)
    if a.action == 'check': return
    if a.action == 'verify':
        if admission['admission'] != 'assembly-eligible': raise ValueError('BOOT/config reconciliation pending')
        verify_image(root, out); return
    if a.action == 'source':
        if os.geteuid() == 0: raise ValueError('Fetch sources as a normal user')
        evidence = out/'comos-build-evidence'; evidence.mkdir(mode=0o700, exist_ok=True)
        with (evidence/'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            migration_valid(root, common, out, spec, br)
            execute_logged(root, out, spec, 'configuration', [make+['source']],
                           lambda: {'status': 'sources-fetched; no package build requested'})
        return
    if a.action == 'reconcile':
        return reconcile(root, common, out, spec, br, make, admission)
    part = {'build': 'assembly', 'rebuild-graph': 'graph', 'graph-verify': 'graph'}.get(a.action, a.action)
    if a.action == 'graph-verify' and (admission['graph_source_differences'] or admission.get('graph_configuration_differences')):
        raise ValueError('Existing GRAPH build does not match source/configuration')
    first_build = a.action == 'build' and admission['admission'] == 'new-output' and a.allow_full_build
    if part in ('session', 'graph', 'kernel') and admission['admission'] == 'new-output':
        raise ValueError('A new output requires the explicit first complete build before selective operations')
    if part in ('assembly', 'boot') and admission['admission'] != 'assembly-eligible' and not first_build:
        raise ValueError('BOOT/config reconciliation pending; SESSION/GRAPH/KERNEL remain independent')
    if (part in ('assembly', 'boot') and
            (admission['graph_source_differences'] or admission.get('graph_configuration_differences'))
            and not first_build):
        raise ValueError('GRAPH source does not match cache; run graph operation first')
    if os.geteuid() == 0: raise ValueError('Operate as a normal user')
    evidence = out/'comos-build-evidence'; evidence.mkdir(mode=0o700, exist_ok=True)
    with (evidence/'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        admission = migration_valid(root, common, out, spec, br)
        if part in ('assembly', 'boot') and not first_build:
            if admission['admission'] != 'assembly-eligible':
                raise ValueError('BOOT/config reconciliation pending')
            if admission['graph_source_differences'] or admission.get('graph_configuration_differences'):
                raise ValueError('GRAPH cache changed before lock acquisition')
        if part in ('assembly', 'boot'):
            subprocess.run([sys.executable, '-B', str(root/spec['policy']), str(out/'.config'),
                            '--hash-file', os.environ.get('COMOS_LIVE_OPERATOR_HASH_FILE', ''),
                            '--repo', str(root)], check=True)
        if part == 'session' and not (out/'target/usr/bin/sis-graph-wayland').is_file():
            raise ValueError('SESSION staging requires an existing GRAPH target cache')
        if part == 'session':
            execute_logged(root, out, spec, part, [], lambda: package_part(root, out, spec, part, a.candidate_rootfs)); return
        if part == 'boot':
            receipt = read(out/'.comos-assembly-receipt.json')
            if not receipt or receipt.get('exit_code') != 0:
                raise ValueError('BOOT requires a successful ASSEMBLY rootfs receipt')
            sources = source_snapshot(root, spec)
            for group in ('configuration', 'session', 'graph', 'assembly'):
                if receipt['source_inputs'].get(group) != sources.get(group):
                    raise ValueError('Rootfs inputs changed since ASSEMBLY: '+group)
            expected_root = receipt['artifact_hashes'].get('images/rootfs.ext2', {}).get('sha256')
            if not expected_root or state.sha(out/'images/rootfs.ext2') != expected_root:
                raise ValueError('Finalized rootfs differs from ASSEMBLY receipt')
            env = dict(os.environ, HOST_DIR=str(out/'host'), BUILD_DIR=str(out/'build'),
                       TARGET_DIR=str(out/'target'), BINARIES_DIR=str(out/'images'), BR2_CONFIG=str(out/'.config'))
            command = ['env']+[k+'='+v for k,v in env.items() if k in ('HOST_DIR','BUILD_DIR','TARGET_DIR','BINARIES_DIR','BR2_CONFIG')]+[str(root/spec['boot_script'])]
            execute_logged(root, out, spec, part, [command], lambda: verify_image(root, out), command_cwd=br); return
        def validate_result():
            if part == 'assembly': return verify_image(root, out)
            if part == 'graph':
                import elf_closure
                closure = elf_closure.verify(out/'target', spec.get('elf_entries', ['/usr/bin/sis-graph-wayland']))
                return {'status': 'existing-target-verified; no build requested' if a.action == 'graph-verify' else 'built-not-activated', 'elf_closure': closure}
            return {'status': 'built-not-activated'}
        record = execute_logged(root, out, spec, part, [] if a.action == 'graph-verify' else commands_for(part, make), validate_result)
        if part in ('kernel', 'graph', 'assembly'):
            updated = migration_plan(root, common, out, spec, br)
            state.write_json(out/'.comos-cache-migration.json', updated)


def reconcile(root, common, out, spec, br, make, admission):
    """Apply only the enumerated BusyBox-fragment config delta, with rollback.

    No package build is requested. Effective kernel/BusyBox checks still decide
    whether BOOT/ASSEMBLY can run afterwards.
    """
    if os.geteuid() == 0: raise ValueError('Reconcile as a normal user')
    changes = admission['configuration_differences']
    if not changes: print('Configuration already reconciled.'); return
    if set(changes) != {'BR2_PACKAGE_BUSYBOX_CONFIG_FRAGMENT_FILES'}:
        raise ValueError('Only the declared additive BusyBox fragment migration is supported')
    evidence = out/'comos-build-evidence'; evidence.mkdir(mode=0o700, exist_ok=True)
    with (evidence/'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        checked = migration_valid(root, common, out, spec, br)
        if checked['configuration_differences'] != changes: raise ValueError('Configuration changed')
        config = out/'.config'; before = config.read_bytes()
        backup = evidence/('config-before-'+str(time.time_ns()))
        backup.write_bytes(before); backup.chmod(0o600)
        key = next(iter(changes))
        lines = config.read_text().splitlines()
        lines = [key+'='+changes[key]['after'] if line.startswith(key+'=') else line for line in lines]
        config.write_text('\n'.join(lines)+'\n')
        expected = effective(config)
        try:
            def confirm():
                actual = effective(config)
                unexpected = behavioral_changes(expected, actual)
                if unexpected:
                    proposed = evidence/(backup.name+'-proposed')
                    proposed.write_bytes(config.read_bytes()); proposed.chmod(0o600)
                    raise ValueError('olddefconfig changed undeclared options: '+', '.join(sorted(unexpected)))
                result = migration_plan(root, common, out, spec, br)
                if result['unsupported_changes']: raise ValueError('Unexpected config delta')
                return {'backup': str(backup), 'config_sha256': state.sha(config),
                        'version_metadata_changes': {key: value for key, value in config_changes(expected, actual).items() if key in VERSION_METADATA}}
            execute_logged(root, out, spec, 'configuration', [make+['olddefconfig']], confirm)
            state.write_json(out/'.comos-cache-migration.json', migration_plan(root, common, out, spec, br))
        except BaseException:
            config.write_bytes(before)
            raise


def verify_image(root, out):
    subprocess.run(['sha256sum', '-c', 'COMOS-W-LIVE-SHA256SUMS'], cwd=out/'images', check=True)
    env = dict(os.environ, PATH=f'{out}/host/bin:{out}/host/sbin:'+os.environ['PATH'])
    subprocess.run([sys.executable, '-B', str(root/'tests/comos/live-image-verify.py'), str(out/'images'), '--profile', 'graph'], env=env, check=True)
    return {'status': 'static-image-verified; runtime-pending'}


def cli():
    try: main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit('REFUSED: '+str(exc))
