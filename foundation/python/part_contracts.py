# SPDX-License-Identifier: GPL-3.0-only
"""Declarative part DAG, conservative reuse, explicit execution and host evidence.

Contracts are reviewed executable policy, never acquired from untrusted packages.
No deployment, device access, shell evaluation or application-specific branches.
"""
import argparse
import contextlib
import fcntl
import hashlib
import fnmatch
import io
import json
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import tarfile
import time
import build_state as state

SCHEMA = 'comos.parts.v2'
NAME = re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')


def effective(config):
    result = {}
    for line in config.read_text().splitlines():
        if line.startswith('# ') and line.endswith(' is not set'):
            result[line[2:-11]] = 'n'
        elif line.startswith(('BR2_', 'CONFIG_')) and '=' in line:
            key, value = line.split('=', 1)
            result[key] = value
    return result


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def regular(base, name, exists=True):
    path = Path(name)
    if path.is_absolute() or not path.parts or '..' in path.parts:
        raise ValueError('Expected confined relative path: '+str(name))
    path = base/path
    if not path.resolve().is_relative_to(base.resolve()):
        raise ValueError('Path escapes root: '+str(name))
    current = path
    while current != base:
        if current.is_symlink(): raise ValueError('Symlink forbidden: '+str(current))
        current = current.parent
    if exists and not path.is_file(): raise ValueError('Missing regular file: '+str(path))
    return path


def order(spec):
    result, active = [], set()
    def visit(name):
        if name in active: raise ValueError('Dependency cycle: '+name)
        if name in result: return
        if name not in spec['parts']: raise ValueError('Unknown dependency: '+name)
        active.add(name)
        for dep in spec['parts'][name]['depends_on']: visit(dep)
        active.remove(name); result.append(name)
    for name in spec['parts']: visit(name)
    return result


def fields(value, required, optional=()):
    if not isinstance(value, dict) or set(value) - set(required) - set(optional) or set(required) - set(value):
        raise ValueError('Unknown or missing contract fields')


def validate(spec):
    fields(spec, ('schema', 'profile', 'output', 'buildroot_version', 'defconfig', 'identity_inputs', 'parts'))
    if spec.get('schema') != SCHEMA: raise ValueError('Unsupported contract')
    if not NAME.fullmatch(spec['profile']) or not NAME.fullmatch(spec['output']):
        raise ValueError('Invalid profile/output identity')
    regular(Path('.'), spec['defconfig'], exists=False)
    if not isinstance(spec['identity_inputs'], list) or not spec['identity_inputs']:
        raise ValueError('Identity inputs required')
    if not spec['parts']: raise ValueError('Empty part graph')
    owners = {}
    for name, part in spec['parts'].items():
        fields(part, ('sources', 'depends_on', 'operations', 'artifacts', 'authority', 'failure', 'recovery', 'acceptance'), ('artifact_trees', 'checks', 'private_inputs'))
        if not NAME.fullmatch(name): raise ValueError('Invalid part name')
        for field in ('sources', 'depends_on', 'operations', 'artifacts', 'acceptance'):
            if not isinstance(part[field], list): raise ValueError('Expected list: '+field)
        for field in ('authority', 'failure', 'recovery'):
            if not part.get(field): raise ValueError('Required part contract: '+field)
        for path in part['artifacts'] + part.get('artifact_trees', []):
            regular(Path('.'), path, exists=False)
            if path in owners: raise ValueError('Artifact has multiple owners: '+path)
            owners[path] = name
        if not part['artifacts']: raise ValueError('Every part requires verifiable artifacts')
        for check in part.get('checks', []):
            if check.get('kind') == 'kconfig-fragments': fields(check, ('kind', 'config', 'fragments'))
            elif check.get('kind') == 'elf-closure': fields(check, ('kind', 'entries'))
            if check.get('kind') not in ('kconfig-fragments', 'elf-closure'):
                raise ValueError('Unknown declared check')
        for operation in part['operations']:
            if operation['kind'] not in ('stage', 'make', 'command'):
                raise ValueError('Unknown operation kind')
            if operation['kind'] == 'stage':
                fields(operation, ('kind', 'artifact', 'files'))
                if operation['artifact'] not in part['artifacts']: raise ValueError('Undeclared stage artifact')
                for item in operation['files']:
                    fields(item, ('source', 'target', 'mode'))
                    if not any(fnmatch.fnmatchcase(item['source'], pattern) for pattern in part['sources']):
                        raise ValueError('Undeclared stage input')
            if operation['kind'] == 'make':
                fields(operation, ('kind', 'targets'), ('broad', 'isolated_target'))
                if 'isolated_target' in operation and type(operation['isolated_target']) is not bool: raise ValueError('Isolated target policy must be boolean')
                if operation.get('isolated_target') and not operation.get('broad'): raise ValueError('Isolated finalization must declare broad dependency risk')
                if 'broad' in operation and type(operation['broad']) is not bool: raise ValueError('Broad authorization must be boolean')
                targets = operation['targets']
                if not isinstance(targets, list) or any(not re.fullmatch(r'[a-zA-Z0-9_./+-]+', t) or t.startswith('-') for t in targets):
                    raise ValueError('Invalid make target')
                if (not targets or set(targets) & {'all', 'world'}) and not operation.get('broad'):
                    raise ValueError('Unbounded make must be explicitly broad')
            if operation['kind'] == 'command':
                fields(operation, ('kind', 'argv'))
                if not operation['argv'] or not operation['argv'][0].startswith('{workspace}/'):
                    raise ValueError('Commands must be reviewed workspace executables')
    order(spec)
    return spec


class Engine:
    def __init__(self, root, contract, buildroot=None, output=None):
        self.root = Path(root).resolve()
        self.contract = Path(contract).resolve()
        if not self.contract.is_relative_to(self.root): raise ValueError('Contract outside workspace')
        regular(self.root, str(self.contract.relative_to(self.root)))
        self.spec = validate(json.loads(self.contract.read_text()))
        self.br = Path(buildroot or self.root/'.cache'/('buildroot-'+self.spec['buildroot_version'])).resolve()
        self.vendor = self.vendor_identity()
        requested = Path(output or self.root/'output'/self.spec['output'])
        self.out = requested.absolute()
        if (self.out.parent != self.root/'output' or self.out.name != self.spec['output']
                or self.out.is_symlink() or self.out.resolve() != self.out):
            raise ValueError('Use the exact dedicated output declared in the contract')

    def vendor_identity(self):
        if not self.br.is_dir(): return None
        inventory = {}
        for path in sorted(self.br.rglob('*')):
            relative = path.relative_to(self.br)
            if '.git' in relative.parts or relative.parts[0] in ('dl', 'output'): continue
            if path.is_symlink(): inventory[str(relative)] = {'link': os.readlink(path)}
            elif path.is_file(): inventory[str(relative)] = {'sha256': state.sha(path), 'mode': path.stat().st_mode & 0o777}
        return digest(inventory)

    def tree(self, directory):
        result = {}
        for path in sorted(directory.rglob('*')):
            name = str(path.relative_to(directory))
            if path.is_symlink(): result[name] = {'link': os.readlink(path)}
            elif path.is_file(): result[name] = {'sha256': state.sha(path), 'mode': path.stat().st_mode & 0o777}
        return result

    def stamps(self):
        return {str(p.relative_to(self.out)): {'sha256': state.sha(p), 'mtime_ns': p.stat().st_mtime_ns}
                for p in self.out.glob('build/*/.stamp_*') if p.is_file() and not p.is_symlink()}

    def load(self, name):
        path = self.out/name
        if not path.exists(): return None
        regular(self.out, name)
        return json.loads(path.read_text())

    def identity(self):
        inputs = state.inventory(self.root, self.spec['identity_inputs'])
        # Missing positive patterns must never fingerprint an empty identity.
        for pattern in self.spec['identity_inputs']:
            if not any(fnmatch.fnmatchcase(n, pattern) for n in inputs):
                raise ValueError('Missing identity input: '+pattern)
        compiler = regular(self.root, self.spec['defconfig'])
        identity = {'profile': self.spec['profile'], 'boundary': {k: self.spec[k] for k in ('buildroot_version', 'defconfig', 'output')},
                    'inputs': inputs, 'defconfig': state.sha(compiler),
                    'engine': {p.name: state.sha(p) for p in (Path(__file__), Path(state.__file__), Path(__file__).with_name('elf_closure.py'))}}
        identity['buildroot'] = self.vendor
        config = self.out/'.config'
        identity['effective_config'] = state.sha(regular(self.out, '.config')) if config.exists() else None
        return identity

    def private_inputs(self, name):
        return {n: {'sha256': state.sha(regular(self.root, n)), 'mode': regular(self.root, n).stat().st_mode & 0o777}
                for n in self.spec['parts'][name].get('private_inputs', [])}

    def fingerprint(self, name, deps):
        part = self.spec['parts'][name]
        return digest({'identity': self.identity(), 'part': part,
                       'inputs': state.inventory(self.root, part['sources']), 'private_inputs': self.private_inputs(name), 'dependencies': deps})

    def artifacts(self, name):
        part = self.spec['parts'][name]
        result = {}
        for n in part['artifacts']:
            path = regular(self.out, n)
            result[n] = {'sha256': state.sha(path), 'mode': path.stat().st_mode & 0o777}
        for tree in part.get('artifact_trees', []):
            folder = regular(self.out, tree, exists=False)
            if not folder.is_dir(): raise ValueError('Missing artifact tree: '+tree)
            for path in sorted(folder.rglob('*')):
                n = str(path.relative_to(self.out))
                if path.is_symlink(): result[n] = {'link': os.readlink(path)}
                elif path.is_file(): result[n] = {'sha256': state.sha(path), 'mode': path.stat().st_mode & 0o777}
        return result

    def plan(self):
        identity = self.identity()
        configured = self.load('.comos-configured-v2.json')
        compatible = bool(configured and configured['identity'] == identity)
        results = {}
        for name in order(self.spec):
            part = self.spec['parts'][name]
            deps = {d: results[d]['receipt_digest'] for d in part['depends_on']}
            fingerprint = self.fingerprint(name, deps)
            receipt = self.load('.comos-part-'+name+'.json')
            reason = 'missing successful receipt'
            valid = bool(compatible and receipt and receipt.get('state') == 'succeeded'
                         and receipt.get('fingerprint') == fingerprint
                         and all(results[d]['reusable'] for d in part['depends_on']))
            if valid:
                try: valid = receipt['artifacts'] == self.artifacts(name) and receipt.get('checks', []) == self.checks(name)
                except (ValueError, OSError, subprocess.SubprocessError): valid = False
                reason = 'verified matching inputs and artifacts' if valid else 'artifact integrity failure'
            elif receipt: reason = 'identity, inputs or dependencies changed'
            results[name] = {'reusable': valid, 'reason': reason, 'fingerprint': fingerprint,
                             'receipt_digest': digest(receipt) if valid else None,
                             'depends_on': part['depends_on']}
        return {'schema': 'comos.parts.plan.v2', 'profile': self.spec['profile'],
                'configuration': 'compatible' if compatible else 'configure-new-output' if not configured else 'fresh-output-required',
                'parts': results, 'acceptance': 'host planning only; virtual and physical acceptance pending'}

    def make(self, targets):
        if os.geteuid() == 0: raise ValueError('Build as a normal user')
        if any(re.search(r'[\s:$#\\]', str(p)) for p in (self.root, self.br, self.out)):
            raise ValueError('Unsupported make path characters')
        if 'export BR2_VERSION := '+self.spec['buildroot_version'] not in (self.br/'Makefile').read_text().splitlines():
            raise ValueError('Buildroot version mismatch')
        jobs = int(os.environ.get('JOBS', '4'))
        if not 1 <= jobs <= 256: raise ValueError('JOBS outside 1..256')
        return ['make', '-C', str(self.br), 'O='+str(self.out), 'BR2_EXTERNAL='+str(self.root), '-j'+str(jobs), *targets]

    @contextlib.contextmanager
    def lock(self):
        regular(self.out, '.config')
        path = regular(self.out, '.comos-v2.lock', exists=False)
        with path.open('a') as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield

    def configure(self):
        if self.out.exists(): raise ValueError('Preserve existing output; select a new contract output')
        command = self.make([Path(self.spec['defconfig']).stem])
        self.out.mkdir(parents=True, mode=0o700)
        subprocess.run(command, check=True)
        # Kconfig may silently drop unknown/unsupported selections. Refuse them.
        actual = effective(self.out/'.config')
        for key, value in effective(self.root/self.spec['defconfig']).items():
            if actual.get(key, 'n') != value:
                raise ValueError('Effective configuration differs from contract: '+key)
        state.write_json(self.out/'.comos-configured-v2.json', {'identity': self.identity(), 'commands': [command],
                         'artifacts_admitted': False, 'acceptance': 'configuration only; no package built'})

    def stage(self, mapping):
        destination = regular(self.out, mapping['artifact'], exists=False)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(destination, 'w', format=tarfile.PAX_FORMAT) as archive:
            names = set()
            for item in mapping['files']:
                source = regular(self.root, item['source'])
                target = item['target']
                regular(Path('.'), target, exists=False)
                if target in names: raise ValueError('Duplicate archive destination')
                names.add(target)
                data = source.read_bytes(); info = tarfile.TarInfo(target)
                info.size = len(data); info.uid = info.gid = info.mtime = 0
                info.mode = int(item.get('mode', '0644'), 8)
                if info.mode & ~0o777: raise ValueError('Privileged archive mode forbidden')
                archive.addfile(info, io.BytesIO(data))

    def checks(self, name):
        result = []
        for check in self.spec['parts'][name].get('checks', []):
            if check['kind'] == 'kconfig-fragments':
                configs = list(self.out.glob(check['config']))
                if len(configs) != 1: raise ValueError('Missing/ambiguous effective configuration')
                actual = effective(regular(self.out, str(configs[0].relative_to(self.out))))
                for fragment in check['fragments']:
                    for key, value in effective(regular(self.root, fragment)).items():
                        if actual.get(key, 'n') != value:
                            raise ValueError('Effective fragment requirement missing: '+key)
                result.append({'kind': check['kind'], 'config_sha256': state.sha(configs[0])})
            elif check['kind'] == 'elf-closure':
                import elf_closure
                closure = elf_closure.verify(self.out/'target', check['entries'])
                hashes = {path: state.sha(elf_closure.resolve(self.out/'target', path)) for path in closure}
                result.append({'kind': check['kind'], 'closure': closure, 'sha256': hashes})
            else: raise ValueError('Unknown declared check')
        return result

    def execute(self, name, allow_broad=False):
        if name not in self.spec['parts']: raise ValueError('Unknown part')
        operations = self.spec['parts'][name]['operations']
        if any(op.get('broad') for op in operations) and not allow_broad:
            raise ValueError('Broad reconstruction requires explicit --allow-broad-build authorization')
        with self.lock():
            plan = self.plan()
            if plan['configuration'] != 'compatible': raise ValueError('Effective identity incompatible; preserve cache')
            if not all(plan['parts'][d]['reusable'] for d in self.spec['parts'][name]['depends_on']):
                raise ValueError('Dependencies lack compatible verified receipts')
            if plan['parts'][name]['reusable']: return {'state': 'reused', 'part': name}
            start = time.monotonic(); record = {'schema': 'comos.part.execution.v2', 'part': name,
                'state': 'failed', 'exit_code': 1, 'fingerprint': plan['parts'][name]['fingerprint'],
                'identity': self.identity(), 'private_inputs': self.private_inputs(name), 'commands': [], 'artifacts': {},
                'acceptance': 'host execution only; no virtual/physical acceptance'}
            evidence = self.out/'comos-build-evidence-v2'
            evidence.mkdir(mode=0o700, exist_ok=True)
            regular(self.out, 'comos-build-evidence-v2/log', exists=False)
            run_id = str(time.time_ns())
            before = state.inventory(self.root, ['*'])
            before_artifacts = self.stamps()
            composition = any(op.get('isolated_target') for op in operations)
            original_target = self.out/'target'
            original_tree = self.tree(original_target) if composition else None
            effective_target = original_target
            try:
                with (evidence/(run_id+'.log')).open('x') as log:
                    os.chmod(log.name, 0o600)
                    for operation in operations:
                        if operation['kind'] == 'stage': self.stage(operation); continue
                        if operation['kind'] == 'make':
                            command = self.make(operation['targets'])
                            if operation.get('isolated_target'):
                                regular(self.out, 'target', exists=False)
                                if not original_target.is_dir(): raise ValueError('Composition needs an existing package target')
                                effective_target = self.out/'compositions'/run_id/'target'
                                regular(self.out, str(effective_target.relative_to(self.out)), exists=False)
                                effective_target.parent.mkdir(parents=True, mode=0o700)
                                shutil.copytree(original_target, effective_target, symlinks=True)
                                command += ['BASE_TARGET_DIR='+str(effective_target)]
                                record['composition_target'] = str(effective_target)
                        else:
                            substitutions = {'workspace': str(self.root), 'output': str(self.out), 'buildroot': str(self.br), 'target': str(effective_target)}
                            command = [arg.format_map(substitutions) for arg in operation['argv']]
                            regular(self.root, str(Path(command[0]).relative_to(self.root)))
                        record['commands'].append(command)
                        with subprocess.Popen(command, cwd=self.root, stdout=log, stderr=subprocess.STDOUT, start_new_session=True) as proc:
                            try:
                                code = proc.wait()
                                if code: raise subprocess.CalledProcessError(code, command)
                            except BaseException:
                                if proc.poll() is None:
                                    os.killpg(proc.pid, signal.SIGTERM)
                                    try: proc.wait(timeout=10)
                                    except subprocess.TimeoutExpired:
                                        os.killpg(proc.pid, signal.SIGKILL); proc.wait()
                                raise
                    if before != state.inventory(self.root, ['*']): raise ValueError('Source changed during execution')
                    if self.vendor != self.vendor_identity(): raise ValueError('Buildroot source changed during execution')
                    if record['identity'] != self.identity(): raise ValueError('Identity changed during execution')
                    if composition:
                        if self.tree(original_target) != original_tree:
                            raise ValueError('Composition modified original target cache')
                        after = self.stamps()
                        installed = [k for k in before_artifacts.keys() | after.keys()
                                     if k.endswith('/.stamp_target_installed') and before_artifacts.get(k) != after.get(k)]
                        if installed:
                            raise ValueError('Composition built target dependencies; declare/build these parts first: '+', '.join(installed))
                        record['protected_target_digest'] = digest(original_tree)
                    record['checks'] = self.checks(name)
                    record['artifacts'] = self.artifacts(name)
                    refreshed = self.plan()
                    if refreshed['parts'][name]['fingerprint'] != record['fingerprint']:
                        raise ValueError('Part inputs changed during execution')
                    for dependency in self.spec['parts'][name]['depends_on']:
                        if (not refreshed['parts'][dependency]['reusable'] or
                                refreshed['parts'][dependency]['receipt_digest'] != plan['parts'][dependency]['receipt_digest']):
                            raise ValueError('Dependency changed during execution: '+dependency)
                    record['state'] = 'succeeded'
                    record['exit_code'] = 0
            except BaseException as exc:
                record['error'] = {'type': type(exc).__name__}
                if isinstance(exc, ValueError): record['error']['reason'] = str(exc)
                if isinstance(exc, subprocess.CalledProcessError): record['exit_code'] = exc.returncode
                raise
            finally:
                after_artifacts = self.stamps()
                record['changed_package_stamps'] = sorted(k for k in before_artifacts.keys() | after_artifacts.keys() if before_artifacts.get(k) != after_artifacts.get(k))
                record['elapsed_seconds'] = round(time.monotonic()-start, 6)
                record['log'] = str(evidence/(run_id+'.log'))
                state.write_json(evidence/(run_id+'.json'), record)
            state.write_json(self.out/('.comos-part-'+name+'.json'), record)
            return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--spec', type=Path, required=True)
    parser.add_argument('--allow-broad-build', action='store_true')
    parser.add_argument('action', choices=['plan', 'inspect', 'configure', 'run', 'verify'])
    parser.add_argument('part', nargs='?')
    args = parser.parse_args(argv)
    engine = Engine(args.workspace, args.spec, os.environ.get('BUILDROOT_DIR'), os.environ.get('OUTPUT_DIR'))
    if args.action == 'configure': result = engine.configure()
    elif args.action == 'run': result = engine.execute(args.part, args.allow_broad_build)
    else:
        result = engine.plan()
        if args.action == 'verify' and (not args.part or not result['parts'][args.part]['reusable']):
            raise ValueError('Part not reusable; verification cannot create provenance')
    print(json.dumps(result, indent=2))


def cli():
    try: main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        raise SystemExit('REFUSED: '+str(exc))
