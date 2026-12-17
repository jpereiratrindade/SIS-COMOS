#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Host-sandboxed E2E self-hosting test using the real SIS-COMOS Bootlin GCC 14.3 SDK.

Prepares a disposable dev workspace via scripts/comos-s-native-sdk.py, verifies
comos-cdk status reports self_hosting_ready=True (even with a 0555 dev_root and
0700 projects/packages), builds a C++20 CMake+Make+CTest project with the Bootlin
toolchain, packs/verifies/installs/activates it via comos-pkg, and executes the
installed binary from user-store/current/bin.
"""
import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'foundation/python'))
import dev_workspace  # noqa: E402


def _default_sdk_source() -> Path:
    candidates = [
        ROOT / 'output/qemu-x86_64-comos-s-shared/host/opt/ext-toolchain',
        ROOT / 'output/comos-s-usb-test-exp01/host/opt/ext-toolchain',
    ]
    for cand in candidates:
        if (cand / 'README.txt').is_file():
            return cand
    raise FileNotFoundError('Bootlin ext-toolchain not found under output/*')


def _default_target_rootfs(toolchains_dir: Path) -> Path:
    target = ROOT / 'output/qemu-x86_64-comos-s-shared/target'
    if (target / 'lib64/ld-linux-x86-64.so.2').exists():
        return target
    sysroot = toolchains_dir / 'sdk/x86_64-buildroot-linux-gnu/sysroot'
    if (sysroot / 'lib64/ld-linux-x86-64.so.2').exists():
        return sysroot
    raise FileNotFoundError('No SIS-COMOS target rootfs/sysroot found for ELF admission')


def _load_native_sdk():
    spec = importlib.util.spec_from_file_location('comos_native_sdk', ROOT / 'scripts/comos-s-native-sdk.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_e2e(sdk_source: Path, work_dir: Path | None = None) -> dict:
    for tool in ('cmake', 'make', 'ctest', 'openssl'):
        if shutil.which(tool) is None:
            raise RuntimeError(f'Required host build/crypto tool missing: {tool}')

    native_sdk = _load_native_sdk()

    ctx = None
    if work_dir is None:
        ctx = tempfile.TemporaryDirectory(prefix='comos-selfhost-sdk-')
        base = Path(ctx.name).resolve()
    else:
        base = work_dir.resolve()
        base.mkdir(parents=True, exist_ok=True)

    dev_root = base / 'dev_root'
    projects = dev_root / 'projects'
    packages = dev_root / 'packages'
    toolchains = dev_root / 'toolchains'

    try:
        dev_root.mkdir(mode=0o755, exist_ok=True)
        if not dev_workspace.is_dev_root_executable(dev_root):
            raise RuntimeError(f'Sandbox directory is not executable (noexec/ro): {dev_root}')

        projects.mkdir(mode=0o700)
        packages.mkdir(mode=0o700)
        prep_digest = native_sdk.prepare(sdk_source, toolchains)
        rootfs = _default_target_rootfs(toolchains)

        # Simulate comos-devarea-mount: root is 0555 (unwritable to dev user),
        # while projects/ and packages/ are 0700 writable.
        if os.geteuid() != 0:
            dev_root.chmod(0o555)

        env = os.environ.copy()
        env.pop('COMOS_PKG_ROOT', None)
        env.pop('COMOS_PKG_TRUST_DIR', None)
        env['COMOS_DEV_ROOT'] = str(dev_root)
        env['PATH'] = f"{toolchains / 'bin'}:{ROOT / 'foundation/tools'}:{env.get('PATH', '/usr/bin:/bin')}"

        # 1. Verify comos-cdk status reports dynamic self_hosting_ready=True.
        cdk_proc = subprocess.run(
            [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(dev_root), 'status'],
            text=True, capture_output=True, check=True, env=env,
        )
        cdk_status = json.loads(cdk_proc.stdout)
        assert cdk_status['writable'] is True, cdk_status
        assert cdk_status['executable'] is True, cdk_status
        assert cdk_status['package_store']['ready'] is True, cdk_status
        assert cdk_status['package_store']['initialized'] is False, cdk_status
        assert cdk_status['capabilities']['c_cpp_native'] is True, cdk_status
        assert cdk_status['capabilities']['self_hosting_ready'] is True, cdk_status
        assert not (packages / 'user-store').exists(), 'comos-cdk status must remain strictly read-only'

        # 2. Create and build a genuine C++20 CMake+Make+CTest project with the Bootlin SDK.
        proj = projects / 'sh-hello'
        (proj / 'src').mkdir(parents=True)
        (proj / 'CMakeLists.txt').write_text(
            'cmake_minimum_required(VERSION 3.16)\n'
            'project(sh_hello LANGUAGES CXX)\n'
            'set(CMAKE_CXX_STANDARD 20)\n'
            'set(CMAKE_CXX_STANDARD_REQUIRED ON)\n'
            'set(CMAKE_CXX_EXTENSIONS OFF)\n'
            'add_executable(sh-hello src/main.cpp)\n'
            'enable_testing()\n'
            'add_test(NAME sh-hello-smoke COMMAND sh-hello --check)\n',
            encoding='utf-8',
        )
        (proj / 'src/main.cpp').write_text(
            '#include <filesystem>\n'
            '#include <iostream>\n'
            '#include <string_view>\n'
            '\n'
            'int main(int argc, char** argv) {\n'
            '    std::string_view mode = (argc > 1) ? std::string_view(argv[1]) : std::string_view("run");\n'
            '    auto exe = std::filesystem::read_symlink("/proc/self/exe");\n'
            '    std::cout << "SH_HELLO_OK mode=" << mode << " exe=" << exe.filename().string() << "\\n";\n'
            '    return 0;\n'
            '}\n',
            encoding='utf-8',
        )
        (proj / 'Makefile').write_text(
            '.PHONY: all test stage clean\n'
            'all:\n'
            '\tcmake -S . -B build -DCMAKE_BUILD_TYPE=Release '
            '-DCMAKE_C_COMPILER="$(COMOS_DEV_ROOT)/toolchains/bin/gcc" '
            '-DCMAKE_CXX_COMPILER="$(COMOS_DEV_ROOT)/toolchains/bin/g++"\n'
            '\tcmake --build build --parallel 2\n'
            'test: all\n'
            '\tctest --test-dir build --output-on-failure\n'
            'stage: test\n'
            '\tmkdir -p stage/bin\n'
            '\tcp build/sh-hello stage/bin/sh-hello\n'
            '\tchmod 0755 stage/bin/sh-hello\n'
            'clean:\n'
            '\trm -rf build stage\n',
            encoding='utf-8',
        )

        subprocess.run(['make', '-C', str(proj), 'stage'], check=True, env=env, text=True, capture_output=True)
        built_bin = proj / 'stage/bin/sh-hello'
        assert built_bin.is_file(), 'Built binary missing'

        # Confirm compiled ELF is x86_64 and tagged with Bootlin GCC toolchain comment.
        readelf_out = subprocess.check_output(
            [str(toolchains / 'bin/readelf'), '-h', '-p', '.comment', str(built_bin)],
            text=True, env=env,
        )
        assert 'ELF64' in readelf_out and 'Advanced Micro Devices X86-64' in readelf_out, readelf_out
        assert 'GCC: (Buildroot' in readelf_out or '14.3.0' in readelf_out, readelf_out

        # 3. Package, admit-check, verify, install, activate, and execute via comos-pkg.
        keys_dir = projects / 'keys'
        pkg_root = packages / 'user-store'
        pkg_cli = [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-pkg')]

        subprocess.run(pkg_cli + ['keygen', 'selfhost', '--out-dir', str(keys_dir)],
                       check=True, env=env, text=True, capture_output=True)
        subprocess.run(
            pkg_cli + ['--pkg-root', str(pkg_root), 'init', '--key', str(keys_dir / 'selfhost.pub.pem'), '--signer', 'selfhost'],
            check=True, env=env, text=True, capture_output=True,
        )

        manifest_path = proj / 'manifest.json'
        manifest_path.write_text(json.dumps({
            'schema': 'comos.pkg.manifest.v1',
            'name': 'sh-hello',
            'version': '0.1.0',
            'arch': 'x86_64',
            'abi': 'comos-abi-1',
            'role': 'server',
            'category': 'app',
            'license': 'GPL-3.0-only',
            'signer': 'selfhost',
            'exports': ['bin/sh-hello'],
        }, indent=2) + '\n', encoding='utf-8')

        pkg_tar = packages / 'sh-hello-0.1.0.comos-pkg.tar'
        pack_res = subprocess.run(
            pkg_cli + ['--role', 'server', '--rootfs', str(rootfs), 'pack',
                       '--manifest', str(manifest_path), '--src', str(proj / 'stage'),
                       '--key', str(keys_dir / 'selfhost.key.pem'), '--out', str(pkg_tar)],
            check=True, env=env, text=True, capture_output=True,
        )
        pack_json = json.loads(pack_res.stdout)
        store_id = pack_json['store_id']

        subprocess.run(
            pkg_cli + ['--pkg-root', str(pkg_root), '--role', 'server', '--rootfs', str(rootfs), 'verify', str(pkg_tar)],
            check=True, env=env, text=True, capture_output=True,
        )
        subprocess.run(
            pkg_cli + ['--pkg-root', str(pkg_root), '--role', 'server', '--rootfs', str(rootfs), 'install', '--activate', str(pkg_tar)],
            check=True, env=env, text=True, capture_output=True,
        )
        subprocess.run(
            pkg_cli + ['--pkg-root', str(pkg_root), '--role', 'server', 'verify-installed', store_id],
            check=True, env=env, text=True, capture_output=True,
        )

        # 4. Execute the activated binary from user-store/current/bin/sh-hello.
        installed_bin = pkg_root / 'current/bin/sh-hello'
        run_out = subprocess.check_output([str(installed_bin), '--installed'], text=True)
        assert 'SH_HELLO_OK mode=--installed exe=sh-hello' in run_out, run_out

        # 5. Re-check comos-cdk status now reports initialized store + trusted_keys == 1.
        cdk_after = json.loads(subprocess.check_output(
            [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(dev_root), 'status'],
            text=True, env=env,
        ))
        assert cdk_after['package_store']['initialized'] is True, cdk_after
        assert cdk_after['package_store']['trusted_keys'] == 1, cdk_after
        assert cdk_after['capabilities']['self_hosting_ready'] is True, cdk_after

        # 6. Negative check: missing/unwritable COMOS_PKG_ROOT flips self_hosting_ready to False.
        neg_env = dict(env, COMOS_PKG_ROOT=str(base / 'missing_parent/user-store'))
        cdk_neg = json.loads(subprocess.check_output(
            [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(dev_root), 'status'],
            text=True, env=neg_env,
        ))
        assert cdk_neg['package_store']['ready'] is False, cdk_neg
        assert cdk_neg['capabilities']['self_hosting_ready'] is False, cdk_neg

        return {
            'status': 'PASS',
            'sdk_source': str(sdk_source),
            'sdk_digest': prep_digest,
            'rootfs': str(rootfs),
            'store_id': store_id,
            'installed_bin': str(installed_bin),
            'binary_output': run_out.strip(),
            'self_hosting_ready_before_init': cdk_status['capabilities']['self_hosting_ready'],
            'self_hosting_ready_after_init': cdk_after['capabilities']['self_hosting_ready'],
            'trusted_keys': cdk_after['package_store']['trusted_keys'],
        }
    finally:
        if dev_root.exists():
            dev_root.chmod(0o755)
        if ctx is not None:
            ctx.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk-source', type=Path, default=None)
    parser.add_argument('--work-dir', type=Path, default=None)
    args = parser.parse_args()
    sdk_source = args.sdk_source or _default_sdk_source()
    report = run_e2e(sdk_source, work_dir=args.work_dir)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
