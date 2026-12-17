# SPDX-License-Identifier: GPL-3.0-only
"""Temporary test fixture builders for SIS-COMOS E2E (LC_ALL=C, zero /tmp hardcoding)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path

from .harness import HostRunner

_RUNNER = HostRunner()


def _run_c_tool(argv: list[str], *, cwd: Path | None = None) -> None:
    res = _RUNNER.run(argv, cwd=cwd, timeout=30.0)
    if res.returncode != 0:
        raise RuntimeError(
            f"Fixture command failed (rc={res.returncode}): {' '.join(argv)}\n"
            f"stdout: {res.stdout}\nstderr: {res.stderr}"
        )


def generate_ed25519_keypair(out_dir: Path, name: str = "test-signer") -> tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    priv_path = out_dir / f"{name}.key.pem"
    pub_path = out_dir / f"{name}.pub.pem"
    _run_c_tool(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(priv_path)])
    os.chmod(priv_path, 0o600)
    _run_c_tool(["openssl", "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)])
    os.chmod(pub_path, 0o644)
    return priv_path, pub_path


def build_valid_elf(out_path: Path) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="comos-e2e-elf-") as tmp:
        tmp_dir = Path(tmp)
        src = tmp_dir / "valid.c"
        src.write_text(
            "#include <stdio.h>\n"
            "int main(void) { puts(\"comos-e2e-ok\"); return 0; }\n",
            encoding="utf-8",
        )
        _run_c_tool([
            "gcc",
            "-O2",
            "-Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
            str(src),
            "-o",
            str(out_path),
        ])
    os.chmod(out_path, 0o755)
    return out_path


def build_invalid_machine_elf(out_path: Path, machine: int = 183) -> Path:
    out_path = build_valid_elf(out_path)
    data = bytearray(out_path.read_bytes())
    if len(data) < 20 or data[:4] != b"\x7fELF":
        raise ValueError(f"Generated file is not an ELF binary: {out_path}")
    data[18:20] = int(machine).to_bytes(2, byteorder="little", signed=False)
    out_path.write_bytes(bytes(data))
    os.chmod(out_path, 0o755)
    return out_path


def build_wrong_interp_elf(out_path: Path, interp: str = "/lib/ld-fake.so.1") -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="comos-e2e-interp-") as tmp:
        tmp_dir = Path(tmp)
        src = tmp_dir / "wrong_interp.c"
        src.write_text(
            "int main(void) { return 0; }\n",
            encoding="utf-8",
        )
        _run_c_tool([
            "gcc",
            "-O2",
            f"-Wl,--dynamic-linker={interp}",
            str(src),
            "-o",
            str(out_path),
        ])
    os.chmod(out_path, 0o755)
    return out_path


def build_missing_needed_elf(
    out_path: Path,
    lib_name: str = "libnonexistent_comos_test.so.1",
) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="comos-e2e-needed-") as tmp:
        tmp_dir = Path(tmp)
        lib_src = tmp_dir / "missing_lib.c"
        lib_src.write_text(
            "int comos_missing_sym(void) { return 7; }\n",
            encoding="utf-8",
        )
        lib_so = tmp_dir / lib_name
        _run_c_tool([
            "gcc",
            "-shared",
            "-fPIC",
            f"-Wl,-soname,{lib_name}",
            str(lib_src),
            "-o",
            str(lib_so),
        ])
        bin_src = tmp_dir / "use_missing.c"
        bin_src.write_text(
            "extern int comos_missing_sym(void);\n"
            "int main(void) { return comos_missing_sym() == 7 ? 0 : 1; }\n",
            encoding="utf-8",
        )
        _run_c_tool([
            "gcc",
            "-O2",
            "-Wl,--no-as-needed",
            "-Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
            str(bin_src),
            f"-L{tmp_dir}",
            f"-l:{lib_name}",
            "-o",
            str(out_path),
        ])
    os.chmod(out_path, 0o755)
    return out_path


def build_future_glibc_elf(out_path: Path, glibc_ver: str = "GLIBC_2.99") -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="comos-e2e-glibc-") as tmp:
        tmp_dir = Path(tmp)
        ver_map = tmp_dir / "libc.ver"
        ver_map.write_text(
            "GLIBC_2.34 { global: __libc_start_main; };\n"
            f"{glibc_ver} {{ global: comos_future_sym; local: *; }};\n",
            encoding="utf-8",
        )
        stub_c = tmp_dir / "libfake.c"
        stub_c.write_text(
            "int __libc_start_main(void) { return 0; }\n"
            "int comos_future_sym(void) { return 42; }\n",
            encoding="utf-8",
        )
        stub_so = tmp_dir / "libc.so.6"
        _run_c_tool([
            "gcc",
            "-shared",
            "-fPIC",
            f"-Wl,--version-script={ver_map}",
            "-Wl,-soname,libc.so.6",
            str(stub_c),
            "-o",
            str(stub_so),
        ])
        bin_src = tmp_dir / "use_future.c"
        bin_src.write_text(
            "extern int comos_future_sym(void);\n"
            "int main(void) { return comos_future_sym() == 42 ? 0 : 1; }\n",
            encoding="utf-8",
        )
        _run_c_tool([
            "gcc",
            "-O2",
            "-Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
            str(bin_src),
            f"-L{tmp_dir}",
            "-l:libc.so.6",
            "-o",
            str(out_path),
        ])
    os.chmod(out_path, 0o755)
    return out_path


def create_pkg_source_dir(
    base_dir: Path,
    name: str,
    version: str,
    binaries: Mapping[str, Path],
    *,
    arch: str = "x86_64",
    abi: str = "comos-abi-1",
    role: str = "shared",
    category: str = "tool",
    license_id: str = "GPL-3.0-only",
    signer: str = "test-signer",
    extra_files: Mapping[str, bytes] | None = None,
) -> tuple[Path, Path]:
    base_dir = Path(base_dir)
    pkg_dir = base_dir / f"{name}-{version}"
    src_dir = pkg_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)

    exports: list[str] = []
    export_prefixes = ("bin/", "lib/", "share/", "include/")

    for rel_key, src_bin in binaries.items():
        rel = rel_key if "/" in rel_key else f"bin/{rel_key}"
        dest = src_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(src_bin), dest)
        os.chmod(dest, 0o755)
        if rel.startswith(export_prefixes) and rel not in exports:
            exports.append(rel)

    if extra_files:
        for rel, raw in extra_files.items():
            dest = src_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            os.chmod(dest, 0o644)
            if rel.startswith(export_prefixes) and rel not in exports:
                exports.append(rel)

    manifest = {
        "schema": "comos.pkg.manifest.v1",
        "name": name,
        "version": version,
        "arch": arch,
        "abi": abi,
        "role": role,
        "category": category,
        "license": license_id,
        "signer": signer,
        "dependencies": [],
        "exports": sorted(exports),
    }
    manifest_path = pkg_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return manifest_path, src_dir
