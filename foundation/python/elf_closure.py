# SPDX-License-Identifier: GPL-3.0-only
"""Inspect target ELF dependencies and ABI/GLIBC admission on the host, never executing target code."""
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import subprocess

ADMISSION_SCHEMA = 'comos.pkg.admission.v1'
EXPECTED_INTERP = '/lib64/ld-linux-x86-64.so.2'
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4
EM_X86_64 = 62
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_GNU_VERDEF = 0x6FFFFFFD
SHT_GNU_VERNEED = 0x6FFFFFFE
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_RPATH = 15
DT_RUNPATH = 29
DT_FLAGS_1 = 0x6FFFFFFB
DT_VERDEF = 0x6FFFFFFC
DT_VERDEFNUM = 0x6FFFFFFD
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF
DF_1_PIE = 0x08000000
VER_FLG_BASE = 1
DEFAULT_LIB_DIRS = ('/lib', '/lib64', '/usr/lib', '/usr/lib64')

_ELF_TYPE_MAP = {
    ET_REL: 'ET_REL',
    ET_EXEC: 'ET_EXEC',
    ET_DYN: 'ET_DYN',
    ET_CORE: 'ET_CORE',
}


class AdmissionError(ValueError):
    """Structured ELF/GLIBC admission rejection."""

    def __init__(self, message: str, report: dict | None = None):
        super().__init__(message)
        self.report = report or {'schema': ADMISSION_SCHEMA, 'admitted': False, 'violations': [{'reason': message}]}


def resolve(root, name):
    pending = list(PurePosixPath(name).parts[1:]); parts=[]; hops=0
    while pending:
        item=pending.pop(0)
        if item=='.':continue
        if item=='..':
            if not parts:raise ValueError('Target symlink escapes root: '+name)
            parts.pop();continue
        path=root.joinpath(*parts,item)
        if path.is_symlink():
            hops+=1
            if hops>40:raise ValueError('Target symlink loop: '+name)
            link=PurePosixPath(os.readlink(path))
            if link.is_absolute():parts=[];pending=list(link.parts[1:])+pending
            else:pending=list(link.parts)+pending
        else:parts.append(item)
    path=root.joinpath(*parts)
    if not path.is_file():raise FileNotFoundError(name)
    return path


def verify(root, entries):
    root=Path(root).resolve(); pending=list(entries); checked={}
    while pending:
        name=pending.pop()
        if name in checked:continue
        path=resolve(root,name)
        info=subprocess.check_output(['readelf','-W','-l','-d',str(path)],text=True,env=dict(os.environ,LC_ALL='C'))
        needed=re.findall(r'\(NEEDED\).*?\[([^\]]+)\]',info)
        directories=[]
        origin='/'+str(path.relative_to(root).parent)
        for search in re.findall(r'\((?:RUNPATH|RPATH)\).*?\[([^\]]+)\]',info):
            for directory in search.split(':'):
                directory=directory.replace('${ORIGIN}',origin).replace('$ORIGIN',origin)
                if not directory.startswith('/') or '$' in directory:
                    raise ValueError('Unsupported non-hermetic ELF search path: '+directory)
                directories.append(posixpath.normpath(directory))
        directories.extend(('/lib','/lib64','/usr/lib','/usr/lib64'))
        dependencies=[]
        for library in needed:
            if '/' in library:raise ValueError('Unsupported dependency path: '+library)
            for directory in directories:
                candidate=directory+'/'+library
                try:resolve(root,candidate)
                except FileNotFoundError:continue
                dependencies.append(candidate);break
            else:raise ValueError(name+': missing runtime library '+library)
        for interpreter in re.findall(r'Requesting program interpreter: ([^\]]+)\]',info):
            resolve(root,interpreter);dependencies.append(interpreter)
        checked[name]=dependencies;pending.extend(dependencies)
    return checked


def _find_readelf_candidates() -> list[str]:
    candidates = []
    which_re = shutil.which('readelf')
    if which_re:
        candidates.append(which_re)
    for fallback in ('/opt/comos-dev/toolchains/bin/readelf', '/usr/bin/readelf'):
        if fallback not in candidates and os.path.isfile(fallback) and os.access(fallback, os.X_OK):
            candidates.append(fallback)
    return candidates


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ''
    end = buf.find(b'\x00', offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode('utf-8', errors='replace')


def _vaddr_to_offset(loads: list[tuple[int, int, int]], vaddr: int) -> int | None:
    for p_vaddr, p_offset, p_filesz in loads:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def _parse_elf64(path: Path) -> dict:
    data = Path(path).read_bytes()
    if len(data) < 16 or data[:4] != b'\x7fELF':
        raise ValueError(f'Not an ELF file: {path}')
    ei_class = data[4]
    ei_data = data[5]
    if ei_class != ELFCLASS64 or ei_data != ELFDATA2LSB or len(data) < 64:
        return {
            'ei_class': ei_class,
            'ei_data': ei_data,
            'e_type': None,
            'e_machine': None,
            'e_machine_name': f'class={ei_class},data={ei_data}',
            'pt_interp': None,
            'has_pt_dynamic': False,
            'is_pie': False,
            'needed': [],
            'runpaths': [],
            'verneed': [],
            'verdef': set(),
            'inspector': 'python-elf64',
        }

    (
        e_type_num,
        e_machine,
        _e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from('<HHIQQQIHHHHHH', data, 16)

    e_type = _ELF_TYPE_MAP.get(e_type_num, f'ET_{e_type_num}')
    loads: list[tuple[int, int, int]] = []
    pt_interp: str | None = None
    has_pt_dynamic = False
    dyn_ph: tuple[int, int] | None = None

    if e_phoff and e_phnum and e_phentsize >= 56:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 56 > len(data):
                raise ValueError(f'Truncated ELF64 program header: {path}')
            p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from('<IIQQQQQQ', data, off)
            if p_type == PT_LOAD:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == PT_INTERP:
                if p_offset + p_filesz > len(data):
                    raise ValueError(f'Truncated PT_INTERP: {path}')
                pt_interp = data[p_offset:p_offset + p_filesz].split(b'\x00', 1)[0].decode('utf-8', errors='replace')
            elif p_type == PT_DYNAMIC:
                has_pt_dynamic = True
                dyn_ph = (p_offset, p_filesz)

    sections = []
    if e_shoff and e_shnum and e_shentsize >= 64:
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 64 > len(data):
                break
            sh = struct.unpack_from('<IIQQQQIIQQ', data, off)
            sections.append({
                'sh_type': sh[1],
                'sh_addr': sh[3],
                'sh_offset': sh[4],
                'sh_size': sh[5],
                'sh_link': sh[6],
                'sh_info': sh[7],
            })

    dynstr = b''
    needed_offs: list[int] = []
    runpath_offs: list[int] = []
    rpath_offs: list[int] = []
    is_pie = False
    dt_strtab = None
    dt_strsz = None
    dt_verdef = None
    dt_verdefnum = None
    dt_verneed = None
    dt_verneednum = None

    dyn_off_size = dyn_ph
    dyn_sec = next((s for s in sections if s['sh_type'] == SHT_DYNAMIC), None)
    if dyn_sec is not None:
        dyn_off_size = (dyn_sec['sh_offset'], dyn_sec['sh_size'])
        link = dyn_sec['sh_link']
        if 0 <= link < len(sections) and sections[link]['sh_type'] == SHT_STRTAB:
            s = sections[link]
            dynstr = data[s['sh_offset']:s['sh_offset'] + s['sh_size']]

    if dyn_off_size is not None:
        d_off, d_size = dyn_off_size
        pos = d_off
        end = min(len(data), d_off + d_size)
        while pos + 16 <= end:
            d_tag, d_val = struct.unpack_from('<qQ', data, pos)
            pos += 16
            if d_tag == DT_NULL:
                break
            if d_tag == DT_NEEDED:
                needed_offs.append(d_val)
            elif d_tag == DT_RUNPATH:
                runpath_offs.append(d_val)
            elif d_tag == DT_RPATH:
                rpath_offs.append(d_val)
            elif d_tag == DT_FLAGS_1 and (d_val & DF_1_PIE):
                is_pie = True
            elif d_tag == DT_STRTAB:
                dt_strtab = d_val
            elif d_tag == DT_STRSZ:
                dt_strsz = d_val
            elif d_tag == DT_VERDEF:
                dt_verdef = d_val
            elif d_tag == DT_VERDEFNUM:
                dt_verdefnum = d_val
            elif d_tag == DT_VERNEED:
                dt_verneed = d_val
            elif d_tag == DT_VERNEEDNUM:
                dt_verneednum = d_val

    if not dynstr and dt_strtab is not None and dt_strsz is not None:
        str_off = _vaddr_to_offset(loads, dt_strtab)
        if str_off is not None:
            dynstr = data[str_off:str_off + dt_strsz]

    needed = [_read_cstr(dynstr, off) for off in needed_offs]
    runpaths = [_read_cstr(dynstr, off) for off in (runpath_offs or rpath_offs)]

    verneed: list[tuple[str, str]] = []
    vn_sec = next((s for s in sections if s['sh_type'] == SHT_GNU_VERNEED), None)
    vn_off = None
    vn_str = dynstr
    vn_count = None
    if vn_sec is not None:
        vn_off = vn_sec['sh_offset']
        vn_count = vn_sec['sh_info']
        if 0 <= vn_sec['sh_link'] < len(sections):
            ls = sections[vn_sec['sh_link']]
            vn_str = data[ls['sh_offset']:ls['sh_offset'] + ls['sh_size']]
    elif dt_verneed is not None:
        vn_off = _vaddr_to_offset(loads, dt_verneed)
        vn_count = dt_verneednum

    if vn_off is not None:
        cur = vn_off
        limit = vn_count if vn_count is not None else 4096
        for _ in range(limit):
            if cur + 16 > len(data):
                break
            _vn_ver, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from('<HHIII', data, cur)
            fname = _read_cstr(vn_str, vn_file)
            aux = cur + vn_aux
            for _ in range(vn_cnt):
                if aux + 16 > len(data):
                    break
                _h, _fl, _oth, vna_name, vna_next = struct.unpack_from('<IHHII', data, aux)
                verneed.append((fname, _read_cstr(vn_str, vna_name)))
                if vna_next == 0:
                    break
                aux += vna_next
            if vn_next == 0:
                break
            cur += vn_next

    verdef: set[str] = set()
    vd_sec = next((s for s in sections if s['sh_type'] == SHT_GNU_VERDEF), None)
    vd_off = None
    vd_str = dynstr
    vd_count = None
    if vd_sec is not None:
        vd_off = vd_sec['sh_offset']
        vd_count = vd_sec['sh_info']
        if 0 <= vd_sec['sh_link'] < len(sections):
            ls = sections[vd_sec['sh_link']]
            vd_str = data[ls['sh_offset']:ls['sh_offset'] + ls['sh_size']]
    elif dt_verdef is not None:
        vd_off = _vaddr_to_offset(loads, dt_verdef)
        vd_count = dt_verdefnum

    if vd_off is not None:
        cur = vd_off
        limit = vd_count if vd_count is not None else 4096
        for _ in range(limit):
            if cur + 20 > len(data):
                break
            _vd_ver, vd_flags, _vd_ndx, vd_cnt, _vd_hash, vd_aux, vd_next = struct.unpack_from('<HHHHIII', data, cur)
            if vd_cnt >= 1 and cur + vd_aux + 8 <= len(data):
                vda_name, _vda_next = struct.unpack_from('<II', data, cur + vd_aux)
                if not (vd_flags & VER_FLG_BASE):
                    vname = _read_cstr(vd_str, vda_name)
                    if vname:
                        verdef.add(vname)
            if vd_next == 0:
                break
            cur += vd_next

    return {
        'ei_class': ei_class,
        'ei_data': ei_data,
        'e_type': e_type,
        'e_machine': e_machine,
        'e_machine_name': 'EM_X86_64' if e_machine == EM_X86_64 else f'EM_{e_machine}',
        'pt_interp': pt_interp,
        'has_pt_dynamic': has_pt_dynamic,
        'is_pie': is_pie,
        'needed': needed,
        'runpaths': runpaths,
        'verneed': verneed,
        'verdef': verdef,
        'inspector': 'python-elf64',
    }


def _parse_readelf_output(text: str) -> dict:
    ei_class = None
    ei_data = None
    e_type = None
    e_machine = None
    e_machine_name = None

    m = re.search(r'^\s*Class:\s*(\S+)', text, re.M)
    if m:
        cls = m.group(1)
        ei_class = 2 if cls == 'ELF64' else (1 if cls == 'ELF32' else 0)

    m = re.search(r'^\s*Data:\s*(.+)$', text, re.M)
    if m:
        d = m.group(1).strip().lower()
        ei_data = 1 if 'little endian' in d else (2 if 'big endian' in d else 0)

    m = re.search(r'^\s*Type:\s*(\S+)', text, re.M)
    if m:
        t = m.group(1)
        e_type = {
            'REL': 'ET_REL',
            'EXEC': 'ET_EXEC',
            'DYN': 'ET_DYN',
            'CORE': 'ET_CORE',
        }.get(t, t)

    m = re.search(r'^\s*Machine:\s*(.+)$', text, re.M)
    if m:
        e_machine_name = m.group(1).strip()
        if e_machine_name == 'Advanced Micro Devices X86-64':
            e_machine = EM_X86_64
        else:
            e_machine = -1

    interps = re.findall(r'\[Requesting program interpreter:\s*([^\]]+)\]', text)
    pt_interp = interps[0] if interps else None
    has_pt_dynamic = bool(re.search(r'^\s*DYNAMIC\s+0x', text, re.M))

    needed = re.findall(r'\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]', text)
    runpaths = re.findall(r'\((?:RUNPATH|RPATH)\)\s+Library (?:runpath|rpath):\s+\[([^\]]+)\]', text)
    flags_1 = re.findall(r'\(FLAGS_1\)\s+Flags:\s*(.+)$', text, re.M)
    is_pie = any(re.search(r'\bPIE\b', line) for line in flags_1)

    verneed: list[tuple[str, str]] = []
    verdef: set[str] = set()
    section_mode = None
    current_file = None
    for line in text.splitlines():
        if line.startswith("Version needs section '.gnu.version_r'"):
            section_mode = 'verneed'
            current_file = None
            continue
        if line.startswith("Version definition section '.gnu.version_d'"):
            section_mode = 'verdef'
            continue
        if line.startswith("Version symbols section "):
            section_mode = 'versym'
            continue
        if section_mode == 'verneed':
            fm = re.search(r'\bFile:\s*(\S+)', line)
            if fm:
                current_file = fm.group(1)
                continue
            nm = re.search(r'^\s*0x[0-9a-fA-F]+:\s+Name:\s*(\S+)', line)
            if nm and current_file:
                verneed.append((current_file, nm.group(1)))
        elif section_mode == 'verdef':
            dm = re.search(r'Flags:\s*(.*?)\s+Index:\s*\d+\s+Cnt:\s*\d+\s+Name:\s*(\S+)', line)
            if dm and 'BASE' not in dm.group(1).split():
                verdef.add(dm.group(2))

    return {
        'ei_class': ei_class,
        'ei_data': ei_data,
        'e_type': e_type,
        'e_machine': e_machine,
        'e_machine_name': e_machine_name,
        'pt_interp': pt_interp,
        'has_pt_dynamic': has_pt_dynamic,
        'is_pie': is_pie,
        'needed': needed,
        'runpaths': runpaths,
        'verneed': verneed,
        'verdef': verdef,
        'inspector': 'readelf',
    }


def _inspect_elf(path: Path) -> dict:
    for readelf_bin in _find_readelf_candidates():
        try:
            proc = subprocess.run(
                [readelf_bin, '-W', '-h', '-l', '-d', '-V', str(path)],
                env=dict(os.environ, LC_ALL='C'),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and 'ELF Header:' in proc.stdout:
                return _parse_readelf_output(proc.stdout)
        except OSError:
            continue
    return _parse_elf64(path)


def read_exported_versions(elf_path: Path | str) -> set[str]:
    """Return exported symbol version names from an ELF shared object's .gnu.version_d."""
    return set(_inspect_elf(Path(elf_path))['verdef'])


def _resolve_search_dir(origin: str, raw_dir: str) -> str:
    if not raw_dir:
        raise ValueError('Empty ELF RUNPATH/RPATH entry forbidden')
    expanded = raw_dir.replace('${ORIGIN}', origin).replace('$ORIGIN', origin)
    if not expanded.startswith('/') or '$' in expanded:
        raise ValueError('Unsupported non-hermetic ELF search path: ' + raw_dir)
    stack: list[str] = []
    for part in expanded.split('/'):
        if not part or part == '.':
            continue
        if part == '..':
            if not stack:
                raise ValueError('ELF RUNPATH/RPATH escapes package root: ' + raw_dir)
            stack.pop()
        else:
            stack.append(part)
    return '/' + '/'.join(stack)


def _resolve_rootfs(rootfs: Path | str | None, libc_path: Path | str | None) -> Path | None:
    candidate = rootfs if rootfs is not None else os.environ.get('COMOS_PKG_ROOTFS') or None
    if candidate is not None:
        p = Path(candidate).resolve()
        if not p.is_dir():
            raise AdmissionError(f'Target rootfs is not a directory: {candidate}')
        return p
    if Path('/etc/comos/profile.conf').is_file():
        return Path('/')
    if libc_path is not None:
        return None
    raise AdmissionError(
        'Target rootfs required for ELF admission on host (pass --rootfs or set COMOS_PKG_ROOTFS)'
    )


def admit_payload(payload_dir: Path | str, *, rootfs: Path | str | None = None, libc_path: Path | str | None = None) -> dict:
    """Validate all ELF binaries in payload_dir for x86_64 ABI, PT_INTERP, DT_NEEDED closure, and GLIBC versions."""
    payload_root = Path(payload_dir).resolve()
    if not payload_root.is_dir():
        raise AdmissionError(f'Payload directory does not exist: {payload_dir}')

    elf_entries: list[tuple[str, Path]] = []
    for base, dirs, files in os.walk(payload_root, followlinks=False):
        dirs.sort()
        files.sort()
        base_p = Path(base)
        for fn in files:
            fp = base_p / fn
            st = fp.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            with fp.open('rb') as f:
                magic = f.read(4)
            if magic == b'\x7fELF':
                rel = '/' + fp.relative_to(payload_root).as_posix()
                elf_entries.append((rel, fp))

    if not elf_entries:
        return {
            'schema': ADMISSION_SCHEMA,
            'admitted': True,
            'elf_count': 0,
            'files': [],
        }

    libc_override: Path | None = None
    if libc_path is not None:
        libc_override = Path(libc_path).resolve()
        if not libc_override.is_file():
            raise AdmissionError(f'libc_path does not exist: {libc_path}')

    rootfs_path = _resolve_rootfs(rootfs, libc_override)
    violations: list[dict] = []
    inspected_files: list[dict] = []
    rootfs_cache: dict[Path, dict] = {}
    verdef_cache: dict[Path, set[str]] = {}
    pending_rootfs: list[tuple[str, Path]] = []
    visited_rootfs: set[Path] = set()

    def get_verdef(lib_path: Path) -> set[str]:
        rp = lib_path.resolve()
        if rp not in verdef_cache:
            verdef_cache[rp] = read_exported_versions(rp)
        return verdef_cache[rp]

    def inspect_rootfs_lib(lib_path: Path) -> dict:
        rp = lib_path.resolve()
        if rp not in rootfs_cache:
            rootfs_cache[rp] = _inspect_elf(rp)
        return rootfs_cache[rp]

    def resolve_lib(library: str, search_dirs: list[str], allow_payload: bool) -> tuple[str, Path, str] | None:
        if '/' in library:
            raise ValueError(f'Unsupported dependency path: {library}')
        if allow_payload:
            for d in search_dirs:
                cand = posixpath.normpath(d + '/' + library)
                try:
                    resolved = resolve(payload_root, cand)
                    return ('payload', resolved, cand)
                except FileNotFoundError:
                    continue
        if rootfs_path is not None:
            r_dirs = list(DEFAULT_LIB_DIRS)
            for d in search_dirs:
                if d not in r_dirs:
                    r_dirs.append(d)
            for d in r_dirs:
                cand = posixpath.normpath(d + '/' + library)
                try:
                    resolved = resolve(rootfs_path, cand)
                    return ('rootfs', resolved, cand)
                except FileNotFoundError:
                    continue
        if library == 'libc.so.6' and libc_override is not None:
            return ('libc_override', libc_override, '/lib64/libc.so.6')
        return None

    for rel, fp in elf_entries:
        file_violations: list[str] = []
        try:
            info = _inspect_elf(fp)
        except (OSError, ValueError, struct.error) as exc:
            violations.append({'file': rel, 'reason': f'Failed to parse ELF: {exc}'})
            continue

        if info['ei_class'] != ELFCLASS64 or info['ei_data'] != ELFDATA2LSB:
            file_violations.append(
                f"Unsupported ELF class/endianness (class={info['ei_class']}, data={info['ei_data']}); ELF64 little-endian required"
            )
        if info['e_machine'] != EM_X86_64:
            file_violations.append(
                f"Unsupported ELF machine {info['e_machine_name']}; EM_X86_64 required"
            )

        etype = info['e_type']
        if etype not in ('ET_REL', 'ET_EXEC', 'ET_DYN'):
            file_violations.append(f'Unsupported ELF type: {etype}')

        interp = info['pt_interp']
        if etype == 'ET_REL':
            if interp is not None or info['has_pt_dynamic']:
                file_violations.append('Relocatable ET_REL object must not carry PT_INTERP or PT_DYNAMIC')
        elif etype in ('ET_EXEC', 'ET_DYN'):
            if interp is not None:
                if interp != EXPECTED_INTERP:
                    file_violations.append(f'Invalid PT_INTERP {interp!r}; expected {EXPECTED_INTERP}')
                elif rootfs_path is not None:
                    try:
                        interp_path = resolve(rootfs_path, interp)
                        interp_info = inspect_rootfs_lib(interp_path)
                        if interp_info['e_machine'] != EM_X86_64 or interp_info['ei_class'] != ELFCLASS64:
                            file_violations.append(f'PT_INTERP {interp} is not ELF64 EM_X86_64')
                    except (FileNotFoundError, ValueError) as exc:
                        file_violations.append(f'Missing or invalid PT_INTERP {interp} in rootfs: {exc}')
            else:
                if etype == 'ET_EXEC' and info['has_pt_dynamic']:
                    file_violations.append('Dynamically linked ET_EXEC missing PT_INTERP')
                elif etype == 'ET_DYN' and info['is_pie']:
                    file_violations.append('PIE executable missing PT_INTERP')

        origin = posixpath.dirname(rel)
        search_dirs: list[str] = []
        for rpath in info['runpaths']:
            for raw_dir in rpath.split(':'):
                try:
                    search_dirs.append(_resolve_search_dir(origin, raw_dir))
                except ValueError as exc:
                    file_violations.append(str(exc))
        for d in DEFAULT_LIB_DIRS:
            if d not in search_dirs:
                search_dirs.append(d)

        resolved_libs: dict[str, tuple[str, Path, str]] = {}
        for lib in info['needed']:
            try:
                res = resolve_lib(lib, search_dirs, allow_payload=True)
            except ValueError as exc:
                file_violations.append(str(exc))
                continue
            if res is None:
                file_violations.append(f'missing runtime library {lib}')
                continue
            kind, rpath, vpath = res
            resolved_libs[lib] = res
            if kind == 'rootfs':
                try:
                    rinfo = inspect_rootfs_lib(rpath)
                    if rinfo['ei_class'] != ELFCLASS64 or rinfo['e_machine'] != EM_X86_64:
                        file_violations.append(f'Resolved rootfs library {vpath} is not ELF64 EM_X86_64')
                    elif rpath.resolve() not in visited_rootfs:
                        pending_rootfs.append((vpath, rpath))
                except (OSError, ValueError) as exc:
                    file_violations.append(f'Failed to inspect rootfs library {vpath}: {exc}')

        for need_file, need_ver in info['verneed']:
            if need_ver == 'GLIBC_PRIVATE':
                file_violations.append(f'Forbidden private symbol version GLIBC_PRIVATE from {need_file}')
                continue
            target_lib_path: Path | None = None
            if need_file == 'libc.so.6' and libc_override is not None:
                target_lib_path = libc_override
            elif need_file in resolved_libs:
                target_lib_path = resolved_libs[need_file][1]
            elif rootfs_path is not None and interp and posixpath.basename(interp) == need_file:
                try:
                    target_lib_path = resolve(rootfs_path, interp)
                except (FileNotFoundError, ValueError):
                    target_lib_path = None
            else:
                extra_res = resolve_lib(need_file, search_dirs, allow_payload=True)
                if extra_res is not None:
                    target_lib_path = extra_res[1]

            if target_lib_path is None:
                file_violations.append(f'Cannot verify version {need_ver} for unresolved library {need_file}')
                continue
            exported = get_verdef(target_lib_path)
            if need_ver not in exported:
                file_violations.append(
                    f'Symbol version {need_ver} required from {need_file} is not exported by target {target_lib_path.name}'
                )

        if file_violations:
            for reason in file_violations:
                violations.append({'file': rel, 'reason': reason})
        else:
            inspected_files.append({
                'file': rel,
                'type': etype,
                'machine': info['e_machine_name'],
                'interp': interp,
                'needed': sorted(resolved_libs.keys()),
                'inspector': info['inspector'],
            })

    while pending_rootfs:
        vpath, rpath = pending_rootfs.pop()
        rp = rpath.resolve()
        if rp in visited_rootfs:
            continue
        visited_rootfs.add(rp)
        rinfo = inspect_rootfs_lib(rp)
        if rinfo['ei_class'] != ELFCLASS64 or rinfo['e_machine'] != EM_X86_64:
            violations.append({'file': vpath, 'reason': f'Rootfs dependency {vpath} is not ELF64 EM_X86_64'})
            continue
        r_origin = posixpath.dirname(vpath)
        r_search: list[str] = []
        for rpath_str in rinfo['runpaths']:
            for raw_dir in rpath_str.split(':'):
                try:
                    r_search.append(_resolve_search_dir(r_origin, raw_dir))
                except ValueError:
                    pass
        for d in DEFAULT_LIB_DIRS:
            if d not in r_search:
                r_search.append(d)
        for dep in rinfo['needed']:
            try:
                res = resolve_lib(dep, r_search, allow_payload=False)
            except ValueError as exc:
                violations.append({'file': vpath, 'reason': str(exc)})
                continue
            if res is None:
                violations.append({'file': vpath, 'reason': f'missing transitive rootfs library {dep}'})
                continue
            if res[0] == 'rootfs' and res[1].resolve() not in visited_rootfs:
                pending_rootfs.append((res[2], res[1]))

    report = {
        'schema': ADMISSION_SCHEMA,
        'admitted': len(violations) == 0,
        'elf_count': len(elf_entries),
        'rootfs': str(rootfs_path) if rootfs_path else None,
        'libc_path': str(libc_override) if libc_override else None,
        'files': inspected_files,
        'violations': violations,
    }
    if violations:
        summary = '; '.join(f"{v['file']}: {v['reason']}" for v in violations[:5])
        if len(violations) > 5:
            summary += f' (+{len(violations) - 5} more)'
        raise AdmissionError(f'ELF/GLIBC admission rejected: {summary}', report=report)
    return report
