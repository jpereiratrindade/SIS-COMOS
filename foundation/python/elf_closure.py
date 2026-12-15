# SPDX-License-Identifier: GPL-3.0-only
"""Inspect target ELF dependencies on the host, never executing target code."""
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import subprocess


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
