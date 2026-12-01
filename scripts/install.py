"""Verify an extracted release and install it into a new versioned directory.
Run from a release obtained from a trusted source; hashes are not signatures.
"""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import tempfile


def current_target():
    return {'Windows':'windows','Linux':'linux','Darwin':'macos'}[platform.system()]+'-'+{'amd64':'x86_64','x86_64':'x86_64','arm64':'aarch64','aarch64':'aarch64'}[platform.machine().lower()]


def verify(source):
    m=json.loads((source/'manifest.json').read_text(encoding='utf-8'))
    if m['schema']!=1 or m['target']!=current_target() or not re.fullmatch(r'\d+\.\d+\.\d+',m['version']):
        raise ValueError('unsupported manifest or wrong platform')
    role=m['role']; suffix='.exe' if m['target'].startswith('windows-') else ''
    expected={'DEPLOYMENT.md','install.py'}
    if role=='cli': expected.add('bin/llm'+suffix)
    elif role=='server': expected.update({'bin/llm-gateway'+suffix,'bin/llm-risk-lab'+suffix,'.env.example','init_server.py','cloudflared.example.yml','gateway.ps1','gateway.sh'})
    else: raise ValueError('invalid role')
    if set(m['files'])!=expected: raise ValueError('unexpected manifest file list')
    verified={}
    for name in sorted(expected):
        path=source/name
        if path.is_symlink() or (source/"bin").is_symlink() or not path.is_file(): raise ValueError('invalid file: '+name)
        data=path.read_bytes();meta=m['files'][name]
        if len(data)!=meta['size'] or hashlib.sha256(data).hexdigest()!=meta['sha256']: raise ValueError('integrity check failed: '+name)
        verified[name]=data
    return m,verified


def install(source,root):
    m,verified=verify(source)
    root.mkdir(parents=True,exist_ok=True)
    dest=root/(m['role']+'-'+m['version']+'-'+m['target'])
    if dest.exists() or dest.is_symlink(): raise FileExistsError('release already installed: '+str(dest))
    stage=pathlib.Path(tempfile.mkdtemp(prefix='.install-',dir=root))
    try:
        for name,data in verified.items():
            path=stage/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
            if os.name!='nt' and (name.startswith('bin/') or name.endswith('.sh')): path.chmod(0o755)
        (stage/'manifest.json').write_text(json.dumps(m,indent=2),encoding='utf-8')
        # Never replace an existing directory, including a concurrent installation.
        dest.mkdir()
        try:
            for path in stage.iterdir(): path.rename(dest/path.name)
        except BaseException:
            shutil.rmtree(dest);raise
    finally: shutil.rmtree(stage,ignore_errors=True)
    return dest

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=pathlib.Path,default=pathlib.Path(__file__).resolve().parent);p.add_argument('--root',type=pathlib.Path,default=pathlib.Path.home()/'.llm-platform'/'releases');p.add_argument('--verify-only',action='store_true');a=p.parse_args()
    if a.verify_only: m,_=verify(a.source.resolve());print('PASS: integrity and platform',m['role'],m['version'])
    else: print('Installed:',install(a.source.resolve(),a.root.resolve()))
