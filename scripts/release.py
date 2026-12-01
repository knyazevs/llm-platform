"""Create separate per-platform archives from already-built Rust binaries.
No network, no credentials. Manifest hashes detect corruption, not authenticity.
"""
import argparse
import hashlib
import json
import pathlib
import platform
import re
import stat
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
VERSION = re.search(r'^version = "([0-9.]+)"$', (ROOT/'Cargo.toml').read_text(), re.M)[1]
RELEASE_CHECKS = frozenset('check_storage check_request_storage check_access_storage check_analytics check_history check_release check_system_fixture check_dashboard rust_tests release_build risk_lab check_diagnostics smoke check_request_auth check_access check_gateway_doctor check_cli_agent check_mcp check_system release_binary_identity'.split())
# Explicit source inputs; never include .env, data, keys, caches or target output.
SOURCE_FILES = ('Cargo.toml', '.env.example', 'README.md', 'CHANGELOG.md', 'DEPLOYMENT.md', 'RELEASE-GATE.md', 'TESTING.md', '.gitignore')
SOURCE_DIRS = ('src', 'scripts', 'deploy', 'tests', '.github/workflows')
SOURCE_SUFFIXES = {'.rs', '.py', '.ps1', '.sh', '.html', '.json', '.cjs', '.yml', '.yaml', '.toml', '.md'}


def source_hashes(root=None):
    root = ROOT if root is None else root
    paths = [root/name for name in SOURCE_FILES]
    for directory in SOURCE_DIRS:
        base = root/directory
        if not base.is_dir() or base.is_symlink(): raise ValueError('Missing or linked source directory: '+directory)
        paths.extend(p for p in base.rglob('*') if p.suffix in SOURCE_SUFFIXES and p.is_file() and '__pycache__' not in p.parts)
    result = {}
    for p in sorted(paths):
        relative = p.relative_to(root)
        if any((root/parent).is_symlink() for parent in (relative,*relative.parents)):
            raise ValueError('Linked source input: '+relative.as_posix())
        result[relative.as_posix()] = digest(p.read_bytes())
    return result

ROLES = {'cli': ('llm',), 'server': ('llm-gateway', 'llm-risk-lab')}

def target():
    os_name = {'Windows':'windows','Linux':'linux','Darwin':'macos'}[platform.system()]
    arch = {'amd64':'x86_64','x86_64':'x86_64','arm64':'aarch64','aarch64':'aarch64'}[platform.machine().lower()]
    return f'{os_name}-{arch}'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def binary_hashes(binary_dir):
    suffix = '.exe' if target().startswith('windows-') else ''
    return {name+suffix:digest((binary_dir/(name+suffix)).read_bytes()) for names in ROLES.values() for name in names}

def check_report(report, binary_dir, lock_path=None):
    lock_path = lock_path if lock_path is not None else ROOT/'Cargo.lock'
    if report.get('schema_version')!=3 or report.get('profile')!='release' or report.get('version')!=VERSION or report.get('target')!=target() or report.get('full_local_suite_passed') is not True:
        raise ValueError('Full release verification report for this version and target is required')
    rows=report.get('results',[])
    if len(rows)!=len(RELEASE_CHECKS) or {r.get('name') for r in rows}!=RELEASE_CHECKS or any(r.get('status')!='PASS' for r in rows):
        raise ValueError('Release test results missing, duplicated or not PASS')
    if not lock_path.is_file() or report.get('cargo_lock_sha256')!=digest(lock_path.read_bytes()):
        raise ValueError('Cargo.lock differs from tested lockfile')
    if report.get('source_sha256') != source_hashes(): raise ValueError('Source inputs differ from verified source tree')
    hashes=binary_hashes(binary_dir)
    if report.get('binary_sha256')!=hashes: raise ValueError('Release binaries differ from tested binaries')
    return hashes

def package(binary_dir, out, role, verified_hashes, verified_sources):
    tag = target()
    suffix = '.exe' if tag.startswith('windows-') else ''
    entries = {}
    for binary in ROLES[role]:
        name = binary+suffix
        data=(binary_dir/name).read_bytes()
        if digest(data)!=verified_hashes.get(name): raise ValueError('Binary changed before packaging: '+name)
        entries['bin/'+name] = (data, 0o755)
    files = {'DEPLOYMENT.md':'DEPLOYMENT.md','scripts/install.py':'install.py'}
    if role == 'server':
        files.update({'.env.example':'.env.example','scripts/init_server.py':'init_server.py','deploy/cloudflared.example.yml':'cloudflared.example.yml','scripts/gateway.ps1':'gateway.ps1','scripts/gateway.sh':'gateway.sh'})
    for src, dst in files.items():
        data=(ROOT/src).read_bytes()
        if digest(data)!=verified_sources.get(src): raise ValueError('Source file changed before packaging: '+src)
        entries[dst] = (data, 0o755 if dst.endswith('.sh') else 0o644)
    manifest = {'schema':1,'version':VERSION,'target':tag,'role':role,'files':{name:{'sha256':digest(data),'size':len(data)} for name,(data,_) in sorted(entries.items())}}
    entries['manifest.json'] = (json.dumps(manifest,indent=2,sort_keys=True).encode()+b'\n',0o644)
    out.mkdir(parents=True,exist_ok=True)
    archive=out/f'llm-platform-{VERSION}-{role}-{tag}.zip'
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED) as z:
        for name,(data,mode) in sorted(entries.items()):
            info=zipfile.ZipInfo(name,date_time=(2020,1,1,0,0,0));info.create_system=3;info.external_attr=(stat.S_IFREG|mode)<<16;info.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(info,data)
    archive.with_suffix('.zip.sha256').write_text(f'{digest(archive.read_bytes())}  {archive.name}\n',encoding='ascii')
    return archive

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bin-dir',type=pathlib.Path,default=ROOT/'target/release');p.add_argument('--out',type=pathlib.Path,default=ROOT/'dist');p.add_argument('--role',choices=['cli','server','all'],default='all');p.add_argument('--verification',type=pathlib.Path,default=ROOT/'verification.json');a=p.parse_args()
    try:
        report=json.loads(a.verification.read_text(encoding='utf-8'))
        hashes=check_report(report,a.bin_dir)
        for role in ROLES if a.role=='all' else [a.role]: print(package(a.bin_dir,a.out,role,hashes,report['source_sha256']))
    except (OSError,ValueError,TypeError,KeyError) as e: p.exit(1,f'Packaging refused: {e}\n')
