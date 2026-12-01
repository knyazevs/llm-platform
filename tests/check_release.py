"""Exercise packaging/installation with inert temporary fixtures, never production executables."""
import hashlib
import json
import pathlib
import sys
import tempfile
import zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'scripts'))
import release, install, init_server


def main():
    with tempfile.TemporaryDirectory() as d:
        root=pathlib.Path(d);bins=root/'binaries';bins.mkdir();out=root/'dist';suffix='.exe' if release.target().startswith('windows-') else ''
        for name in ('llm','llm-gateway','llm-risk-lab'):
            (bins/(name+suffix)).write_bytes(('fixture:'+name).encode())
        lock=root/'Cargo.lock';lock.write_text('fixture lock')
        report={'schema_version':3,'source_sha256':release.source_hashes(),'profile':'release','version':release.VERSION,'target':release.target(),'full_local_suite_passed':True,'cargo_lock_sha256':release.digest(lock.read_bytes()),'binary_sha256':release.binary_hashes(bins),'results':[{'name':name,'status':'PASS'} for name in sorted(release.RELEASE_CHECKS)]}
        hashes=release.check_report(report,bins,lock)
        for bad in ({**report,'profile':'full_local'},{**report,'full_local_suite_passed':False},{**report,'results':report['results'][:-1]},{**report,'results':[dict(r,status='BLOCKED') for r in report['results']]},{**report,'cargo_lock_sha256':'invalid'},{**report,'binary_sha256':{}},{**report,'source_sha256':{}},{**report,'schema_version':2}):
            try: release.check_report(bad,bins,lock)
            except ValueError: pass
            else: raise AssertionError('unverified release accepted')
        file=bins/('llm'+suffix);original=file.read_bytes();file.write_bytes(b'changed')
        try: release.package(bins,out,'cli',hashes,report['source_sha256'])
        except ValueError: pass
        else: raise AssertionError('changed binary packaged')
        file.write_bytes(original)
        bad_sources=dict(report['source_sha256']);bad_sources['scripts/install.py']='changed'
        try: release.package(bins,out,'cli',hashes,bad_sources)
        except ValueError: pass
        else: raise AssertionError('changed installer packaged')
        # Exercise the source inventory on an isolated copy, never alter project files.
        import shutil
        copy=root/'source';copy.mkdir()
        for name in report['source_sha256']:
            path=copy/name;path.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(release.ROOT/name,path)
        assert release.source_hashes(copy)==report['source_sha256']
        (copy/'.env').write_text('SECRET=fixture');assert release.source_hashes(copy)==report['source_sha256']
        (copy/'scripts/install.py').write_text('modified');assert release.source_hashes(copy)!=report['source_sha256']
        from unittest.mock import patch
        with patch.object(release,'ROOT',copy):
            try: release.check_report(report,bins,lock)
            except ValueError as exc: assert 'Source inputs' in str(exc)
            else: raise AssertionError('stale source report accepted')
        shutil.copyfile(release.ROOT/'scripts/install.py',copy/'scripts/install.py')
        assert release.source_hashes(copy)==report['source_sha256']
        (copy/'src/new.rs').write_text('// new input');assert release.source_hashes(copy)!=report['source_sha256']
        for role in release.ROLES:
            archive=release.package(bins,out,role,hashes,report['source_sha256'])
            assert archive.with_suffix('.zip.sha256').read_text().split()[0]==hashlib.sha256(archive.read_bytes()).hexdigest()
            src=root/role;src.mkdir()
            with zipfile.ZipFile(archive) as z:
                assert z.testzip() is None
                assert not any(n=='.env' or n.endswith('.sqlite3') or n.endswith('identity.json') for n in z.namelist())
                z.extractall(src)
            m,files=install.verify(src);assert m['role']==role
            assert ('bin/llm'+suffix in files)==(role=='cli')
            dst=install.install(src,root/'installed')
            assert install.verify(dst)[0]==m
            try: install.install(src,root/'installed')
            except FileExistsError: pass
            else: raise AssertionError('duplicate install permitted')
            manifest=src/'manifest.json'; original=manifest.read_text(); bad=json.loads(original);bad['target']='wrong-platform';manifest.write_text(json.dumps(bad))
            try: install.verify(src)
            except ValueError: pass
            else: raise AssertionError('wrong platform accepted')
            bad=json.loads(original);bad['files']['../escape']={'size':0,'sha256':''};manifest.write_text(json.dumps(bad))
            try: install.verify(src)
            except ValueError: pass
            else: raise AssertionError('unexpected path accepted')
            manifest.write_text(original)
            binary=next(n for n in files if n.startswith('bin/'));(src/binary).write_bytes(b'tampered')
            try: install.verify(src)
            except ValueError: pass
            else: raise AssertionError('tampering accepted')
        state=root/'state';template=release.ROOT/'.env.example'
        assert init_server.initialize(state,template)
        content=(state/'.env').read_text();assert 'POLICY_MODE=shadow' in content
        token=next(l.split('=',1)[1] for l in content.splitlines() if l.startswith('ADMIN_TOKEN='));assert len(token)>=32
        assert not init_server.initialize(state,template);assert (state/'.env').read_text()==content
        state2=root/'state2';assert init_server.initialize(state2,template);assert (state2/'.env').read_text()!=content
        if sys.platform!='win32': assert (state/'.env').stat().st_mode & 0o777==0o600
    print('PASS: role separation, checksums, installation, tampering, duplicate protection, state initialization')

if __name__=='__main__':main()
