"""Run verification gates and emit JSON with explicit PASS/FAIL/BLOCKED/SKIP.
Default requires a complete local suite. --offline-checks is intentionally not
release approval. All integration tests use temporary directories/mock services.
"""
import argparse
import datetime as dt
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import release

ROOT=pathlib.Path(__file__).resolve().parents[1]
PYTHON=sys.executable
OFFLINE=[(name,[PYTHON,'tests/'+name+'.py'],60) for name in (
    'check_storage','check_request_storage','check_access_storage','check_analytics','check_history','check_release','check_system_fixture')]+[
    ('check_dashboard',['node','tests/check_dashboard.cjs'],60)]
HTTP=[(name,[PYTHON,'tests/'+name+'.py'],180) for name in (
    'check_diagnostics','smoke','check_request_auth','check_access','check_gateway_doctor','check_cli_agent','check_mcp','check_system')]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--offline-checks',action='store_true',help='Run only supplementary checks; do not approve a release')
    p.add_argument('--release',action='store_true',help='Test actual release binaries with Cargo.lock required')
    p.add_argument('--report',type=pathlib.Path,default=ROOT/'verification.json')
    a=p.parse_args()
    if a.release and a.offline_checks: p.error('--release and --offline-checks are mutually exclusive')
    results=[]
    profile='release' if a.release else 'debug'
    binary_dir=ROOT/'target'/profile
    lock=ROOT/'Cargo.lock'
    lock_before=release.digest(lock.read_bytes()) if lock.is_file() else None
    binaries_before=None
    sources_before=release.source_hashes()
    build=[('rust_tests',['cargo','test','--all-targets']+(['--locked','--release'] if a.release else []),1800),('release_build' if a.release else 'debug_build',['cargo','build','--bins']+(['--locked','--release'] if a.release else []),1800)]
    suffix='.exe' if os.name=='nt' else ''
    http=[('risk_lab',[str(binary_dir/('llm-risk-lab'+suffix)),'--check'],120)]+HTTP
    env=os.environ.copy();env['PYTHONUTF8']='1';env['RUST_LOG']='warn'
    # Python assertions are used by test scripts; ensure they are not optimized away.
    env.pop('PYTHONOPTIMIZE',None)
    env['CARGO_TARGET_DIR']=str(ROOT/'target')
    env['LLM_TEST_BIN_DIR']=str(binary_dir)
    # Ignore deployed settings; tests must use their own temporary configuration.
    for key in list(env):
        if key.startswith(('GEO_','LM_STUDIO_','UPSTREAM_','GATEWAY_','ALLOWED_','BLOCKED_','POLICY_','VERIFY_','REQUIRE_','ADMIN_','DB_','TRUST_','SESSION_','EVENT_','AUTH_','CHAT_','MAX_','LLM_CLI_')):
            env.pop(key)
    build_env=env.copy() # Cargo may require the user's configured network proxy.
    for key in ('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'):
        env.pop(key,None)
    env['NO_PROXY']='localhost,127.0.0.1,::1'
    def record(name,status,detail='',elapsed=0):
        results.append({'name':name,'status':status,'seconds':round(elapsed,3),'detail':detail})
        print(f'{status:7} {name} {detail}',flush=True)
        return status=='PASS'
    def execute(entry):
        name,command,timeout=entry
        if shutil.which(command[0]) is None:return record(name,'BLOCKED',f'{command[0]} not found')
        print(f'RUN     {name}',flush=True);start=time.monotonic()
        try:
            proc=subprocess.run(command,cwd=ROOT,env=build_env if command[0]=='cargo' else env,timeout=timeout)
            return record(name,'PASS' if proc.returncode==0 else 'FAIL',f'exit {proc.returncode}',time.monotonic()-start)
        except subprocess.TimeoutExpired:return record(name,'FAIL',f'timeout {timeout}s',time.monotonic()-start)
        except OSError as e:return record(name,'BLOCKED',str(e),time.monotonic()-start)
    for entry in OFFLINE: execute(entry)
    if a.offline_checks:
        for name,_,_ in build+http:record(name,'SKIP','offline-checks selected')
    elif shutil.which('cargo') is None:
        for name,_,_ in build+http:record(name,'BLOCKED','Cargo not found')
    elif a.release and lock_before is None:
        for name,_,_ in build+http:record(name,'BLOCKED','Cargo.lock missing; run cargo generate-lockfile first')
    else:
        execute(build[0]);built=execute(build[1])
        if built and a.release:
            try: binaries_before=release.binary_hashes(binary_dir)
            except OSError as e: record('release_binary_identity','FAIL',str(e));built=False
        for entry in http:
            if built:execute(entry)
            else:record(entry[0],'BLOCKED','build did not pass')
    hashes=None
    if a.release and binaries_before is not None:
        try:
            hashes=release.binary_hashes(binary_dir)
            unchanged=hashes==binaries_before and lock.is_file() and release.digest(lock.read_bytes())==lock_before and release.source_hashes()==sources_before
            record('release_binary_identity','PASS' if unchanged else 'FAIL','binary, lock and source hashes unchanged' if unchanged else 'binary, lock or source changed during verification')
        except (OSError,ValueError) as e:record('release_binary_identity','FAIL',str(e))
    elif a.release and not any(x['name']=='release_binary_identity' for x in results):
        record('release_binary_identity','BLOCKED','release build unavailable')
    passed=all(x['status']=='PASS' for x in results)
    selected_ok=all(x['status']=='PASS' or (a.offline_checks and x['status']=='SKIP') for x in results)
    report={'schema_version':3,'source_sha256':sources_before,'version':release.VERSION,'target':release.target(),'binary_sha256':hashes,'cargo_lock_sha256':lock_before,'created_at_utc':dt.datetime.now(dt.timezone.utc).isoformat(),'profile':'supplementary' if a.offline_checks else 'release' if a.release else 'full_local', 'full_local_suite_passed':passed,'production_release_verified':False,'limitations':['Mock model and synthetic edge only; no real LM Studio or Cloudflare validation.','Native credential stores are not exercised by synthetic CLI login.','No independent security audit or production load benchmark.'],'results':results}
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(f'Report: {a.report}',flush=True)
    return 0 if selected_ok else 1

if __name__=='__main__':raise SystemExit(main())
