"""End-to-end HTTP test with a fake LM Studio. Requires cargo build --bins first.
No paid services, API keys or third-party Python dependencies.
"""
import contextlib, json, os, pathlib, socket, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[1]
SUFFIX = '.exe' if os.name == 'nt' else ''
GATEWAY = pathlib.Path(os.environ.get('LLM_TEST_BIN_DIR',ROOT / 'target' / 'debug')) / ('llm-gateway' + SUFFIX)
CLI = pathlib.Path(os.environ.get('LLM_TEST_BIN_DIR',ROOT / 'target' / 'debug')) / ('llm' + SUFFIX)
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
ADMIN = 'smoke-only-admin-token-not-for-production-12345'

class Mock(BaseHTTPRequestHandler):
    hits = 0
    def log_message(self, *_): pass
    def send(self, code, data, mime='application/json'):
        self.send_response(code); self.send_header('Content-Type', mime); self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if self.headers.get('Authorization') != 'Bearer mock-upstream-token': self.send(401, b'{}'); return
        if self.path == '/v1/models': self.send(200, b'{"data":[{"id":"mock-model"}]}')
        else: self.send(404,b'{}')
    def do_POST(self):
        if self.headers.get('Authorization') != 'Bearer mock-upstream-token': self.send(401,b'{}'); return
        if self.path != '/v1/chat/completions': self.send(404,b'{}'); return
        obj=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if obj.get('model')!='mock-model' or obj.get('max_tokens', 9999)>64: self.send(400,b'{}'); return
        Mock.hits+=1
        if obj.get('stream'):
            chunks=[{'choices':[{'delta':{'content':'Hello '}}]}, {'choices':[{'delta':{'content':'world'},'finish_reason':'stop'}]}]
            data=''.join('data: '+json.dumps(c)+'\n\n' for c in chunks)+'data: [DONE]\n\n'
            self.send(200,data.encode(),'text/event-stream')
        else: self.send(200,b'{"choices":[{"message":{"role":"assistant","content":"Hello world"}}]}')

class EdgeFixture(BaseHTTPRequestHandler):
    """Synthetic trusted edge for local tests only. Captures a live session for replay tests."""
    token = None
    proof = None
    upstream = None
    def log_message(self, *_): pass
    def do_GET(self): self.forward()
    def do_POST(self): self.forward()
    def forward(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', '0'))) if self.command == 'POST' else None
        h = {'CF-Connecting-IP':'8.8.8.8','CF-IPCountry':'DE'}
        for key in ('Authorization','Content-Type','X-LLM-Timestamp','X-LLM-Nonce','X-LLM-Signature'):
            if self.headers.get(key): h[key]=self.headers[key]
        # Keep the token live for the explicit logout test below. Never use this fixture in deployment.
        if self.path == '/auth/logout':
            self.send_response(204); self.end_headers(); return
        request=urllib.request.Request(self.upstream+self.path,data=body,headers=h,method=self.command)
        try:
            response=OPENER.open(request,timeout=10)
        except urllib.error.HTTPError as e: response=e
        with response:
            data=response.read(); status=response.code; mime=response.headers.get('Content-Type','application/json')
        if self.path=='/auth/session' and status==200:
            EdgeFixture.proof=json.loads(body); EdgeFixture.token=json.loads(data)['token']
        self.send_response(status); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)

def port():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
def req(base,path,body=None,headers=None):
    h=dict(headers or {}); data=None
    if body is not None: h['Content-Type']='application/json';data=json.dumps(body).encode()
    r=urllib.request.Request(base+path,data=data,headers=h)
    try:
        with OPENER.open(r,timeout=8) as f: return f.status, json.loads(f.read() or b'null')
    except urllib.error.HTTPError as e:
        raw=e.read();
        try: obj=json.loads(raw or b'null')
        except ValueError: obj=raw.decode(errors='replace')
        return e.code,obj

def cmd(binary,*args,env,cwd):
    return subprocess.run([str(binary),*args],env=env,cwd=cwd,check=True,capture_output=True,text=True,timeout=30).stdout.strip()
@contextlib.contextmanager
def gateway(env, directory):
    p=subprocess.Popen([str(GATEWAY),'serve'],env=env,cwd=directory,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    url='http://'+env['GATEWAY_BIND']
    try:
        for _ in range(100):
            if p.poll() is not None: raise RuntimeError('Gateway quit: '+p.stdout.read())
            try:
                if req(url,'/health')[0]==200:break
            except (OSError,urllib.error.URLError):pass
            time.sleep(.1)
        else: raise RuntimeError('gateway did not become ready')
        yield url
    finally:
        p.terminate()
        try: p.communicate(timeout=5)
        except subprocess.TimeoutExpired: p.kill();p.communicate()

def main():
    assert GATEWAY.exists() and CLI.exists(), 'Run cargo build --bins first'
    with tempfile.TemporaryDirectory() as d:
        directory=pathlib.Path(d); mock=ThreadingHTTPServer(('127.0.0.1',0),Mock);threading.Thread(target=mock.serve_forever,daemon=True).start()
        env={k:v for k,v in os.environ.items() if not k.startswith(('GEO_','LM_STUDIO_','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'))}
        env.update(GATEWAY_BIND=f'127.0.0.1:{port()}',LM_STUDIO_URL=f'http://127.0.0.1:{mock.server_port}',LM_STUDIO_TOKEN='mock-upstream-token',DB_PATH=str(directory/'db.sqlite3'),LLM_CLI_HOME=str(directory/'client'),POLICY_MODE='shadow',TRUST_CLOUDFLARE='false',ADMIN_TOKEN=ADMIN,BLOCKED_COUNTRIES='RU',ALLOWED_COUNTRIES='',MAX_OUTPUT_TOKENS='64',VERIFY_COUNTRY_CHANGE='false',VERIFY_ANONYMOUS='true',AUTH_RPM='120',CHAT_RPM='120',REQUIRE_REQUEST_PROOF='true',NO_PROXY='localhost,127.0.0.1')
        try:
            with gateway(env,directory) as base:
                assert req(base,'/v1/models')[0]==401
                assert req(base,'/admin/events')[0]==401
                assert req(base,'/admin/analytics')[0]==401
                assert req(base,'/admin/analytics?days=31',headers={'Authorization':'Bearer '+ADMIN})[0]==400
                code=cmd(GATEWAY,'enroll','--user','smoke',env=env,cwd=directory)
                out=cmd(CLI,'login','--insecure-file-key','--server',base,'--code',code,'--model','mock-model',env=env,cwd=directory)
                assert 'Device registered:' in out
                assert 'Hello world' in cmd(CLI,'-p','hello',env=env,cwd=directory)
                assert Mock.hits==1
                identity=json.loads((directory/'client'/'identity.json').read_text())
                # Spoofed edge country must be ignored when trust is off.
                assert req(base,'/auth/challenge',{'device_id':identity['device_id']},{'CF-Connecting-IP':'8.8.8.8','CF-IPCountry':'RU'})[0]==200
                events=req(base,'/admin/events',headers={'Authorization':'Bearer '+ADMIN})[1]['events']
                assert events[0]['country'] is None and events[0]['effective']=='allow'
                assert any(e['stage']=='chat' for e in events)
                # Valid code can't be reused; use the existing public key indirectly via another CLI directory.
                e2=dict(env,LLM_CLI_HOME=str(directory/'client2'))
                r=subprocess.run([str(CLI),'login','--insecure-file-key','--server',base,'--code',code],env=e2,cwd=directory,capture_output=True,text=True,timeout=30)
                assert r.returncode!=0
            # Test only: emulate a trusted local tunnel by setting synthetic headers from localhost.
            env.update(POLICY_MODE='enforce',TRUST_CLOUDFLARE='true',VERIFY_COUNTRY_CHANGE='true',REQUIRE_REQUEST_PROOF='false')
            with gateway(env,directory) as base:
                body={'device_id':identity['device_id']}
                assert req(base,'/auth/challenge',body)[0]==400
                assert req(base,'/auth/challenge',body,{'CF-Connecting-IP':'8.8.8.8','CF-IPCountry':'RU'})[0]==403
                assert req(base,'/auth/challenge',body,{'CF-Connecting-IP':'8.8.8.8','CF-IPCountry':'DE'})[0]==200
                assert req(base,'/auth/challenge',body,{'CF-Connecting-IP':'8.8.8.8','CF-IPCountry':'XX'})[0]==403
                events=req(base,'/admin/events',headers={'Authorization':'Bearer '+ADMIN})[1]['events']
                assert any(e['country']=='RU' and e['effective']=='deny' for e in events)
                assert any(e['country']=='DE' and e['effective']=='allow' for e in events)
                status, stats = req(base,'/admin/analytics?days=7',headers={'Authorization':'Bearer '+ADMIN})
                assert status==200 and stats['total']>=len(events)
                assert stats['replay']['sampled']==stats['replay']['eligible']==stats['total']
                assert sum(b['count'] for b in stats['buckets'])==stats['total']
                modes={m['mode']:m for m in stats['replay']['modes']}
                assert modes['shadow']['effective']['deny']==0 and modes['shadow']['effective']['verify']==0
                assert modes['enforce']['effective']['deny']>=1
                assert all(sum(m['effective'].values())==stats['replay']['sampled'] for m in modes.values())
                assert 'device' not in json.dumps(stats) and 'network' not in stats
                assert Mock.hits==1
                # Obtain a real signed session via CLI through the test-only edge fixture.
                EdgeFixture.upstream=base
                edge=ThreadingHTTPServer(('127.0.0.1',0),EdgeFixture)
                threading.Thread(target=edge.serve_forever,daemon=True).start()
                try:
                    fixture_home=directory/'edge-client'; fixture_home.mkdir()
                    (fixture_home/'identity.json').write_text(json.dumps(dict(identity,server=f'http://127.0.0.1:{edge.server_port}')))
                    assert 'Hello world' in cmd(CLI,'-p','test active session',env=dict(env,LLM_CLI_HOME=str(fixture_home)),cwd=directory)
                    assert EdgeFixture.token and EdgeFixture.proof and Mock.hits==2
                    headers={'Authorization':'Bearer '+EdgeFixture.token,'CF-Connecting-IP':'8.8.8.8','CF-IPCountry':'DE'}
                    assert req(base,'/auth/session',EdgeFixture.proof,headers)[0]==401, 'challenge replay must fail'
                    assert req(base,'/v1/models',headers=headers)[0]==200
                    chat={'model':'mock-model','messages':[{'role':'user','content':'blocked'}],'stream':False}
                    for country, error in [('RU','unsupported_region'),('XX','region_verification_required'),('FR','region_verification_required')]:
                        status,body=req(base,'/v1/chat/completions',chat,dict(headers,**{'CF-IPCountry':country}))
                        assert status==403 and body['error']['code']==error,(country,status,body)
                    assert Mock.hits==2,'denied requests must not reach inference'
                    assert req(base,'/admin/reviews')[0]==401
                    review=cmd(GATEWAY,'approve',identity['device_id'],'--country','FR','--asn','12345','--reason','Synthetic test',env=env,cwd=directory)
                    review_id=review.split()[-1]
                    reviews=req(base,'/admin/reviews',headers={'Authorization':'Bearer '+ADMIN})[1]['reviews']
                    assert any(str(r['id'])==review_id and r['country']=='FR' for r in reviews)
                    # This fixture has no ASN DB; an approval cannot match an unknown ASN.
                    assert req(base,'/v1/chat/completions',chat,dict(headers,**{'CF-IPCountry':'FR'}))[0]==403
                    bad=subprocess.run([str(GATEWAY),'approve',identity['device_id'],'--country','RU','--asn','12345','--reason','must fail'],env=env,cwd=directory,capture_output=True,text=True,timeout=10)
                    assert bad.returncode!=0
                    cmd(GATEWAY,'revoke-review',review_id,env=env,cwd=directory)
                    assert req(base,'/auth/logout',{},headers)[0]==204
                    assert req(base,'/v1/models',headers=headers)[0]==401
                finally: edge.shutdown();edge.server_close()
            cmd(GATEWAY,'revoke',identity['device_id'],env=env,cwd=directory)
            env.update(POLICY_MODE='shadow',TRUST_CLOUDFLARE='false',REQUIRE_REQUEST_PROOF='true')
            with gateway(env,directory) as base:
                assert req(base,'/auth/challenge',{'device_id':identity['device_id']})[0]==401
            print('PASS: enrollment, signed session, stream proxy, spoofed header, geo policies, audit, active-session region changes, challenge replay, review scope, logout, revocation')
        finally: mock.shutdown();mock.server_close()
if __name__=='__main__': main()
