"""Local full-stack regression using built Rust binaries and an inert mock model.
No external network or real location claims. Two distinct registered test devices.
"""
import concurrent.futures
import contextlib
import json
import os
import pathlib
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from smoke import CLI, GATEWAY, Mock, OPENER, cmd, gateway, port


class Model(Mock):
    mode = 'ok'
    calls = 0
    lock = threading.Lock()
    entered = threading.Event()
    release = threading.Event()

    def do_POST(self):
        if self.path != '/v1/chat/completions' or self.headers.get('Authorization') != 'Bearer mock-upstream-token':
            self.send(401, b'{}'); return
        payload = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert payload['model'] == 'mock-model' and 0 < payload['max_tokens'] <= 64
        with Model.lock:
            Model.calls += 1
            mode = Model.mode
        if mode == 'busy':
            Model.entered.set()
            if not Model.release.wait(15):
                self.send(503, b'{}'); return
        if mode == 'disconnect':
            self.close_connection=True; return
        if mode == 'error':
            self.send(503, b'{"error":"fixture only"}'); return
        if mode == 'truncated':
            self.send(200, b'data: {"choices":[{"delta":{"content":"Partial"}}]}\n\n', 'text/event-stream'); return
        self.send(200, b'data: {"choices":[{"delta":{"content":"Hello world"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n', 'text/event-stream')


class Edge(BaseHTTPRequestHandler):
    upstream = None
    country = 'DE'
    chat_country = None
    last_chat = None
    lock = threading.Lock()

    def log_message(self, *_): pass
    def do_GET(self): self.forward()
    def do_POST(self): self.forward()

    def forward(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        h = {k:self.headers[k] for k in ('Content-Type','Authorization','X-LLM-Timestamp','X-LLM-Nonce','X-LLM-Signature') if k in self.headers}
        country = Edge.chat_country if self.path == '/v1/chat/completions' and Edge.chat_country else Edge.country
        h.update({'CF-Connecting-IP':'203.0.113.42','CF-IPCountry':country})
        r = urllib.request.Request(Edge.upstream+self.path, data=body if self.command=='POST' else None, headers=h, method=self.command)
        try: response = OPENER.open(r, timeout=20)
        except urllib.error.HTTPError as error: response = error
        with response:
            status, data = response.code, response.read()
            mime = response.headers.get('Content-Type','application/json')
        if self.path == '/v1/chat/completions':
            with Edge.lock: Edge.last_chat = (status, data)
        self.send_response(status); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)


@contextlib.contextmanager
def server(handler):
    srv = ThreadingHTTPServer(('127.0.0.1',0),handler)
    thread=threading.Thread(target=srv.serve_forever,daemon=True);thread.start()
    try: yield srv
    finally: srv.shutdown();srv.server_close();thread.join(timeout=3)


def main():
    assert GATEWAY.exists() and CLI.exists(), 'Run cargo build --bins first'
    with tempfile.TemporaryDirectory() as d, server(Model) as mock, server(Edge) as edge:
        root=pathlib.Path(d)
        # Do not inherit deployment settings from the user's machine.
        prefixes=('GEO_','LM_STUDIO_','GATEWAY_','ALLOWED_','BLOCKED_','POLICY_','VERIFY_','REQUIRE_','ADMIN_','DB_','TRUST_','SESSION_','EVENT_','AUTH_','CHAT_','MAX_','LLM_CLI_','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy')
        env={k:v for k,v in os.environ.items() if not k.startswith(prefixes)}
        env.update(GATEWAY_BIND=f'127.0.0.1:{port()}', LM_STUDIO_URL=f'http://127.0.0.1:{mock.server_port}', LM_STUDIO_TOKEN='mock-upstream-token', DB_PATH=str(root/'db.sqlite3'), POLICY_MODE='enforce', TRUST_CLOUDFLARE='true', BLOCKED_COUNTRIES='RU', ALLOWED_COUNTRIES='', VERIFY_COUNTRY_CHANGE='true', VERIFY_ANONYMOUS='true', REQUIRE_REQUEST_PROOF='true', AUTH_RPM='120', CHAT_RPM='120', MAX_CONCURRENT='1', MAX_OUTPUT_TOKENS='64', ALLOWED_MODEL='mock-model', NO_PROXY='localhost,127.0.0.1')
        with gateway(env,root) as base:
            Edge.upstream=base
            edge_url=f'http://127.0.0.1:{edge.server_port}'
            a=dict(env,LLM_CLI_HOME=str(root/'a'));b=dict(env,LLM_CLI_HOME=str(root/'b'))
            for i, client in enumerate((a,b)):
                code=cmd(GATEWAY,'enroll','--user',f'fixture-{i}',env=env,cwd=root)
                cmd(CLI,'login','--insecure-file-key','--server',edge_url,'--code',code,'--model','mock-model',env=client,cwd=root)
            def run(client, *args):
                return subprocess.run([str(CLI),*args],env=client,cwd=root,text=True,capture_output=True,timeout=35)
            def chat(client=a):return run(client,'-p','synthetic request')
            def report(client=a):return json.loads(cmd(CLI,'access','--json',env=client,cwd=root))
            def assert_closed():
                with contextlib.closing(sqlite3.connect(env['DB_PATH'])) as db:
                    assert db.execute('SELECT count(*) FROM sessions').fetchone()[0]==0, 'CLI leaked a live session'
            def failure(result, code):
                assert result.returncode!=0 and code in result.stderr,(result.returncode,result.stdout,result.stderr)
            assert report()['access_status']=='allow'
            first=chat();assert first.returncode==0 and 'Hello world' in first.stdout
            assert_closed()
            # Report and actual chat must agree. Change the observed country after
            # session issuance to ensure that the active-session check is exercised.
            for country,decision,error in [('RU','deny','unsupported_region'),('XX','verify','region_verification_required'),('FR','verify','region_verification_required')]:
                before=Model.calls
                Edge.country=country
                explained=report()
                assert explained['effective_regional_decision']==decision
                Edge.country='DE';Edge.chat_country=country
                try:
                    failure(chat(),error)
                    status,body=Edge.last_chat
                    assert status==403 and json.loads(body)['error']['code']==error
                    assert Model.calls==before
                    assert_closed()
                finally:Edge.chat_country=None
            # Model-side failure and incomplete stream must not be reported as success.
            Model.mode='error';failure(chat(),'upstream_error');assert_closed()
            Model.mode='disconnect';failure(chat(),'upstream_unavailable');assert_closed()
            Model.mode='truncated';failure(chat(),'stream interrupted');assert_closed()
            Model.mode='ok';recovered=chat();assert recovered.returncode==0 and 'Hello world' in recovered.stdout;assert_closed()
            # An interrupted turn must not overwrite previously committed local history.
            assert run(a,'--session','system-fixture','-p','first').returncode==0
            history=root/'a'/'conversations.sqlite3'
            def saved_history():
                with contextlib.closing(sqlite3.connect(history)) as db:
                    return db.execute('SELECT messages FROM conversations').fetchone()[0]
            original=saved_history()
            Model.mode='truncated'
            failure(run(a,'--resume','system-fixture','-p','incomplete'),'stream interrupted')
            assert saved_history()==original
            assert_closed()
            Model.mode='ok'
            assert run(a,'--resume','system-fixture','-p','second').returncode==0
            assert [x['content'] for x in json.loads(saved_history()) if x['role']=='user']==['first','second']
            assert_closed()
            # Hold one request at upstream; a second distinct device must get 429.
            Model.mode='busy';Model.entered.clear();Model.release.clear()
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                pending=pool.submit(chat,a)
                try:
                    assert Model.entered.wait(10),'first request never reached upstream'
                    before=Model.calls
                    failure(chat(b),'busy')
                    assert Model.calls==before,'over-limit request reached upstream'
                    assert report(b)['access_status']=='allow','region report must remain independent of inference load'
                finally:Model.release.set()
                first=pending.result(timeout=25);assert first.returncode==0 and 'Hello world' in first.stdout
            Model.mode='ok';assert_closed()
            # A small sequential end-to-end sample (CLI startup, auth, local HTTP,
            # mock inference, logout). Not an actual LM Studio benchmark.
            samples=[]
            for _ in range(5):
                start=time.perf_counter();result=chat();samples.append(round((time.perf_counter()-start)*1000,2))
                assert result.returncode==0 and 'Hello world' in result.stdout
            assert_closed()
        # Fresh limiter state with the same registered devices, 1 request per user/minute.
        with gateway(dict(env,CHAT_RPM='1'),root) as base:
            Edge.upstream=base
            first=chat();assert first.returncode==0
            before=Model.calls
            failure(chat(),'rate_limit');assert Model.calls==before
            assert report()['access_status']=='allow'
            assert_closed()
        # Shadow reports distinguish a calculated denial from an effective allow.
        with gateway(dict(env,POLICY_MODE='shadow'),root) as base:
            Edge.upstream=base;Edge.country='RU'
            view=report()
            assert view['calculated_decision']=='deny' and view['effective_regional_decision']=='allow'
            assert view['access_status']=='allow' and view['risk_score']==100
            before=Model.calls
            result=chat();assert result.returncode==0 and Model.calls==before+1
            assert_closed()
        print('PASS: report vs actual active-session denial, shadow mode, upstream errors/disconnect, truncated stream, history rollback, session cleanup, concurrency cap, rate limit and recovery')
        print(json.dumps({'synthetic_only':True,'cli_roundtrip_ms':samples,'max_ms':max(samples)}))


if __name__=='__main__': main()
