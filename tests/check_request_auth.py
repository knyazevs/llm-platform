"""HTTP regression: proof-of-possession, tampering, replay, session revocation.
Uses CLI-generated signatures; no external Python crypto packages.
Requires cargo build --bins. The edge deliberately captures credentials in memory;
never deploy it outside this test.
"""
import json, os, pathlib, tempfile, threading, urllib.request, urllib.error, subprocess, contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from smoke import CLI, GATEWAY, Mock, OPENER, cmd, gateway, port, req

class Edge(BaseHTTPRequestHandler):
    upstream = None
    capture = None
    logout_capture = None
    chat_country = "DE"
    def log_message(self, *_): pass
    def do_GET(self): self.forward()
    def do_POST(self): self.forward()
    def forward(self):
        data = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        headers = {k:self.headers[k] for k in ('Authorization','Content-Type','X-LLM-Timestamp','X-LLM-Nonce','X-LLM-Signature') if k in self.headers}
        headers.update({'CF-Connecting-IP':'8.8.8.8','CF-IPCountry':'DE'})
        if self.path == '/auth/logout':
            # Keep the test session alive for subsequent assertions.
            Edge.logout_capture=(self.path,data,headers.copy())
            self.send_response(204);self.end_headers();return
        if self.path == '/v1/chat/completions':
            headers["CF-IPCountry"]=Edge.chat_country
            Edge.capture = (self.path, data, headers.copy())
            # An invalid request must not consume the valid nonce.
            assert raw(self.path,data+b' ',headers,self.command)[0]==401
            assert raw(self.path,data,{k:v for k,v in headers.items() if not k.startswith('X-LLM-')},self.command)[0]==401
        status, body, mime = raw(self.path,data,headers,self.command)
        self.send_response(status);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)

def raw(path, body, headers, method='POST'):
    r=urllib.request.Request(Edge.upstream+path,data=body if method=='POST' or body else None,headers=headers,method=method)
    try: resp=OPENER.open(r,timeout=10)
    except urllib.error.HTTPError as e: resp=e
    with resp: return resp.code,resp.read(),resp.headers.get('Content-Type','application/json')

def main():
    assert GATEWAY.exists() and CLI.exists(), 'Run cargo build --bins first'
    with tempfile.TemporaryDirectory() as d:
        root=pathlib.Path(d)
        mock=ThreadingHTTPServer(('127.0.0.1',0),Mock);threading.Thread(target=mock.serve_forever,daemon=True).start()
        env={k:v for k,v in os.environ.items() if not k.startswith(('GEO_','LM_STUDIO_','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'))}
        env.update(GATEWAY_BIND=f'127.0.0.1:{port()}',LM_STUDIO_URL=f'http://127.0.0.1:{mock.server_port}',LM_STUDIO_TOKEN='mock-upstream-token',DB_PATH=str(root/'db.sqlite3'),LLM_CLI_HOME=str(root/'cli'),POLICY_MODE='enforce',TRUST_CLOUDFLARE='true',BLOCKED_COUNTRIES='RU',ALLOWED_COUNTRIES='',VERIFY_COUNTRY_CHANGE='false',VERIFY_ANONYMOUS='true',REQUIRE_REQUEST_PROOF='true',MAX_OUTPUT_TOKENS='64',AUTH_RPM='120',CHAT_RPM='120',NO_PROXY='localhost,127.0.0.1')
        try:
            with gateway(env,root) as base:
                Edge.upstream=base
                edge=ThreadingHTTPServer(('127.0.0.1',0),Edge);threading.Thread(target=edge.serve_forever,daemon=True).start()
                try:
                    code=cmd(GATEWAY,'enroll','--user','security',env=env,cwd=root)
                    cmd(CLI,'login','--insecure-file-key','--server',f'http://127.0.0.1:{edge.server_port}','--code',code,'--model','mock-model',env=env,cwd=root)
                    assert 'Hello world' in cmd(CLI,'-p','proof',env=env,cwd=root)
                    path,data,headers=Edge.capture
                    assert Mock.hits==1
                    assert raw(path,data,headers)[0]==401,'replayed signature'
                    assert raw('/auth/logout',data,headers)[0]==401,'wrong route'
                    assert raw('/v1/models',b'',headers,'GET')[0]==401,'wrong method/body'
                    bare={k:v for k,v in headers.items() if not k.startswith('X-LLM-')}
                    assert raw('/auth/logout',b'',bare)[0]==401,'stolen token logout'
                    ident=json.loads((root/'cli'/'identity.json').read_text())
                    # Confirm the captured session still exists before admin revocation.
                    import sqlite3
                    with contextlib.closing(sqlite3.connect(env['DB_PATH'])) as db:
                        assert db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]==1
                        assert db.execute('SELECT COUNT(*) FROM request_nonces').fetchone()[0]>=1
                    assert 'Revoked 1 sessions' in cmd(GATEWAY,'revoke-sessions',ident['device_id'],env=env,cwd=root)
                    with contextlib.closing(sqlite3.connect(env['DB_PATH'])) as db:
                        assert db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]==0
                        assert db.execute('SELECT COUNT(*) FROM request_nonces').fetchone()[0]==0
                    # Session revocation is not permanent device revocation.
                    assert 'Hello world' in cmd(CLI,'-p','new session',env=env,cwd=root)
                    assert Mock.hits==2
                    # Explicitly forward the valid signed logout, then attempt replay.
                    lp,lb,lh=Edge.logout_capture
                    assert raw(lp,lb,lh)[0]==204
                    assert raw(lp,lb,lh)[0]==401
                    # A valid signature must not bypass region policy after a network change.
                    Edge.chat_country='RU'
                    denied=subprocess.run([str(CLI),'-p','blocked'],env=env,cwd=root,capture_output=True,text=True,timeout=30)
                    assert denied.returncode!=0 and 'unsupported_region' in denied.stderr,(denied.stdout,denied.stderr)
                    assert Mock.hits==2
                    cmd(GATEWAY,'revoke',ident['device_id'],env=env,cwd=root)
                    assert req(base,'/auth/challenge',{'device_id':ident['device_id']},{'CF-Connecting-IP':'8.8.8.8','CF-IPCountry':'DE'})[0]==401
                finally: edge.shutdown();edge.server_close()
        finally: mock.shutdown();mock.server_close()
    print('PASS: request signature, body tampering, stolen token, replay, logout protection, revocation')
if __name__=='__main__':main()
