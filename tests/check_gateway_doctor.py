"""Gateway preflight with local mock upstream. Build debug binaries first."""
import os
import pathlib
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from smoke import GATEWAY

class Models(BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def do_GET(self):
        if self.path!='/v1/models' or self.headers.get('Authorization')!='Bearer test-token':
            self.send_error(401);return
        data=b'{"data":[{"id":"mock-model"}]}'
        self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)

def main():
    with tempfile.TemporaryDirectory() as d:
        parent=pathlib.Path(d);root=parent/"working";root.mkdir();(parent/".env").write_text("GEO_COUNTRY_DB=nonexistent-parent.mmdb\n");server=ThreadingHTTPServer(('127.0.0.1',0),Models);threading.Thread(target=server.serve_forever,daemon=True).start()
        env={k:v for k,v in os.environ.items() if not k.startswith(('GEO_','LM_STUDIO_','GATEWAY_','ALLOWED_','BLOCKED_','POLICY_','VERIFY_','REQUIRE_','ADMIN_','DB_','TRUST_','SESSION_','EVENT_','AUTH_','CHAT_','MAX_'))}
        env.update(LM_STUDIO_URL=f'http://127.0.0.1:{server.server_port}',LM_STUDIO_TOKEN='test-token',DB_PATH=str(root/'never-created.sqlite3'),POLICY_MODE='shadow',TRUST_CLOUDFLARE='false',BLOCKED_COUNTRIES='RU',REQUIRE_REQUEST_PROOF='true',ALLOWED_MODEL='mock-model')
        def check(ok,*args,**changes):
            r=subprocess.run([str(GATEWAY),'doctor',*args],cwd=root,env={**env,**changes},capture_output=True,text=True,timeout=20)
            assert (r.returncode==0)==ok,(r.returncode,r.stdout,r.stderr)
            assert 'test-token' not in r.stdout+r.stderr
            assert not (root/'never-created.sqlite3').exists()
        try:
            check(True);(root/'.env').write_text('GEO_COUNTRY_DB=nonexistent-local.mmdb\n');check(False);(root/'.env').unlink();check(True);check(False,'--public');check(False,ALLOWED_MODEL='missing');check(False,LM_STUDIO_TOKEN='bad')
            check(False,POLICY_MODE='enforce');check(False,GEO_COUNTRY_DB='missing.mmdb');check(False,GATEWAY_BIND='0.0.0.0:8080')
            public={'POLICY_MODE':'enforce','TRUST_CLOUDFLARE':'true'}
            check(True,'--public',**public);check(False,'--public',**public,REQUIRE_REQUEST_PROOF='false');check(False,'--public',**public,BLOCKED_COUNTRIES='')
        finally:server.shutdown();server.server_close()
    print('PASS: doctor upstream and public profile, no database mutation')

if __name__=='__main__':main()
