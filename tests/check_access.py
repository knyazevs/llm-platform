"""Signed user-facing report, including denial without a model session. Build first."""
import json, os, pathlib, tempfile, threading, urllib.request, urllib.error, subprocess, sqlite3, contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from smoke import CLI, GATEWAY, Mock, OPENER, cmd, gateway, port, req
class Edge(BaseHTTPRequestHandler):
    upstream=None; country='DE'; capture=None
    def log_message(self,*_): pass
    def do_POST(self):
        body=self.rfile.read(int(self.headers.get('Content-Length','0')))
        h={k:self.headers[k] for k in ('Content-Type','X-LLM-Timestamp','X-LLM-Nonce','X-LLM-Signature') if k in self.headers}
        h.update({'CF-Connecting-IP':'8.8.8.8','CF-IPCountry':Edge.country})
        if self.path=='/auth/access': Edge.capture=(body,h.copy())
        status,data,headers=raw(self.path,body,h)
        self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
def raw(path,body,h):
    r=urllib.request.Request(Edge.upstream+path,data=body,headers=h,method='POST')
    try: resp=OPENER.open(r,timeout=10)
    except urllib.error.HTTPError as e: resp=e
    with resp: return resp.code,resp.read(),resp.headers

def main():
    with tempfile.TemporaryDirectory() as d:
        root=pathlib.Path(d);env={k:v for k,v in os.environ.items() if not k.startswith(('GEO_','LM_STUDIO_','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'))}
        env.update(GATEWAY_BIND=f'127.0.0.1:{port()}',LM_STUDIO_URL='http://127.0.0.1:1',DB_PATH=str(root/'db.sqlite3'),LLM_CLI_HOME=str(root/'cli'),POLICY_MODE='enforce',TRUST_CLOUDFLARE='true',BLOCKED_COUNTRIES='RU',ALLOWED_COUNTRIES='',VERIFY_COUNTRY_CHANGE='true',VERIFY_ANONYMOUS='true',REQUIRE_REQUEST_PROOF='true',AUTH_RPM='120',CHAT_RPM='120',NO_PROXY='localhost,127.0.0.1')
        with gateway(env,root) as base:
            Edge.upstream=base;edge=ThreadingHTTPServer(('127.0.0.1',0),Edge);threading.Thread(target=edge.serve_forever,daemon=True).start()
            try:
                code=cmd(GATEWAY,'enroll','--user','tester',env=env,cwd=root)
                cmd(CLI,'login','--insecure-file-key','--server',f'http://127.0.0.1:{edge.server_port}','--code',code,'--model','mock-model',env=env,cwd=root)
                def inspect(): return json.loads(cmd(CLI,'access','--json',env=env,cwd=root))
                ident=json.loads((root/'cli'/'identity.json').read_text());d_id=ident['device_id']
                report=inspect();assert report['access_status']=='allow' and report['risk_score']==0
                factors={f['factor']:f for f in report['factors']};assert factors['anonymous_network']['value'] is None and not factors['client_report_shared']['value']
                body,h=Edge.capture
                assert raw('/auth/access',body,h)[0]==401
                assert raw('/auth/access',body+b' ',h)[0]==401
                assert raw('/auth/access',body,{k:v for k,v in h.items() if not k.startswith('X-LLM-')})[0]==401
                assert raw('/auth/session',body,h)[0] in (400,422)
                Edge.country='RU'; report=inspect();assert report['access_status']=='deny' and report['risk_score']==100 and 'region_restricted' in report['reasons']
                assert req(base,'/auth/challenge',{'device_id':d_id},{'CF-Connecting-IP':'8.8.8.8','CF-IPCountry':'RU'})[0]==403
                Edge.country='XX';assert inspect()['access_status']=='verify'
                cmd(GATEWAY,'revoke',d_id,env=env,cwd=root);Edge.country='DE';assert inspect()['access_status']=='device_revoked'
                with contextlib.closing(sqlite3.connect(env['DB_PATH'])) as db: assert db.execute('SELECT count(*) FROM sessions').fetchone()[0]==0
            finally: edge.shutdown();edge.server_close()
    print('PASS: signed own access report, no session, denial, unknown country, revoked device, replay and tampering')
if __name__=='__main__':main()
