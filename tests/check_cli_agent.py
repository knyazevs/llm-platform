"""Real CLI + gateway with a local synthetic OpenAI model; requires cargo build --bins."""
import contextlib, json, os, pathlib, subprocess, tempfile, threading, sqlite3
from http.server import ThreadingHTTPServer
from smoke import Mock, gateway, port, cmd, CLI, GATEWAY, ADMIN

class AgentMock(Mock):
    requests = []
    def do_POST(self):
        if self.headers.get('Authorization') != 'Bearer mock-upstream-token': self.send(401,b'{}'); return
        obj = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        AgentMock.requests.append(obj)
        last = obj['messages'][-1]
        if last['role']=='user' and last['content']=='try-write':
            delta = {'tool_calls':[{'index':0,'id':'test1','function':{'name':'write_file','arguments':json.dumps({'path':'should-not-exist.txt','content':'no'})}}]}
            reason = 'tool_calls'
        else:
            delta = {'content':'OK'}; reason = 'stop'
        data = 'data: '+json.dumps({'choices':[{'delta':delta,'finish_reason':reason}]})+'\n\ndata: [DONE]\n\n'
        self.send(200,data.encode(),'text/event-stream')

def main():
    with tempfile.TemporaryDirectory() as d:
        root=pathlib.Path(d); project=root/'project'; project.mkdir()
        mock=ThreadingHTTPServer(('127.0.0.1',0),AgentMock)
        threading.Thread(target=mock.serve_forever,daemon=True).start()
        env={k:v for k,v in os.environ.items() if not k.startswith(('GEO_','LM_STUDIO_','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'))}
        env.update(GATEWAY_BIND=f'127.0.0.1:{port()}', LM_STUDIO_URL=f'http://127.0.0.1:{mock.server_port}', LM_STUDIO_TOKEN='mock-upstream-token',DB_PATH=str(root/'gateway.sqlite3'),LLM_CLI_HOME=str(root/'cli'),POLICY_MODE='shadow',TRUST_CLOUDFLARE='false',ADMIN_TOKEN=ADMIN,BLOCKED_COUNTRIES='RU',ALLOWED_COUNTRIES='',MAX_OUTPUT_TOKENS='64',AUTH_RPM='120',CHAT_RPM='120',REQUIRE_REQUEST_PROOF='true',NO_PROXY='localhost,127.0.0.1')
        def cli(*args, **kw):
            return subprocess.run([str(CLI),*args],cwd=project,env=env,capture_output=True,text=True,timeout=30,**kw)
        try:
            with gateway(env,root) as base:
                code=cmd(GATEWAY,'enroll','--user','agent-test',env=env,cwd=root)
                cli('login','--insecure-file-key','--server',base,'--code',code,'--model','mock-model',check=True)
                db_path=root/'cli'/'conversations.sqlite3'
                cli('-p','ephemeral',check=True); assert not db_path.exists()
                cli('--session','demo','-p','first',check=True)
                cli('--resume','demo','-p','second',check=True)
                assert [m['content'] for m in AgentMock.requests[-1]['messages'] if m['role']=='user']==['first','second']
                assert json.loads(cli('sessions',check=True).stdout)[0]['id']=='demo'
                other=root/'other'; other.mkdir()
                assert cli('--resume','demo','--workspace',str(other),'-p','not sent').returncode!=0
                cli('--resume','demo','--agent','--read-only',input='/agent\ntry-write\n/exit\n',check=True)
                assert not (project/'should-not-exist.txt').exists()
                assert any(m['role']=='tool' and 'tool not allowed' in m['content'] for m in AgentMock.requests[-1]['messages'])
                assert all(t['function']['name']!='write_file' for t in AgentMock.requests[-1]['tools'])
                cli('--resume','demo',input='/clear\n/exit\n',check=True)
                with contextlib.closing(sqlite3.connect(db_path)) as db:
                    assert len(json.loads(db.execute('SELECT messages FROM conversations').fetchone()[0]))==1
                cli('delete-session','demo',check=True)
                assert json.loads(cli('sessions',check=True).stdout)==[]
            print('PASS: ephemeral default, persistent resume, scope guard, read-only enforcement, clear/delete')
        finally: mock.shutdown(); mock.server_close()
if __name__=='__main__': main()
