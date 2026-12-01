"""E2E after cargo build --bins: discovery, consent, invocation, denial, plan mode."""
import hashlib, json, os, pathlib, subprocess, sys, tempfile, threading
from http.server import ThreadingHTTPServer
from smoke import Mock, gateway, port, cmd, CLI, GATEWAY, ADMIN

ALIAS='mcp_'+hashlib.sha256(b'fixture\x00echo').hexdigest()[:32]
FIXTURE=pathlib.Path(__file__).resolve().parent/'fixtures'/'mcp_echo.py'
class McpMock(Mock):
    requests=[]
    def do_POST(self):
        if self.headers.get('Authorization')!='Bearer mock-upstream-token': self.send(401,b'{}'); return
        obj=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        self.requests.append(obj)
        if obj['messages'][-1]['role']=='user':
            delta={'tool_calls':[{'index':0,'id':'echo1','function':{'name':ALIAS,'arguments':json.dumps({'text':'test-message'})}}]}; reason='tool_calls'
        else:
            delta={'content':'OK'}; reason='stop'
        self.send(200,('data: '+json.dumps({'choices':[{'delta':delta,'finish_reason':reason}]})+'\n\ndata: [DONE]\n\n').encode(),'text/event-stream')

def main():
    with tempfile.TemporaryDirectory() as d:
        root=pathlib.Path(d); project=root/'project'; project.mkdir()
        config=root/'mcp.json'; config.write_text(json.dumps({'servers':{'fixture':{'command':sys.executable,'args':['-u',str(FIXTURE)]}}}),encoding='utf-8')
        env={k:v for k,v in os.environ.items() if not k.startswith(('GEO_','LM_STUDIO_','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'))}
        env.update(GATEWAY_BIND=f'127.0.0.1:{port()}',LM_STUDIO_TOKEN='mock-upstream-token',DB_PATH=str(root/'gateway.sqlite3'),LLM_CLI_HOME=str(root/'cli'),POLICY_MODE='shadow',TRUST_CLOUDFLARE='false',ADMIN_TOKEN=ADMIN,BLOCKED_COUNTRIES='RU',ALLOWED_COUNTRIES='',MAX_OUTPUT_TOKENS='64',AUTH_RPM='120',CHAT_RPM='120',REQUIRE_REQUEST_PROOF='true',NO_PROXY='localhost,127.0.0.1',LLM_MCP_TEST_SECRET='do-not-inherit')
        def cli(*a,**kw): return subprocess.run([str(CLI),*a],cwd=project,env=env,capture_output=True,text=True,timeout=45,**kw)
        definitions=json.loads(cli('mcp-list','--config',str(config),check=True).stdout)
        assert definitions[0]['function']['name']==ALIAS
        bad=root/'bad.json'; bad.write_text(json.dumps({'servers':{'fixture':{'command':'relative-program'}}}),encoding='utf-8')
        assert cli('mcp-list','--config',str(bad)).returncode!=0
        assert cli('--agent','--read-only','--mcp-config',str(config)).returncode!=0
        mock=ThreadingHTTPServer(('127.0.0.1',0),McpMock); threading.Thread(target=mock.serve_forever,daemon=True).start()
        env['LM_STUDIO_URL']=f'http://127.0.0.1:{mock.server_port}'
        try:
            with gateway(env,root) as base:
                code=cmd(GATEWAY,'enroll','--user','mcp-test',env=env,cwd=root)
                cli('login','--insecure-file-key','--server',base,'--code',code,'--model','mock-model',check=True)
                def run(text):
                    McpMock.requests.clear()
                    cli('--agent','--mcp-config',str(config),input=text,check=True)
                    return McpMock.requests[-1]
                r=run('y\ncall echo\ny\n/exit\n'); assert json.loads(r['messages'][-1]['content'])['content'][0]['text']=='test-message'
                r=run('y\ncall echo\nn\n/exit\n'); assert 'User denied' in r['messages'][-1]['content']
                r=run('y\n/plan\ncall echo\n/exit\n'); assert 'disabled' in r['messages'][-1]['content']; assert all(t['function']['name']!=ALIAS for t in r['tools'])
                r=run('n\ncall echo\n/exit\n'); assert 'unknown MCP tool' in r['messages'][-1]['content']
        finally: mock.shutdown(); mock.server_close()
    print('PASS: MCP discovery, approved call, environment isolation, denial, read-only and startup consent')
if __name__=='__main__': main()
