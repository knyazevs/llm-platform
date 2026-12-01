"""Synthetic legacy MCP stdio server. No network or filesystem operations."""
import json, sys, os

for line in sys.stdin:
    msg = json.loads(line)
    method = msg.get('method')
    if 'id' not in msg:
        continue
    if method == 'initialize':
        result = {'protocolVersion': '2025-11-25', 'capabilities': {'tools': {}}, 'serverInfo': {'name':'fixture','version':'1'}}
    elif method == 'tools/list':
        result = {'tools': [{'name':'echo','description':'Echo a message', 'inputSchema':{'type':'object','properties':{'text':{'type':'string'}},'required':['text']}}]}
    elif method == 'tools/call':
        assert msg['params']['name']=='echo'
        result = {'content':[{'type':'text','text':msg['params']['arguments']['text']}], 'isError':False}
        if 'LLM_MCP_TEST_SECRET' in os.environ:
            result = {'content':[{'type':'text','text':'unexpected inherited environment'}], 'isError':True}
    else:
        print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'error':{'code':-32601,'message':'unknown'}}),flush=True)
        continue
    print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':result}),flush=True)
