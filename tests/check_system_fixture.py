"""Check only the local Python mock/edge fixture, not the Rust gateway/client."""
import concurrent.futures
import json
import urllib.error
import urllib.request
from check_system import Model, Edge, server, OPENER


def main():
    with server(Model) as model, server(Edge) as edge:
        Edge.upstream=f'http://127.0.0.1:{model.server_port}'
        base=f'http://127.0.0.1:{edge.server_port}'
        def request(url=base):
            body=json.dumps({'model':'mock-model','max_tokens':64,'stream':True}).encode()
            req=urllib.request.Request(url+'/v1/chat/completions',data=body,headers={'Authorization':'Bearer mock-upstream-token','Content-Type':'application/json'})
            try:r=OPENER.open(req,timeout=10)
            except urllib.error.HTTPError as e:r=e
            with r:return r.code,r.read(),r.headers.get('Content-Type')
        Model.mode='ok';status,data,mime=request()
        assert status==200 and b'[DONE]' in data and mime=='text/event-stream'
        Model.mode='error';assert request()[0]==503
        Model.mode='truncated';status,data,_=request();assert status==200 and b'[DONE]' not in data and b'finish_reason' not in data
        # Disconnect is exercised directly because the Python edge is a transparent
        # fixture, not the production component responsible for 502 mapping.
        Model.mode='disconnect'
        try:request(Edge.upstream)
        except (OSError,urllib.error.URLError):pass
        else:raise AssertionError('mock disconnect returned a response')
        Model.mode='busy';Model.entered.clear();Model.release.clear()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(request)
            try:assert Model.entered.wait(5) and not future.done()
            finally:Model.release.set()
            assert future.result(timeout=10)[0]==200
        Model.mode='ok';assert request()[0]==200
    print('PASS: Python fixtures only — normal, 503, truncated SSE, disconnect, held request and recovery')

if __name__=='__main__':main()
