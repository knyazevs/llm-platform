"""Initialize a persistent gateway state directory without replacing existing config."""
import argparse
import os
import pathlib
import secrets


def initialize(root, template):
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    if root.is_symlink(): raise ValueError('state directory cannot be a symbolic link')
    path=root/'.env'
    data=template.read_text(encoding='utf-8')
    if data.count('\nADMIN_TOKEN=\n')!=1: raise ValueError('unexpected template')
    data=data.replace('\nADMIN_TOKEN=\n','\nADMIN_TOKEN='+secrets.token_urlsafe(48)+'\n')
    # Explicit safe local defaults; no public exposure is configured automatically.
    try: fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    except FileExistsError: return False
    try:
        with os.fdopen(fd,'w',encoding='utf-8',newline='\n') as f: f.write(data)
    except BaseException:
        path.unlink(missing_ok=True);raise
    return True

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--state',type=pathlib.Path,default=pathlib.Path(os.environ.get('LLM_GATEWAY_HOME',str(pathlib.Path.home()/'.llm-platform'/'server-state'))));a=p.parse_args()
    here=pathlib.Path(__file__).resolve().parent;template=here/'.env.example'
    if not template.is_file(): template=here.parent/'.env.example'
    print(('Initialized' if initialize(a.state,template) else 'Existing configuration preserved')+': '+str(a.state.absolute()))
    print('Edit .env locally. Do not share it. No tunnel was started.')
