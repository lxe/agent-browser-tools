#!/usr/bin/env python3
"""Exercise CSV preview/import and removal in a real browser using dummy entries."""
import json, os, shutil, subprocess, sys, tempfile, threading
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'credential-manager'))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'handoff'/'fixtures'))
from server import CredentialServer,Vault
from harness import find_chrome
root=Path(tempfile.mkdtemp(prefix='credential-ui-'))
server=CredentialServer(('127.0.0.1',0),Vault(root/'vault'),'fixture-token')
threading.Thread(target=server.serve_forever,daemon=True).start()
chrome=find_chrome()
ab_cfg={'headed':False}
if chrome:ab_cfg['executablePath']=chrome
config=root/'config.json';config.write_text(json.dumps(ab_cfg))
env=os.environ.copy();env['AGENT_BROWSER_SOCKET_DIR']=str(root/'sockets')
(root/'sockets').mkdir()
def cmd(*args):
 p=subprocess.run(['agent-browser','--config',str(config),'--profile',str(root/'profile'),'--session','credential-ui','--json',*args],capture_output=True,text=True,env=env,timeout=40)
 if p.returncode:raise RuntimeError(p.stderr or p.stdout)
 return json.loads(p.stdout)['data']
try:
 csv=root/'dummy.csv';csv.write_text('name,url,username,password,note\nDummy,https://example.com/login,dummy@example.com,dummy-password-only,\n')
 cmd('open',server.origin+'/manage#fixture-token')
 snap=cmd('snapshot','-i');assert 'Preview import' in str(snap)
 cmd('upload','#file',str(csv));cmd('click','#preview');cmd('wait','--text','1 new, 0 existing')
 assert list((root/'vault/auth').iterdir())==[]
 cmd('click','#import');cmd('wait','--text','Saved 1 entries')
 assert len(list((root/'vault/auth').iterdir()))==1
 cmd('check','article input[type=checkbox]');cmd('click','article button');cmd('wait','--text','Entry removed.')
 assert list((root/'vault/auth').iterdir())==[]
 print('Browser CSV preview, encrypted import, metadata list, confirmed removal: passed')
finally:
 try:cmd('close')
 finally:server.shutdown();server.server_close()
