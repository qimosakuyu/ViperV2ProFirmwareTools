"""End-to-end replay plus injected failures at the C codec/ARM boundary."""
import subprocess,sys,tempfile,json
from pathlib import Path
from unittest.mock import patch
import rebuild as app
from channel import Channel,SET
from tables import require,groups
from host import native_driver
from console import profile

def rejected(f,needle):
    try: f()
    except ValueError as exc:
        require(needle in str(exc),str(exc))
    else: raise AssertionError('accepted '+needle)

class Interrupt(Channel):
    def _exchange(self,packet):
        if packet[9]==SET and sum(h[1]==SET for h in self.history)==3:
            self.loss='reset'
        return super()._exchange(packet)

def run():
    with tempfile.TemporaryDirectory(dir=app.HERE) as tmp,native_driver() as driver:
        root=Path(tmp)
        for m in ('v2','dav4'):
            for v in ('result','tuned'):
                def save(p):
                    return app.snapshot(m,v,p,driver,root)
                donors={'surface':2} if m=='v2' else dict.fromkeys(groups(m),12)
                p=profile(m,v,donors)
                path,res=save(p)
                require(res['guarded_modes']==res['replayed_modes']==(4 if m=='v2' else 14)
                        and res['simulated_wake'] and not res['hardware_confirmed'],'bad evidence')
                cmd=[sys.executable,'-E','-B','-X','utf8',str(app.HERE/'rebuild.py'),m,
                     '--variant',v,'--restore',str(path)]
                restored=json.loads(subprocess.check_output(cmd))
                require(restored==res and save(p)==(path,res),'restart or idempotence')
                before={f:f.read_bytes() for f in root.iterdir()}
                rejected(lambda:app.restore('v2' if m=='dav4' else 'dav4',v,path,driver),'identity')
                rejected(lambda:app.restore(m,'result' if v=='tuned' else 'tuned',path,driver),'identity')
                rejected(lambda:save({**p,'fields':{}}),'identity')
                if m=='dav4':
                    other=profile(m,v,dict.fromkeys(groups(m),3))
                    with patch.object(app,'Channel',Interrupt):
                        rejected(lambda:save(other),'stale/absent receipt')
                    real=app.trial
                    def mismatch(*args):
                        r=real(*args)
                        if mismatch.ran: r['applied']={}
                        mismatch.ran=True
                        return r
                    mismatch.ran=False
                    with patch.object(app,'trial',mismatch):
                        rejected(lambda:save(other),'fresh simulator mismatch')
                else:
                    rejected(lambda:save(profile(m,v,{'timing':1})),'no-distinct-anchor')
                require(before=={f:f.read_bytes() for f in root.iterdir()},'previous snapshot changed')
                require(app.restore(m,v,path,driver)==res,'recovery failed')
                print(m,v,'PASS separate process restore; failure retained old snapshot',flush=True)

if __name__=='__main__':run()
