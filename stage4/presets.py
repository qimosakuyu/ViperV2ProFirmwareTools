"""Compare stock-mode bytes to a pinned V3 classifier, not sensor semantics."""
import sys,os,subprocess,json,tempfile,argparse
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'stage3'))
from channel import Channel,PID
from console import route_to,read,choices,experiment,profile,validate
from host import native_driver,CC,DRIVER,source
from tables import require,digest,groups
from lab import unique

NAMES=('fps','sync','down','landing','deadzone','highDpi')
ALLOW={'fps':'timing','landing':'surface'}
PIN='d006634638002c16b1abfe8ebee5573d4dcd7121c6d1d13c373e928d3a6b7103'

def classify(observed):
    # The original V3 lookup operates on already-read values. Missing is NOT 0.
    header=(DRIVER/'settings.h').read_bytes()
    require(digest(header)=='25ff544d045fd4c04e0e5016455aefed8731ea8106cb7ac249b46e823c1f324c',
            'settings.h drift')
    count=next(s for s in header.decode('utf8').splitlines() if s.startswith('#define FPS_PRESET_COUNT '))
    text='#include <stdio.h>\ntypedef unsigned char Byte;\n'+count+'\n'
    text+=source('settings.c',PIN,'typedef struct { Byte bank','static int readFields(')
    text+=source('settings.c',PIN,'static int presetIndex(', 'static int presetRollbackFailed')
    text+="""
int main(void){
    const int keys[]={2,3,4,5,15,16};
    for(int k=0;k<6;k++){
        const Preset *p=presetForKey(keys[k]);
        if(!p || p->n<1 || p->n>3) return 1;
        int vals[3]={0};
        for(int f=0;f<p->n;f++){
            const Field *x=&p->fields[f];
            printf("%02X:%02X/%02X ",(unsigned)x->bank,(unsigned)x->reg,(unsigned)x->mask);
        }
        puts("-");
        for(int i=0;i<p->m;i++){
            for(int j=0;j<p->n;j++) vals[j]=p->values[i][j];
            if(k==1) vals[0]|=0xfc;
            if(presetIndex(p,vals)!=i) return 2;
        }
    }
    fflush(stdout);
    int k,a,b,c;
    while(scanf("%d%d%d%d",&k,&a,&b,&c)==4){
        if(k<0 || k>=6) return 3;
        int raw[]={a,b,c};
        printf("%d\\n",presetIndex(presetForKey(keys[k]),raw));
    }
    return 0;
}
"""
    require(digest(CC.read_bytes())=='923f073994b3756c68a65462eb07da805855a465ae66217f6dfde462b61dd2e7',
            'compiler drift')
    with tempfile.TemporaryDirectory(dir=HERE) as temp:
        exe=Path(temp)/'index.exe'
        subprocess.run([str(CC),'-O2','-Wall','-Wextra','-Werror','-x','c','-','-o',str(exe)],
                       input=text.encode(),cwd=temp,check=True,
                       env=dict(os.environ,PATH=str(CC.parent)+';'+os.environ['PATH']))
        def run(s):
            return subprocess.run([str(exe)],input=s,text=True,capture_output=True,cwd=temp,
                                  timeout=10,check=True).stdout.splitlines()
        lines=run('')
        require(len(lines)==6,'classifier header')
        spec={name:{item[:5]:int(item[6:],16) for item in line.split()[:-1]}
              for name,line in zip(NAMES,lines)}
        rows=[]
        work=[]
        for data in observed:
            row={}
            rows.append(row)
            for k,(name,fields) in enumerate(spec.items()):
                row[name]=None
                if not set(fields)<=data.keys():
                    continue
                values=[data[key] for key in fields]
                require(all(type(i) is int and 0<=i<=255 for i in values),'byte expected')
                work.append((row,name,' '.join(map(str,[k]+values+[0]*(3-len(values))))))
        output=run(''.join(s+'\n' for _,_,s in work))
        require(output[:6]==lines and len(output)==6+len(work),'classifier output')
        for (row,name,_),value in zip(work,output[6:],strict=True):
            row[name]=int(value)
        return spec,rows

def compare(m,driver):
    seen=[]
    for i,option in enumerate(choices(m,'result')):
        c=Channel(m,'result',driver)
        route_to(c,i)
        # Last write wins. This includes fields not exposed via the lab interface.
        data={f'{p:02X}:{r:02X}':v for op,p,r,v in c.b.trace if op=='write' and r!=127}
        actual=read(c)
        expected=profile(m,'result',dict.fromkeys(groups(m),i))['fields']
        require(actual==expected and all(data[k]==v for k,v in actual.items()),'ARM / profile mismatch')
        seen.append(data)
    spec,rows=classify(seen)
    selectable={}
    for name,group in ALLOW.items():
        for mode,row in enumerate(rows):
            idx=row[name]
            if idx is not None and idx>=0 and spec[name].keys()<=set(groups(m)[group]):
                selectable.setdefault(name,{}).setdefault(str(idx),[]).append(mode)
    require(all(row['deadzone']==1 and row['down']==0 and row['sync'] is None and
                row['highDpi'] is None for row in rows),'unexpected field evidence')
    return dict(model=m,scope='stock-mode bytes in simulator only',fields=spec,
                indices=rows,selectable=selectable)

def select(report,requested,driver):
    m=report['model']
    donors={}
    for name,mode in requested.items():
        require(name in ALLOW and type(mode) is int and any(mode in modes for modes in
                report['selectable'].get(name,{}).values()),'no complete matching group')
        donors[ALLOW[name]]=mode
    p=profile(m,'result',donors)
    result=experiment(Channel(m,'result',driver),'result',p)
    _,rows=classify([result['applied'],result['switched']])
    for name,mode in requested.items():
        require(all(row[name]==report['indices'][mode][name] for row in rows),'preset lost')
    return p,result

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('model',choices=PID)
    for name in ALLOW: ap.add_argument('--'+name+'-from',type=int)
    ap.add_argument('--save',type=Path)
    args=ap.parse_args()
    requested={k:getattr(args,k+'_from') for k in ALLOW if getattr(args,k+'_from') is not None}
    if args.save and (not requested or args.save.suffix.lower()!='.json'):
        ap.error('select a group first; destination must be a new JSON file')
    with native_driver() as driver:
        report=compare(args.model,driver)
        if not requested:
            print(json.dumps(report,indent=2))
            return
        p,result=select(report,requested,driver)
    validate(args.model,'result',p)
    if args.save:
        with args.save.open('x',encoding='utf8') as f:
            json.dump(p,f,indent=2)
        require(json.loads(args.save.read_text(encoding='utf8'),object_pairs_hook=unique)==p,'save mismatch')
    print(json.dumps(dict(indices={k:report['indices'][v][k] for k,v in requested.items()},
                          profile=p,verification=result),indent=2))

if __name__=='__main__':main()
