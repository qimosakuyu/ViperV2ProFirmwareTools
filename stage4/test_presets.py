from presets import compare,select,native_driver,require,PID,classify
from itertools import product

def main():
    spec,rows=classify([{}, {'0D:48':1}, {'0D:48':253}, {'0C:4D':2},
                        {'05:44':5}, {'05:44':69}, {'06:6B':224}])
    require(all(x is None for x in rows[0].values()) and rows[1]['sync']==-1 and
            rows[2]['sync']==1 and rows[3]['landing'] is None and
            [r['down'] for r in rows[4:6]]==[0,1] and rows[6]['deadzone']==1,'mask or absence')
    with native_driver() as driver:
        for m in PID:
            report=compare(m,driver)
            groups=report['selectable']
            expected=({'fps':{'4':[0]}} if m=='v2' else
                      {'fps':{'6':[1,3,4,6,7,9,10],'5':[12,13]},
                       'landing':{'0':[0,2,5,8,11],'3':[3,4],'2':[12,13]}})
            require(groups==expected,'donor list changed')
            count=0
            for pair in product(*[[None]+sum(list(groups.get(n,{}).values()),[])
                                  for n in ('fps','landing')]):
                req={n:i for n,i in zip(('fps','landing'),pair) if i is not None}
                if not req: continue
                select(report,req,driver)
                count+=1
            require(count==(1 if m=='v2' else 99),'coverage')
            for invalid in [{'fps':False},{'fps':-1},{'fps':99},{'down':0},{'deadzone':0},
                            {'landing':1},{'fps':1 if m=='v2' else 0}]:
                try: select(report,invalid,driver)
                except ValueError as e:
                    require(str(e)=='no complete matching group','wrong rejection')
                else: raise AssertionError(invalid)
            print(m,'PASS',count,'donor selections; 7 rejected; simulated only',flush=True)

if __name__=='__main__': main()
