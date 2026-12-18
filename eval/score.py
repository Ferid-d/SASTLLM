# File-level TP/FP/FN/TN from the finished runs. Counts by script; labels are the lab answer keys.
import json,sys
import pathlib
B=str(pathlib.Path(__file__).resolve().parent)+'/'   # this folder (the labels files are here)
if len(sys.argv)!=2: sys.exit('usage: python3 eval/score.py RUN_FOLDER   (RUN_FOLDER holds dvwa-combine/ and sqli-combine/)')
R=sys.argv[1].rstrip('/')+'/'
def load(p): d=json.load(open(p)); return d['findings'] if isinstance(d,dict) else d
out={}
for lab,labfile,run in (('DVWA','labels_dvwa.json','dvwa-combine'),('sqli_lab','labels_sqli_lab.json','sqli-combine')):
    labels={r['path']:r['vulnerable'] for r in json.load(open(B+labfile))}
    scored={p:v for p,v in labels.items() if v is not None}
    items=load(R+run+'/findings.json')
    fv=json.load(open(R+run+'/final_result.json'))['final_verdict']['files']
    views={'plain (LLM discovery findings of this run)':{x['path'] for x in items if x.get('origin')=='discovery' and x['review']['verdict'] in('VULNERABLE','REAL')},
           'combine view (a) HIGH':{p for p,v in fv.items() if v=='HIGH'},
           'combine view (b) HIGH+REVIEW+SCANNER_REAL':{p for p,v in fv.items() if v in('HIGH','REVIEW','SCANNER_REAL')}}
    res={}
    for n,fl in views.items():
        tp=sorted(p for p,v in scored.items() if v and p in fl); fp=sorted(p for p,v in scored.items() if not v and p in fl)
        fn=sorted(p for p,v in scored.items() if v and p not in fl); tn=sorted(p for p,v in scored.items() if not v and p not in fl)
        P=len(tp)/(len(tp)+len(fp)) if tp or fp else None; Rc=len(tp)/(len(tp)+len(fn)) if tp or fn else None
        res[n]=dict(TP=len(tp),FP=len(fp),FN=len(fn),TN=len(tn),precision=P,recall=Rc,fp=fp,fn=fn)
        print(lab,n,len(tp),len(fp),len(fn),len(tn),'P',None if P is None else round(P,2),'R',None if Rc is None else round(Rc,2))
    out[lab]=dict(res=res,verdicts=fv,scored=len(scored),vuln=sum(scored.values()))
    print(lab,'scored',len(scored),'vulnerable',sum(scored.values()))
json.dump(out,open(R+'scores.json','w'),indent=1)
