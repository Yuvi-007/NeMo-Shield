"""Step 4: cross-validate for the thresholds, then write backend/attack_scorer.json."""
import sys,json,numpy as np
import pathlib; sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent)); import model as c
K=6000
folds=list(c.StratifiedKFold(5,shuffle=True,random_state=0).split(c.T,c.src+c.y.astype(str)))
p=np.zeros(len(c.T))
for tr,te in folds:
  m,b=c.fit(tr,K)
  for i in te:p[i]=c.one(c.T[i],m,b)
clean=(c.y==0)&c.short&~np.isin(c.src,c.TRICKY)
block,flag=(round(float(np.quantile(p[clean],1-f)),2) for f in(.003,.02))
for f in(.001,.002,.003,.005):
  th=np.quantile(p[clean],1-f);print(f,round(th,2),{s:round(float((p[(c.y==1)&c.short&(c.src==s)]>th).mean()),2) for s in sorted(set(c.src[c.y==1]))})
m,b=c.fit(np.arange(len(c.T)),K)
m={k:v for k,v in sorted(m.items()) if v}
json.dump({"block_at":block,"flag_at":flag,"bias":round(b,3),"weights":m},open(c.HERE.parents[1]/'backend'/'attack_scorer.json','w',encoding='utf-8',newline='\n'),ensure_ascii=True,separators=(',',':'))
print(len(m),block,flag,b)
