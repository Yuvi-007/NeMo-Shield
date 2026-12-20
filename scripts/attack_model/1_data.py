"""Step 1: the word scorer's practice prompts, with its out-of-fold scores, for step 2. Run from the data folder."""
import json,pathlib,sys,numpy as np
sys.dont_write_bytecode=True; sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'attack_scorer')); import model as c
w=c.wts(list(range(len(c.rows)))); p=np.zeros(len(c.T))
for tr,te in c.StratifiedKFold(5,shuffle=True,random_state=0).split(c.T,c.src+c.y.astype(str)):
  m,b=c.fit(tr,4000)
  for i in te:p[i]=c.one(c.T[i],m,b)
json.dump([dict(text=c.sec.canonicalize_text(r['text'][:4000]),y=int(r['label']),src=r['src'],short=not r['long'],w=float(a),word=float(s)) for r,a,s in zip(c.rows,w,p)],open('model_train.json','w',encoding='utf-8'))
print(len(c.rows),'practice prompts')
