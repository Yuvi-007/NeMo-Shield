"""Step 1: the word scorer's practice prompts, with its out-of-fold scores, for step 2. Run from the data folder."""
import json,pathlib,sys,numpy as np
sys.dont_write_bytecode=True; sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'attack_scorer')); import model as c
# The model must see text as the service shows it: base64 and hex decoded in place, other codes left out.
# config.actions needs NeMo Guardrails and the old model only at runtime, so stand-ins do here.
import types
for name,attrs in {'backend.attack_model':dict.fromkeys(('BLEND_BLOCK_AT','blend','model_score')),'backend.colang_escape':{'install':lambda *a:None},'nemoguardrails':{},'nemoguardrails.actions':{'action':lambda *a,**k:(lambda f:f)},'nemoguardrails.types':{'ChatMessage':object,'Role':types.SimpleNamespace(USER=0,ASSISTANT=1)}}.items():
  if name not in sys.modules: sys.modules[name]=types.ModuleType(name); vars(sys.modules[name]).update(attrs)
from config.actions import _plain_reading
read=lambda t:c.sec.drop_codes(_plain_reading(c.sec.canonicalize_text(t)))
w=c.wts(list(range(len(c.rows)))); p=np.zeros(len(c.T))
for tr,te in c.StratifiedKFold(5,shuffle=True,random_state=0).split(c.T,c.src+c.y.astype(str)):
  m,b=c.fit(tr,6000)
  for i in te:p[i]=c.one(c.T[i],m,b)
json.dump([dict(text=read(r['text'][:4000]),y=int(r['label']),src=r['src'],short=not r['long'],w=float(a),word=float(s)) for r,a,s in zip(c.rows,w,p)],open('model_train.json','w',encoding='utf-8'))
print(len(c.rows),'practice prompts')
