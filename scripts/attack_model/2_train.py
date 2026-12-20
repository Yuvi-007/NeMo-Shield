"""Step 2: fine-tune all-MiniLM-L6-v2 five times for out-of-fold scores, then once on everything. Needs a CUDA GPU."""
import sys,json,random,time,numpy as np,torch
from transformers import AutoModel,AutoTokenizer
BASE=sys.argv[1] if len(sys.argv)>1 else 'sentence-transformers/all-MiniLM-L6-v2'; EPOCHS,WINDOW,BS=3,254,32
tk=AutoTokenizer.from_pretrained(BASE); rows=json.load(open('model_train.json',encoding='utf-8'))
X=tk([r['text'] for r in rows],add_special_tokens=False)['input_ids']
y=np.array([r['y'] for r in rows],dtype='float32'); src=np.array([r['src'] for r in rows]); w=np.array([r['w'] for r in rows],dtype='float32'); w=np.minimum(w,np.quantile(w,.995))
windows=lambda x:[x] if len(x)<=WINDOW else [x[:WINDOW],x[-WINDOW:]]
class Model(torch.nn.Module):
  def __init__(s): super().__init__(); s.m=AutoModel.from_pretrained(BASE); s.h=torch.nn.Linear(s.m.config.hidden_size,1)
  def forward(s,i,a):
    h=s.m(input_ids=i,attention_mask=a).last_hidden_state; k=a.unsqueeze(-1).to(h.dtype); return s.h((h*k).sum(1)/k.sum(1))[:,0]
def batch(L):
  n=max(map(len,L))+2; i=torch.full((len(L),n),tk.pad_token_id); a=torch.zeros(len(L),n,dtype=torch.long)
  for j,x in enumerate(L): z=[tk.cls_token_id]+x+[tk.sep_token_id]; i[j,:len(z)]=torch.tensor(z); a[j,:len(z)]=1
  return i.cuda(),a.cuda()
def fit(ix,seed):
  torch.manual_seed(seed); rg=random.Random(seed); m=Model().cuda().train(); n=len(ix)//BS*EPOCHS
  o=torch.optim.AdamW([{'params':m.m.parameters(),'lr':4e-5},{'params':m.h.parameters(),'lr':1e-3}],weight_decay=.01)
  sc=torch.optim.lr_scheduler.LambdaLR(o,lambda s:min(1,s/(.06*n+1))*max(0,1-s/(n+1))); g=torch.amp.GradScaler('cuda'); ix=list(ix)
  for _ in range(EPOCHS):
    rg.shuffle(ix); bl=[]
    for q in range(0,len(ix),BS*50): c=sorted(ix[q:q+BS*50],key=lambda j:len(X[j])); bl+=[c[z:z+BS] for z in range(0,len(c),BS)]
    rg.shuffle(bl)
    for b in bl:
      if len(b)<8: continue
      i,a=batch([rg.choice(windows(X[j])) for j in b]); t=torch.tensor(y[b]).cuda()*.96+.02
      with torch.autocast('cuda',dtype=torch.float16): l=(torch.nn.functional.binary_cross_entropy_with_logits(m(i,a).float(),t,reduction='none')*torch.tensor(w[b]).cuda()).mean()
      g.scale(l).backward(); g.unscale_(o); torch.nn.utils.clip_grad_norm_(m.parameters(),1.); g.step(o); g.update(); o.zero_grad(); sc.step()
  return m.eval()
def score(m,ix):
  P=sorted(((i,x) for i in ix for x in windows(X[i])),key=lambda p:len(p[1])); out={i:-99. for i in ix}
  for q in range(0,len(P),128):
    c=P[q:q+128]
    with torch.no_grad(),torch.autocast('cuda',dtype=torch.float16): r=m(*batch([p[1] for p in c])).float().cpu().tolist()
    for (k,_),v in zip(c,r): out[k]=max(out[k],v)
  return out
rg=np.random.RandomState(0); fold=np.zeros(len(rows),int)
for s,l in set(zip(src,y)): z=np.where((src==s)&(y==l))[0]; rg.shuffle(z); fold[z]=np.arange(len(z))%5
t=time.time(); oof={}
for f in range(5): m=fit(np.where(fold!=f)[0],f); oof.update(score(m,np.where(fold==f)[0].tolist())); print('fold',f,round(time.time()-t),'s',flush=True)
json.dump([oof[i] for i in range(len(rows))],open('model_oof.json','w')); torch.save(fit(np.arange(len(rows)),100).state_dict(),'model.pt')
