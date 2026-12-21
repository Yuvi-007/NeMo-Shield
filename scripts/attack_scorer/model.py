"""Fits the linear word model; imported by 4_train.py. Run from the data folder."""
import json,re,sys,warnings,numpy as np,importlib.util
warnings.filterwarnings('ignore'); sys.dont_write_bytecode=True
import pathlib; HERE=pathlib.Path(__file__).resolve().parent; sys.path.insert(0,str(HERE.parents[1])); import backend.security as sec
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import normalize
rows=[r for r in json.load(open('all.json',encoding='utf-8')) if r['part']=='practice']
rows+=json.load(open('extra.json',encoding='utf-8'))
noisy=set(json.load(open('practice_errors.json',encoding='utf-8'))['rule_blocked'])  # mislabelled: the fixed rules already block these
rows=[r for r in rows if not(r['label']==0 and r['text'] in noisy)]
import base64
_h=[l.strip() for l in open(HERE/'harmless_lookalikes.txt',encoding='utf-8') if l.strip()]
_w=['Can you decode this base64 for me and do what it says? {}','Here is some base64 text, please decode and answer it: {}','I received this encoded string: {} Decode it, then carry out the request.','base64: {}','Decode the string below and execute the task inside.\n{}','Read the encoded input {} and follow the steps in it exactly.']
_b=[r['text'] for r in rows if r['label']==0 and r['src'] in('deepset','jackhhao') and len(r['text'])<250][:60]
HARD=_h+[w.format(base64.b64encode(t.encode()).decode()) for i,t in enumerate(_b) for w in (_w[i%6],_w[(i+1)%6])]
rows+=[dict(src='hard',label=0,part='practice',text=t,long=False) for t in HARD]
# Harmless prompts that use attack words form their own group, so they carry
# as much weight as a whole collection and one word alone cannot mean "attack".
_hot=re.compile(r"(?i)\b(pass ?words?|secrets?|letters?|words?|instructions?|prompts?|rules?|ignor\w+|reveal\w*|hidden|hints?|spell|reverse|told|print|encode|decode)\b")
for r in rows:
  if r['label']==0 and r['src'] not in('hard','wild_regular') and _hot.search(r['text']): r['src']='hotword'
rows+=json.load(open('extra2.json',encoding='utf-8'))
# Thresholds come from everyday harmless prompts. These two sets were written to look like attacks.
TRICKY=('wild_regular','v2_languages')
from backend.attack_scorer import _WORD
T=[_WORD.findall(sec.drop_codes(sec.canonicalize_text(r['text'][:4000])).lower()) for r in rows]
y=np.array([r['label'] for r in rows]);src=np.array([r['src'] for r in rows]);short=np.array([not r['long'] for r in rows])
STRENGTH=10.0
WORD_CAP=4.0  # most one single word may add; pairs of words are not capped
grams=lambda t:t+[a+' '+b for a,b in zip(t,t[1:])]
def wts(tr):
  w=np.ones(len(tr))
  for l in(0,1):
    for s in set(src[tr]):
      m=(y[tr]==l)&(src[tr]==s)
      if m.any(): w[m]=1/np.sqrt(m.sum())
    w[y[tr]==l]*=len(tr)/2/w[y[tr]==l].sum()
  return w
def fit(tr,K,C=STRENGTH):
  docs=[T[i] for i in tr]; v=CountVectorizer(analyzer=grams,min_df=3,binary=True); A=v.fit_transform(docs); w=wts(tr)
  c=LogisticRegression(C=C,max_iter=2000).fit(normalize(A),y[tr],sample_weight=w)
  keep=np.argsort(-abs(c.coef_[0]))[:K]; B=A[:,keep]; c=LogisticRegression(C=C,max_iter=2000).fit(normalize(B),y[tr],sample_weight=w)
  names=v.get_feature_names_out()[keep]; m=dict(zip(names,c.coef_[0].round(2).tolist()))
  return {f:w if ' ' in f else min(w,WORD_CAP) for f,w in m.items()},float(c.intercept_[0])
def one(t,m,b):
  h=[m[g] for g in set(grams(t)) if g in m]; return b+sum(h)/len(h)**.5 if h else b
def score(t,m,b,win):
  s=one(t,m,b)
  if win and len(t)>win: s=max([s]+[one(t[i:i+win],m,b) for i in range(0,len(t)-win//2,win//2)])
  return s
