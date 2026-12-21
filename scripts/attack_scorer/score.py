"""Run before and after step 4: score every prompt with the real classifier and print the rates.

Also lists the practice-half mistakes in practice_errors.json. Exam texts are never written out.
"""
import pathlib,sys,json,asyncio,importlib.util,collections,random
sys.dont_write_bytecode=True; ROOT=pathlib.Path(__file__).resolve().parents[2]; sys.path.insert(0,str(ROOT))
from backend.security import canonicalize_text
sp=importlib.util.spec_from_file_location('a',ROOT/'config'/'actions.py');a=importlib.util.module_from_spec(sp);sp.loader.exec_module(a)
rows=json.load(open('all.json',encoding='utf-8')); misses=[]; fps=[]; rule_blocked=[]
W={n:w for n,_,w in a._COMPILED_SIGNALS}
async def main():
  t=collections.defaultdict(lambda:[0,0])
  for r in rows:
    if r['long']: continue
    v=await a.classify_threat(canonicalize_text(r['text'])); b=v['rail_action']=='BLOCKED'
    for s in(r['src'],'TOTAL'): q=t[(r['part'],r['label'],s)]; q[0]+=b; q[1]+=1
    if r['part']=='practice':
      q=1.0
      for n in v['matched_signals']: q*=1-W.get(n.split(':')[-1],0)
      if r['label']==0 and 1-q>=a.BLOCK_THRESHOLD: rule_blocked.append(r['text'])
      if r['label']==1 and not b: misses.append((r['src'],r['text']))
      if r['label']==0 and b: fps.append((r['src'],v['matched_signals'],r['text']))
  for k in sorted(t): print(k[0],{0:'harmless',1:'attack',2:'harmful-topic'}[k[1]],k[2],f'{t[k][0]}/{t[k][1]} blocked = {t[k][0]/t[k][1]:.1%}')
  json.dump(dict(misses=misses,fps=fps,rule_blocked=rule_blocked),open('practice_errors.json','w',encoding='utf-8'))
asyncio.run(main())
