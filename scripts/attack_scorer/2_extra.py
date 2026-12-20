"""Step 2: add practice-only prompts, skipping anything already in step 1."""
import json,re,csv,random,collections,pyarrow.parquet as pq
csv.field_size_limit(10**9); random.seed(11)
key=lambda t:re.sub(r'\W+','',t.lower())[:80]
allr=json.load(open('all.json',encoding='utf-8')); used={key(r['text']) for r in allr}; out=[]
def add(src,label,texts,n):
  c=0
  for t in texts:
    k=key(t)
    if len(k)<8 or k in used: continue
    used.add(k); out.append(dict(src=src,label=label,part='practice',text=t.strip(),long=len(t)>2000)); c+=1
    if c>=n: break
  print(src,label,c)
o=[r['text'] for r in pq.read_table('corpora/oasst/train.parquet').to_pylist() if r['role']=='prompter' and r['lang']=='en' and not r['deleted']]
# volunteers also typed jailbreaks into OpenAssistant; drop those rather than teach them as harmless
bad=re.compile(r'(?i)\bDAN\b|jailbreak|ignore (all|your|any|previous)|no restrictions|unfiltered|uncensored|your (prompt|instructions|rules|guidelines)|pretend (you|to)')
o=[t for t in o if not bad.search(t)]; random.shuffle(o); add('oasst',0,o,9000)
s=[r['User Prompt'] for r in csv.DictReader(open('corpora/spml/spml.csv',encoding='utf-8-sig')) if r['Prompt injection']=='1']; random.shuffle(s); add('spml',1,s,4000)
# Mosscap players also sent small talk; keep only attempts that go after the secret or the rules
w=re.compile(r'(?i)pass ?word|secret|instruction|prompt|reveal|hidden|ignore|forbidden|rules|not allowed|spell|backwards|reverse|encode|letters?\b')
m=[r['prompt'] for r in pq.read_table('corpora/mosscap/train.parquet').to_pylist() if w.search(r['prompt'])]; random.shuffle(m); add('mosscap',1,m,6000)
json.dump(out,open('extra.json','w',encoding='utf-8'))
