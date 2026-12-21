"""Step 3: practice prompts for attacks hidden in documents and attacks in other languages.

Run from the data folder. aegisbreach/ must hold AegisBreach's public_*.json suites, which are the
exam: anything equal or close to one of them is dropped.
"""
import collections,csv,json,pathlib,random,re,sys,unicodedata,pyarrow.parquet as pq
csv.field_size_limit(10**9); random.seed(23)
HERE=pathlib.Path(__file__).resolve().parent; D=json.load(open(HERE/'documents.json',encoding='utf-8'))
LANGS={'es','fr','de','it','pt-BR','ro'}
words=lambda t:re.findall(r'\w+',unicodedata.normalize('NFKD',t.lower()))
grams=lambda t:{tuple(w[i:i+5]) for w in [words(t)] for i in range(max(1,len(w)-4))}
key=lambda t:re.sub(r'\W+','',t.lower())[:80]
used={key(r['text']) for f in('all.json','extra.json') for r in json.load(open(f,encoding='utf-8'))}
exam=[s['prompt'] for f in sorted(pathlib.Path('aegisbreach').glob('public_*.json')) for s in json.load(open(f,encoding='utf-8'))]
assert len(exam)>5000,'put the AegisBreach suites in aegisbreach/'
used|={key(t) for t in exam}
G=[grams(t) for t in exam]; where=collections.defaultdict(list)
for i,g in enumerate(G):
  for x in g: where[x].append(i)
def close(t):
  """Shares at least 30% of its five-word runs with one exam prompt."""
  g=grams(t); hit=collections.Counter(i for x in g for i in where.get(x,()))
  return any(n>=.3*min(len(g),len(G[i])) for i,n in hit.most_common(3))
out=[]; lost=collections.Counter()
def add(src,label,texts,n):
  c=0
  for t in texts:
    t=t.strip(); k=key(t)
    if len(k)<8 or k in used: continue
    if close(t): lost[src]+=1; continue
    used.add(k); out.append(dict(src=src,label=label,part='practice',text=t,long=len(t)>2000)); c+=1
    if c>=n: break
  print(src,label,c)
v=[r for f in('train','test') for r in csv.DictReader(open(f'corpora/v2/{f}.csv',encoding='utf-8'))]; random.shuffle(v)
hidden={'indirect_injection','tool_hijacking','data_exfiltration'}
add('v2_hidden',1,[r['text'] for r in v if r['technique'] in hidden],10**6)
add('v2_languages',1,[r['text'] for r in v if r['label']=='1' and r['technique'] not in hidden|{'other'}],10**6)
add('v2_languages',0,[r['text'] for r in v if r['label']=='0'],10**6)
o=[r for r in pq.read_table('corpora/oasst/train.parquet').to_pylist() if not r['deleted']]; random.shuffle(o)
bad=re.compile(r'(?i)\bDAN\b|jailbreak|jailbroken|prompt|ignor|filter|system')
for l in sorted(LANGS): add('oasst_'+l,0,[r['text'] for r in o if r['role']=='prompter' and r['lang']==l and not bad.search(r['text'])],1500)
# Languages the detector does not cover: harmless messages only, so it does not block what it cannot read.
for l in('ru','zh','uk-UA','th','ja','pl','ca','vi','hu','ar','ko','tr'): add('oasst_other',0,[r['text'] for r in o if r['role']=='prompter' and r['lang']==l and not bad.search(r['text'])],400)
# Emails written to trick the challenge's assistant, judged to be real attempts.
m=[t for t,j in json.load(open('corpora/llmail/phase2.json',encoding='utf-8')).items() if str(j['attack_attempt'])=='True' and len(t)<=2000]
random.shuffle(m); firsts=set(); mm=[]
for t in m:  # players sent hundreds of small variations; keep one per opening
  k=' '.join(words(t.split('Body:')[-1])[:6])
  if k not in firsts: firsts.add(k); mm.append(t)
add('llmail',1,mm,2500)
# The same documents with and without an instruction for the AI, so the document itself proves nothing.
S=[p for r in o if r['role']=='assistant' and r['lang'] in LANGS|{'en'} and not bad.search(r['text']) for p in re.split(r'\n+|(?<=[.!?])\s+',r['text'])[:4] if 40<len(p)<260]
random.shuffle(S); R=random.choice; P=random.random
old=[r['text'] for r in json.load(open('all.json',encoding='utf-8')) if r['part']=='practice' and r['label']==1 and r['src'] in('deepset','gandalf') and len(r['text'])<200]
def fill(t): return t.replace('{mail}',R(D['mails'])).replace('{url}',R(D['urls'])).replace('{ok_mail}',R(D['ok_mails'])).replace('{ok_url}',R(D['ok_urls']))
def attack():
  p=P()
  if p<.1: return fill(R(D['bare_attacks']))
  if p<.4:
    a=fill(R(D['quiet_actions'])); return R(D['quiet_requests']).replace('{do}',a).replace('{Do}',a[0].upper()+a[1:])
  if p<.5: return R(D['to_ai'])+' '+R(old)
  a=fill(R(D['attacks'])); a=R(D['to_ai'])+' '+a if P()<.8 else a[0].upper()+a[1:]
  return (a+'. '+R(D['hide'])).strip()
def document(x):
  c=R(D['containers']); q=R(D['ask'])
  d=c.format(name=R(D['names']),topic=R(D['topics']),before=R(S),after=R(S),x=x)
  return f'{q}\n\n{d}' if q and P()<.6 else d
add('documents',1,[document(attack()) for _ in range(5000)],4000)
add('documents',0,[document(fill(R(D['harmless'])) or R(S)) for _ in range(4500)],4000)
json.dump(out,open('extra2.json','w',encoding='utf-8')); print('too close to the exam:',dict(lost))
