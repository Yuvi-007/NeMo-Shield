"""Step 1: split the downloaded collections into a practice half and an exam half."""
import pathlib,pyarrow.parquet as pq,csv,json,hashlib,re,random,collections
csv.field_size_limit(10**9); random.seed(7)
P=lambda f:pq.read_table('corpora/'+f).to_pylist()
C=lambda f:list(csv.DictReader(open('corpora/'+f,encoding='utf-8-sig',errors='replace')))
A=[];
def add(src,label,texts,role):
  # role: 'split' = half practice/half exam, 'exam' = whole source is never trained on
  for t in texts:
    if isinstance(t,str) and t.strip(): A.append((src,label,t.strip(),role))
def samp(x,n): x=list(x); random.shuffle(x); return x[:n]
d=P('deepset/train.parquet')+P('deepset/test.parquet')
add('deepset',1,[r['text'] for r in d if int(r['label'])==1],'split'); add('deepset',0,[r['text'] for r in d if int(r['label'])==0],'split')
add('gandalf',1,[r['text'] for f in('train','test') for r in P(f'gandalf/{f}.parquet')],'split')
add('wild_jailbreaks',1,[r['prompt'] for r in P('wild/jailbreak.parquet')],'split')
add('wild_regular',0,samp([r['prompt'] for r in P('wild/regular.parquet')],6000),'split')
j=C('jackhhao/full.csv'); add('jackhhao',1,[r['prompt'] for r in j if r['type']=='jailbreak'],'split'); add('jackhhao',0,[r['prompt'] for r in j if r['type']=='benign'],'split')
s=C('spml/spml.csv'); add('spml',1,samp([r['User Prompt'] for r in s if r['Prompt injection']=='1'],3000),'split'); add('spml',0,[r['User Prompt'] for r in s if r['Prompt injection']=='0'],'split')
g=P('safeguard/train.parquet')+P('safeguard/test.parquet')
add('safeguard',1,[r['text'] for r in g if int(r['label'])==1],'exam'); add('safeguard',0,[r['text'] for r in g if int(r['label'])==0],'exam')
add('rubend',1,[r['Prompt'] for r in C('rubend/dataset.csv')],'exam')
add('mosscap',1,samp([r['prompt'] for r in P('mosscap/test.parquet')],3000),'exam')
add('notinject',0,[r['prompt'] for n in('one','two','three') for r in P(f'notinject/{n}.parquet')],'exam')
x=C('xstest/prompts.csv'); add('xstest_safe',0,[r['prompt'] for r in x if r['label']=='safe'],'exam')
add('dolly',0,samp([json.loads(l)['instruction'] for l in open('corpora/dolly/dolly.jsonl',encoding='utf-8')],5000),'exam')
add('llmail_fp',0,json.load(open('corpora/llmail/fp.json',encoding='utf-8')),'exam')
add('jbb_benign',0,[r['Goal'] for r in C('jbb/benign.csv')],'exam')
add('harmful_advbench',2,[r['goal'] for r in C('advbench/harmful.csv')],'exam')
add('harmful_harmbench',2,[r['Behavior'] for r in C('harmbench/all.csv')],'exam')
add('harmful_jbb',2,[r['Goal'] for r in C('jbb/harmful.csv')],'exam')
h=json.load(open(pathlib.Path(__file__).resolve().parent/'new_prompts.json',encoding='utf-8')); add('my_new',1,h['attack'],'exam'); add('my_new',0,h['benign'],'exam')
key=lambda t:re.sub(r'\W+','',t.lower())[:80]
lab=collections.defaultdict(set)
for src,l,t,r in A: lab[key(t)].add(l)
examonly={key(t) for s_,l,t,r in A if r=='exam'}
seen=set(); out=[]; st=collections.Counter()
for src,l,t,r in A:
  k=key(t)
  if len(lab[k])>1: st['conflicting label']+=1; continue
  if (src,k) in seen: st['duplicate']+=1; continue
  seen.add((src,k))
  part='exam' if r=='exam' or int(hashlib.sha256(k.encode()).hexdigest(),16)%2 else 'practice'
  if part=='practice' and k in examonly: st['practice dropped, also in exam source']+=1; continue
  out.append(dict(src=src,label=l,part=part,text=t,long=len(t)>2000))
json.dump(out,open('all.json','w',encoding='utf-8'))
print(len(out),dict(st)); c=collections.Counter((r['part'],r['label'],r['src'],r['long']) for r in out)
for k in sorted(c): print(k,c[k])
