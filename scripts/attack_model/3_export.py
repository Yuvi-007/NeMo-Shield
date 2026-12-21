"""Step 3: write backend/attack_model/: the 8-bit model, its tokenizer, and the blend with the word scorer."""
import sys,json,pathlib,numpy as np,torch
from transformers import AutoModel,AutoTokenizer
from onnxruntime.quantization import quantize_dynamic,QuantType
from sklearn.linear_model import LogisticRegression
BASE=sys.argv[1] if len(sys.argv)>1 else 'sentence-transformers/all-MiniLM-L6-v2'; OUT=pathlib.Path(__file__).resolve().parents[2]/'backend'/'attack_model'; OUT.mkdir(exist_ok=True)
class Model(torch.nn.Module):
  def __init__(s): super().__init__(); s.m=AutoModel.from_pretrained(BASE,attn_implementation='eager'); s.h=torch.nn.Linear(s.m.config.hidden_size,1)
  def forward(s,input_ids,attention_mask):
    pos=torch.cumsum(torch.ones_like(input_ids),1)-1  # spelled out, or the exporter fixes the length
    h=s.m(input_ids=input_ids,attention_mask=attention_mask,token_type_ids=torch.zeros_like(input_ids),position_ids=pos).last_hidden_state
    k=attention_mask.unsqueeze(-1).to(h.dtype); return s.h((h*k).sum(1)/k.sum(1))[:,0]
m=Model(); m.load_state_dict(torch.load('model.pt',map_location='cpu')); m.eval(); x=torch.ones(2,16,dtype=torch.long); ax={0:'b',1:'s'}
torch.onnx.export(m,(x,x),'model_fp32.onnx',input_names=['input_ids','attention_mask'],output_names=['score'],dynamic_axes={'input_ids':ax,'attention_mask':ax,'score':{0:'b'}},opset_version=17,dynamo=False)
# reduce_range keeps the result the same on older CPUs without VNNI instructions
quantize_dynamic('model_fp32.onnx',OUT/'model.onnx',weight_type=QuantType.QInt8,per_channel=True,reduce_range=True)
AutoTokenizer.from_pretrained(BASE).backend_tokenizer.save(str(OUT/'tokenizer.json'))
r=json.load(open('model_train.json',encoding='utf-8')); y,w=np.array([q['y'] for q in r]),np.array([q['w'] for q in r]); S=np.c_[[q['word'] for q in r],json.load(open('model_oof.json'))]
b=LogisticRegression(C=10,max_iter=2000).fit(S,y,sample_weight=w); clean=np.array([q['y']==0 and q['short'] and q['src'] not in('wild_regular','v2_languages') for q in r])
at=float(np.quantile(b.decision_function(S)[clean],.998))  # about 0.2% of harmless practice prompts score above it
d=dict(word_weight=round(float(b.coef_[0][0]),5),model_weight=round(float(b.coef_[0][1]),5),bias=round(float(b.intercept_[0]),5),block_at=round(at,3)); print(d)
(OUT/'blend.json').write_text(json.dumps(d)+'\n',encoding='utf-8',newline='\n')
