"""Generate or check a single deterministic public fixture. Never use these bytes for another object."""
import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"python"))
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from example import open_pairs,exchange
from live import Endpoint, Identity, Session

def H(b):
    return hashlib.sha256(b).digest()
def label(s):
    return H(b"QGL1/public-vector/"+s.encode())
def need(x):
    if not x:
        raise ValueError("Vector mismatch")

def reference():
    key,u,v,q,tx=[label(name) for name in ("K","U","V","challenge","operation")]
    w=bytes(a^b^c for a,b,c in zip(key,u,v))
    nonce=label("nonce")[:12]
    body=b"Public example. No confidential content."
    ids={r:Identity.from_seed(label(r)) for r in "ABW"}
    pins={r:ids[r].public for r in ids}
    roster=H(b"QGL1/pins"+pins["A"]+pins["B"]+pins["W"])
    header=b"QGL1"+tx+roster+nonce+len(body).to_bytes(4,"big")
    env=header+AESGCM(key).encrypt(nonce,body,header)
    h=H(env)
    labels=["AB","AW","BW","WA","WB","AW","AB","BW","WA","WB","BA"]
    payloads=[v+env,w,b"",q,q,q,q+u,q,q,q+w,q]
    messages=[b"QGL1"+bytes([i])+h+value for i,value in enumerate(payloads,1)]
    captured=[]
    seal=Session.seal
    def capture(session,data,final=False):
        captured.append((data,final))
        return seal(session,data,final)
    with patch('live.token_bytes',side_effect=[key,u,v,nonce,q]),patch.object(Session,"seal",capture):
        nodes={r:Endpoint(r,ids[r],pins,tx,body if r=="A" else None) for r in "ABW"}
        open_pairs(nodes)
        for i in range(1,12):
            if i in (6,8,9):
                r=labels[i-1][0]
                ticket=b"QGL1/approve"+r.encode()+roster+tx+h+q
                need(ticket==nodes[r].review())
                nodes[r].approve(ticket)
            exchange(nodes,i)
        need(nodes["B"].take()==body)
    need(captured==[(m,i>=6) for i,m in enumerate(messages,1)])
    return {"warning":"Public test data only. This vector contains every share and key.",
            "pins":{r:k.hex() for r,k in pins.items()},
            "values":{k:val.hex() for k,val in dict(key=key,U=u,V=v,W=w,challenge=q,tx=tx,
                nonce=nonce,body=body,roster=roster,header=header,envelope=env,H=h).items()},
            "contexts":{p:(b"QGL1"+p.encode()+roster+tx).hex() for p in ("AB","AW","BW")},
            "messages":[dict(step=i,route=labels[i-1],final=i>=6,data=m.hex()) for i,m in enumerate(messages,1)]}

if __name__=="__main__":
    data=reference()
    path=ROOT/"tests/vector.json"
    if sys.argv[1:]==["--write"]:
        with path.open("x",encoding="utf-8") as file:
            json.dump(data,file,indent=2)
    need(json.loads(path.read_bytes())==data)
    print("PASS | all 11 application records, local approval bindings and object recovery")

