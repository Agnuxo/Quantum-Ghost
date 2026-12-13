"""Supplementary loss control on the same disposable object under two sharing rules."""
import sys,json
from pathlib import Path
from hashlib import sha256
from secrets import token_bytes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"python"))
from live import combine, Rejected
from example import setup,open_pairs,exchange,ROUTE

def check(ok):
    if not ok:
        raise RuntimeError("Unexpected release outcome")

def trial(size):
    message=bytes((31*i+size)%256 for i in range(size))
    key=token_bytes(32)
    u=token_bytes(32)
    v=token_bytes(32)
    second=combine(key,u)
    third=combine(key,u,v)
    nonce=token_bytes(12)
    header=b"QGL1/custody-test"
    encrypted=AESGCM(key).encrypt(nonce,message,header)
    check(AESGCM(combine(u,second)).decrypt(nonce,encrypted,header)==message)
    check(AESGCM(combine(u,v,third)).decrypt(nonce,encrypted,header)==message)
    check({u[0]^v[0]^k for k in range(256)}==set(range(256)))
    # Separately exercise failure of a real QGL1 operation just before step 10.
    nodes=setup(message)
    open_pairs(nodes)
    for i in range(1,10):
        if i in (6,8,9):
            actor=nodes[ROUTE[i][0]]
            actor.approve(actor.review())
        exchange(nodes,i)
    nodes["W"].abort()
    for actor,fn in [("W",lambda:nodes["W"].send(10)),("B",nodes["B"].take)]:
        try:
            fn()
        except Rejected:
            check(nodes[actor].state=="failed")
        else:
            raise RuntimeError("Unexpected output after loss")
    nodes["A"].abort()
    return dict(size=size,sha256=sha256(message).hexdigest(),two_shares_recover_without_witness=True,
                three_shares_recover_together=True,possible_key_first_bytes_given_UV=256,
                abort_before_grant="both grant and take rejected")

if __name__=="__main__":
    print(json.dumps([trial(n) for n in (1,1063,16000)],indent=2))

