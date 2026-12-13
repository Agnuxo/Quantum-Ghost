"""Synthetic fixtures only. Do not expose this trusted, local test harness to a network."""
import json,sys,platform
from pathlib import Path
import cryptography
from hashlib import sha256
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"python"))
from live import Identity,Endpoint,Rejected

def dispatch(q):
    global identity,ep
    op=q["op"]
    if op=="identity":
        if ep is not None:
            ep.abort()
        identity=Identity.generate()
        ep=None
        return dict(pub=identity.public.hex(),system=platform.system(),python=platform.python_version(),
                    cryptography=cryptography.__version__)
    data=bytes.fromhex(q["hex"]) if "hex" in q else None
    if op=="init":
        ep=Endpoint(q["role"],identity,{k:bytes.fromhex(v) for k,v in q["pins"].items()},
                    bytes.fromhex(q["id"]),data)
    elif op=="handshake":
        output=ep.handshake(q["peer"],q["action"],data)
        return {"hex":output.hex()} if output is not None else {}
    elif op=="policy":
        # Explicit test-only approval of disposable objects by the harness.
        ticket=ep.review()
        if q["alter"]:
            ticket=ticket[:-1]+bytes([ticket[-1]^1])
        ep.approve(ticket)
        return {"approval":sha256(ticket).hexdigest()}
    elif op=="send":
        return {"hex":ep.send(q["step"]).hex()}
    elif op=="receive":
        ep.receive(q["step"],data)
    elif op=="take":
        result=ep.take()
        return dict(length=len(result),sha256=sha256(result).hexdigest(),state=ep.state)
    elif op=="status":
        return dict(state=ep.state)
    else:
        raise ValueError("Unexpected local command")
    return {}

identity=ep=None
for line in sys.stdin:
    try:
        answer=dispatch(json.loads(line))
    except Rejected:
        answer={"rejected":True,"state":ep.state if ep else "failed"}
    print(json.dumps(answer),flush=True)

