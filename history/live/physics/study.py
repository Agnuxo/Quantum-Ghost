"""Exhaustive live-input simulation. Francisco Angulo de Lafuente, 2026. MIT."""
import csv
from datetime import datetime, timezone
from hashlib import sha256
import itertools
import json
from pathlib import Path
import platform
import sys
import time
import numpy as np
from quantum import (AM, MB, I, H, X, Z, tensor, initial, leg, apply, reduced,
                     distance, validate, require)

ROOT = Path(__file__).resolve().parents[1]
LOCK = "fa57400a7110bc8ebf44415d7d3bdffeb98942c3c43e074de54f52b9c4b5a95d"
TOL = 1e-10
PROFILES = {"ideal":[0,0,0,0],"mild":[0.005,0.002,0.01,0.005],
            "stress":[0.04,0.01,0.06,0.02],"loss_only":[0,0,0.03,0]}
VIEWS = {"A":(0,),"B":(1,),"M":(2,),"AB":(0,1),"AM":(0,2),"BM":(1,2)}
XM,ZB,CZ = tensor(I,I,X),tensor(I,Z,I),MB["Z"]
BASIS = tensor(H,H,H)
PARITY = np.array([i.bit_count()%2 for i in range(8)])
def digest(path):
    return sha256(path.read_bytes()).hexdigest()

def preflight():
    r=ROOT/"research"
    require((r/"registration.json").exists() and digest(r/"registration.json")==LOCK, "Registration changed")
    require(json.loads((r/"lock.json").read_text())["sha256"]==LOCK, "Lock mismatch")
    require(json.loads((ROOT/"physics/profiles.json").read_bytes())==PROFILES,"Profiles changed")
    require(digest(ROOT/"physics/quantum.py")=="aed3e8e4106fba660bf2162786a65dd35bb1546233c1a0502f8eca090ad6db91","Source changed")

def path(bit,x,y,noise):
    state=apply(initial("phase",bit,"pair"),AM)
    yield state
    for pos in (3,2,1,0):
        a,b=(x>>pos)&1,(y>>pos)&1
        if a:
            state=apply(state,XM)
        yield state
        state=leg(state,noise,False)
        yield state
        if b:
            state=apply(state,ZB)
        yield state
        if b:
            state=apply(state,CZ)
        yield state
        state=leg(state,noise,False)
        yield state
        if a:
            state=apply(state,XM)
        yield state

def direct(c):
    v=np.zeros(8)
    v[0],v[7]=1,(-1)**c
    return np.outer(v,v)/2

def score(rho,target,e):
    raw=np.diag(apply(rho,BASIS)).real
    flip=np.array([[1-e,e],[e,1-e]])
    dist=tensor(flip,flip,flip)@raw
    return float(sum(dist[PARITY==target]))

def bent(z):
    return ((z>>3)&(z>>2)&1)^((z>>1)&z&1)

def measure(x,y,name):
    p,d,l,e=PROFILES[name]
    ip=(x&y).bit_count()%2
    worst={key:0. for key in VIEWS}
    equality=0.
    distances=[]
    for i,(r0,r1) in enumerate(zip(path(0,x,y,PROFILES[name]),path(1,x,y,PROFILES[name]),strict=True)):
        validate(r0,TOL)
        validate(r1,TOL)
        if name=="ideal":
            for key,subset in VIEWS.items():
                worst[key]=max(worst[key],distance(reduced(r0,subset),reduced(r1,subset)))
            distances.append(distance(r0,r1))
        if i==24:
            final=r0,r1
    require(i==24,"Path length")
    cond=[score(state,c^ip,e) for c,state in enumerate(final)]
    clean=[score(direct(c^ip),c^ip,e) for c in (0,1)]
    if name=="ideal":
        equality=max(distance(r,direct(c^ip)) for c,r in enumerate(final))
        require(equality<TOL and max(worst.values())<=TOL and min(distances)>=1-TOL,"Ideal invariant failed")
    # Same-slot classical parity, with two uniformly shared masks and private x sent bitwise.
    classical=0
    for c,u,v in itertools.product((0,1), repeat=3):
        m=c^u^v
        b=v
        for bit in (3,2,1,0):
            received=(x>>bit)&1
            b ^= received & ((y>>bit)&1)
        classical+=int((u^m^b)==(c^ip))
    expected=(1+(1-p)**8*(1-2*d)**8*(1-2*e)**3)/2
    require(max(abs(a-expected) for a in cond)<TOL,"Noise equation mismatch")
    delivery=(1-l)**8
    return dict(profile=name,x=x,y=y,ip=ip,score_c0=cond[0],score_c1=cond[1],delivery=delivery,
                per_attempt=delivery*sum(cond)/2,direct_given_inputs=sum(clean)/2,
                ideal_classical_live=classical/8,isolated_bent_win=int((bent(x)^bent(y))==ip),
                **{"max_D_"+k:(v if distances else "") for k,v in worst.items()},
                min_global_D=min(distances) if distances else "",ideal_direct_distance=equality if distances else "")

def write(path,obj):
    with path.open("x",encoding="utf-8",newline="\n") as out:
        json.dump(obj,out,indent=2,sort_keys=True)
        out.write("\n")

def run(dest):
    preflight()
    dest.mkdir(parents=True,exist_ok=False)
    start=time.monotonic()
    write(dest/"environment.json",dict(utc=datetime.now(timezone.utc).isoformat(),os=platform.system(),
          version=platform.release(),architecture=platform.machine(),python=platform.python_version(),
          numpy=np.__version__,seed_label=20261212,random_draws=0,command="python -B physics/study.py NEW_FOLDER",
          preregistration=LOCK,source_sha256=digest(Path(__file__))))
    try:
        table=dest/"population.csv"
        with table.open("x",encoding="utf-8",newline="") as stream:
            for j,(name,x,y) in enumerate(itertools.product(PROFILES,range(16),range(16))):
                row=measure(x,y,name)
                if j==0:
                    out=csv.DictWriter(stream,fieldnames=row,lineterminator="\n")
                    out.writeheader()
                out.writerow(row)
        write(dest/"receipt.json",dict(id="PH+NS",status="complete",sha256=digest(table),
              environment=digest(dest/"environment.json"),seconds=time.monotonic()-start,rows=j+1))
        print("Population recorded",j+1,digest(table))
    except BaseException as exc:
        write(dest/"failure.json",dict(step="simulation",kind=type(exc).__name__,status="failed"))
        raise

if __name__=="__main__":
    run(Path(sys.argv[1]))

