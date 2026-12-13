"""Independent finite certificate. Standard library only, no simulator imports.
Francisco Angulo de Lafuente (Agnuxo), 2026. MIT.
"""
import json,csv,math,sys
from itertools import product
from fractions import Fraction as F
from pathlib import Path
from hashlib import sha256
from statistics import fmean

def check(ok,why):
    if not ok:
        raise ValueError(why)
def close(value,target):
    check(math.isclose(float(value),float(target),abs_tol=1e-10,rel_tol=0),f"Expected {target}")
def sha(p):
    return sha256(p.read_bytes()).hexdigest()

def branches(x,y):
    i,j,s=0,7,0
    yield i,j,s
    for bit1,bit2 in zip(format(x,"04b"),format(y,"04b")):
        i ^= int(bit1)
        j ^= int(bit1)
        yield i,j,s
        yield i,j,s
        if bit2=="1":
            s ^= ((i>>1)^(j>>1))&1
        yield i,j,s
        if bit2=="1":
            s ^= int(i%4==3)^int(j%4==3)
        yield i,j,s
        yield i,j,s
        i ^= int(bit1)
        j ^= int(bit1)
        yield i,j,s

def certificate():
    # Build H_16 by Sylvester recursion, independently of popcount.
    H=[[1]]
    for _ in range(4):
        H=[r+r for r in H]+[r+[-x for x in r] for r in H]
    for i,j in product(range(16),repeat=2):
        check(sum(a*b for a,b in zip(H[i],H[j]))==16*int(i==j),"orthogonality")
    # Optimize the opposite sign function pointwise by absolute values.
    best=0
    count=0
    for response in product((-1,1),repeat=16):
        row=list(response)
        for offset in (1,2,4,8):
            for i in range(16):
                if not i&offset:
                    row[i],row[i+offset]=row[i]+row[i+offset],row[i]-row[i+offset]
        norm=sum(map(abs,row))
        if norm>best:
            count,best=0,norm
        count+=int(norm==best)
    check(best==64,"classical optimum")
    return H,(256+best)//2,count

def verify(src):
    rec=json.loads((src/"receipt.json").read_bytes())
    check(rec["status"]=="complete" and rec["sha256"]==sha(src/"population.csv"),"raw hash")
    check(rec["environment"]==sha(src/"environment.json"),"environment")
    env=json.loads((src/"environment.json").read_bytes())
    check(env["source_sha256"]==sha(Path(__file__).with_name("study.py")),"simulator source")
    check(env["preregistration"]=="fa57400a7110bc8ebf44415d7d3bdffeb98942c3c43e074de54f52b9c4b5a95d","plan digest")
    check(sha(Path(__file__).resolve().parents[1]/"research/registration.json")==env["preregistration"],"registration")
    params={"ideal":(0,0,0,0),"mild":(5,2,10,5),"stress":(40,10,60,20),"loss_only":(0,0,30,0)}
    with (src/"population.csv").open("r",encoding="utf-8",newline="") as file:
        data=list(csv.DictReader(file))
    check(rec["rows"]==len(data)==1024,"population size")
    check(set((r["profile"],int(r["x"]),int(r["y"])) for r in data)==set(product(params,range(16),range(16))),"keys")
    H,maximum,count=certificate()
    rates={}
    for name,p in params.items():
        prob,dephase,loss,e=(F(a,1000) for a in p)
        error=F(0)
        for q in [prob/2]*8+[dephase]*8+[e]*3:
            error=error*(1-q)+(1-error)*q
        success=(1-loss)**8*(1-error)
        cells=[r for r in data if r['profile']==name]
        for r in cells:
            x,y=int(r["x"]),int(r["y"])
            f=int(H[x][y]<0)
            check(f==int(r["ip"]),"target")
            close(r["score_c0"],1-error)
            close(r["score_c1"],1-error)
            close(r["delivery"],(1-loss)**8)
            close(r["per_attempt"],success)
            close(r["direct_given_inputs"],(1+(1-2*e)**3)/2)
            close(r["ideal_classical_live"],1)
            if name=="ideal":
                seq=list(branches(x,y))
                check(len(seq)==25 and all(i^j==7 for i,j,_ in seq),"subset visibility")
                check(seq[-1]==(0,7,f),"terminal")
                for c,z in product((0,1),range(8)):
                    i,j,s=seq[-1]
                    amplitude=(-1)**((i&z).bit_count())+(-1)**((j&z).bit_count()+s+c)
                    check(amplitude**2==4*int(z.bit_count()%2==c^f),"readout")
                for wires in ("A","B","M","AB","AM","BM"):
                    close(r["max_D_"+wires],0)
                close(r["min_global_D"],1)
                close(r["ideal_direct_distance"],0)
        check(sum(int(r["isolated_bent_win"]) for r in cells)==maximum,"attainment")
        rates[name]={"per_attempt":fmean(float(r["per_attempt"]) for r in cells),
                     "conditional":float(1-error),"direct_given_inputs":float((1+(1-2*e)**3)/2),
                     "arrival":float((1-loss)**8)}
    ideals = [r for r in data if r["profile"]=="ideal"]
    delta=rates["ideal"]["per_attempt"]-5/8
    return dict(raw_sha256=rec["sha256"],experiment="EX",verdict="SUPPORTED WITHIN MODEL" if delta>=0.3749999999 else
                ("REFUTED" if delta<=0.37 else "INCONCLUSIVE"),scores=rates,ideal_margin=delta,
                isolated_success=maximum/256,optimal_classical_A_functions=count,ideal_cuts=25*256,
                live_classical=1.0,terminal_direct_distance=max(float(r["ideal_direct_distance"]) for r in ideals),
                maximum_proper_subset_distance=max(float(r["max_D_"+k]) for k in ("A","B","M","AB","AM","BM") for r in ideals),
                minimum_full_distance=min(float(r["min_global_D"]) for r in ideals))

if __name__=="__main__":
    result=verify(Path(sys.argv[1]))
    report=json.dumps(result,indent=2,sort_keys=True)
    if len(sys.argv)>2:
        with Path(sys.argv[2]).open("x",encoding="utf-8",newline="\n") as f:
            f.write(report+"\n")
    print(report)

