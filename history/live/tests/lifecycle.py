"""Finite reference model of one serialized QGL1 operation.
This checks authorization logic in an abstraction, not the implementation or its cryptography.
Francisco Angulo de Lafuente (Agnuxo), 2026. MIT.
"""
from collections import deque,Counter
from dataclasses import dataclass,replace
import json

@dataclass(frozen=True)
class State:
    step:int=0
    votes:int=0
    terminal:str=""
    grants:int=0
    reads:int=0

EVENTS=("advance","deny","expire","missing","invalid","read","approveA","approveB","approveW")
READY={"A":(4,5,1),"B":(7,7,2),"W":(8,8,4)}

def transition(s,event,require_w=True):
    if s.terminal:
        return s
    def fail():
        return replace(s,terminal="abort")
    if event.startswith("approve"):
        lo,hi,flag=READY[event[-1]]
        if not lo<=s.step<=hi or s.votes & flag:
            return fail()
        return replace(s,votes=s.votes|flag)
    if event=="advance":
        step=s.step+1
        if step>11 or (step==6 and not (s.votes&1)) or (step==8 and not (s.votes&2)):
            return fail()
        if require_w and step==9 and not (s.votes&4):
            return fail()
        return replace(s,step=step,grants=s.grants+int(step==10))
    if event=="read" and s.step==11:
        return replace(s,terminal="read",reads=s.reads+1)
    return fail()

def violation(s):
    if s.grants>1 or s.reads>1:
        return "multiple outputs"
    if s.grants and s.votes!=7:
        return "missing approval"
    if s.reads and (s.step!=11 or s.grants!=1):
        return "early read"
    return None

def explore(require_w):
    queue=deque([(State(),[])])
    seen={State()}
    danger=[]
    edges=0
    while queue:
        s,seq=queue.popleft()
        if violation(s):
            danger.append(seq)
        for event in EVENTS:
            t=transition(s,event,require_w)
            edges+=1
            if s.terminal and t!=s:
                raise RuntimeError("Terminal mutation")
            if t not in seen:
                queue.append((t,seq+[event]))
                seen.add(t)
    return dict(states=len(seen),edges=edges,terminals=dict(Counter(s.terminal or "active" for s in seen)),
                violations=len(danger),shortest_counterexample=danger[0] if danger else None)

if __name__=="__main__":
    good,bad=explore(True),explore(False)
    if good["violations"] or not good["terminals"].get("read") or not bad["violations"]:
        raise RuntimeError("Verification or negative control failed")
    print(json.dumps(dict(profile=good,without_custodian_gate=bad),indent=2))

