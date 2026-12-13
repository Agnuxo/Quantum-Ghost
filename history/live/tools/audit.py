"""Compare registered scenarios to actual API event records. No secret values required."""
import json,sys
from pathlib import Path
from matrix import verify

def require(test,where):
    if not test:
        raise ValueError(where)

def audit(root):
    matrix=verify(root)
    targets={"denyA":[6,"send","A",5],"denyB":[8,"send","B",7],"denyW":[9,"send","W",8],
             "staleW":[9,"policy","W",8],"tamper":[10,"receive","B",9],"replay":[5,"receive","B",5]}
    summary={k:0 for k in targets}
    total=0
    table=["","AB","AW","BW","WA","WB","AW","AB","BW","WA","WB","BA"]
    for folder in ["windows","linux"]:
        for name in json.loads((root/folder/"index.json").read_bytes()):
            obj=json.loads((root/folder/name).read_bytes())
            for row in obj['runs']:
                completed=0
                sequence=[]
                for event in row["events"]:
                    op=event["op"]
                    if event["ok"] and op=="receive":
                        completed+=1
                        require(event["at"]==completed and event["role"]==table[completed][1],name)
                    if not event["ok"]:
                        sequence.append([event['at'],op,event['role'],completed])
                if row["mode"]=="clean":
                    require(sequence==[[11,"take","B",11]],name)
                    total+=1
                    continue
                target=targets[row["mode"]]
                require(sequence[0]==target==row["observed"]==row["expected"],name)
                require(len(sequence)==2 and sequence[1][1]=="take",name)
                summary[row["mode"]]+=1
    require(total==84 and set(summary.values())=={28},"coverage")
    return {"actual_matches":summary,"targets":targets,"verified_second_read_rejections":total,
            "audit_run":matrix,"scope":"Fresh instrumented replication. Do not pool with the initial evidence."}

if __name__=="__main__":
    print(json.dumps(audit(Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/'evidence/audit'),indent=2))

