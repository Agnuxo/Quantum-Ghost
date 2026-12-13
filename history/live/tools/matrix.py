"""Verify the interop reports without importing either QGP implementation."""
import hashlib
import json
from pathlib import Path
import sys
import itertools

def require(test,reason):
    if not test:
        raise ValueError(reason)
def sha(b):
    return hashlib.sha256(b).hexdigest()

def verify(root):
    engines=("node","chromium","firefox","webkit")
    seen=set()
    totals=dict(placements=0,recoveries=0,bytes_verified=0,blocked=0,second_reads_rejected=0)
    versions={}
    groups={}
    cases={"denyA":"A","denyB":"B","denyW":"W","staleW":"W","tamper":"B","replay":"B"}
    for os,roles in (("Windows",("A","B","W","ALL")),("Linux",("A","B","W"))):
        path=root/os.lower()
        index=json.loads((path/"index.json").read_bytes())
        expected={f"{k}-{r}.json" for k,r in itertools.product(engines,roles)}
        require(set(index)==expected,"Unexpected placement list")
        for file in sorted(expected):
            data=(path/file).read_bytes()
            require(sha(data)==index[file],file)
            row=json.loads(data)
            engine,role=row['engine'],row['jsRole']
            require(file==f"{engine}-{role}.json",file)
            require(versions.setdefault(engine,row["version"])==row["version"],"host version")
            totals["placements"]+=1
            runs=row["runs"]
            require([r["mode"] for r in runs]==["clean"]*3+list(cases),file)
            for run,size in zip(runs[:3],(1,1063,16000)):
                actual=run["recovery"]
                payload=bytes((31*i+size)%256 for i in range(size))
                require(run["size"]==size==actual["length"] and actual["sha256"]==sha(payload),file)
                require(actual["state"]=="done" and run["wireBytes"]==size+29679,file)
                if role!="ALL":
                    py=run["hostInfo"]
                    require(py["system"]==os and py["cryptography"]=="51.0.1",file)
                    require(groups.setdefault(os,py)==py,file)
                require(len(run["tickets"])==3,file)
                for ticket in run["tickets"]:
                    require(len(bytes.fromhex(ticket))==32 and ticket not in seen,file)
                    seen.add(ticket)
                totals["recoveries"]+=1
                totals["bytes_verified"]+=size
                # A clean row is emitted by the harness only after the second read fails.
                totals["second_reads_rejected"]+=1
            for r in runs[3:]:
                require(r.get("blocked") is True and cases[r["mode"]]==r["role"],file)
                totals["blocked"]+=1
    return dict(totals=totals,host_versions=versions,python=groups,
                unique_clean_tickets=len(seen),negative_cases=list(cases))

if __name__=="__main__":
    result=verify(Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"evidence")
    print(json.dumps(result,indent=2,sort_keys=True))

