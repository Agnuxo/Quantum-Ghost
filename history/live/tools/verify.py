"""Verify the shipped hashes and cross-check evidence with the standard library only."""
import hashlib
import json
from pathlib import Path
import sys
import subprocess
from audit import audit
from matrix import verify
ROOT=Path(__file__).resolve().parents[1]

def check(x,reason):
    if not x:
        raise ValueError(reason)
def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()
def load(path):
    return json.loads(path.read_bytes())
def main():
    seen=set()
    manifest=ROOT/"SHA256SUMS.txt"
    for line in manifest.read_text(encoding="utf-8").splitlines():
        h,key=line.split("  ",1)
        p=(ROOT/key).resolve()
        check(p.is_relative_to(ROOT) and p not in seen and p.is_file(),key)
        check(digest(p)==h,key)
        seen.add(p)
    found={item.resolve() for item in ROOT.rglob('*') if item.is_file() and item!=manifest
           and not set(item.relative_to(ROOT).parts).intersection({'.git','node_modules','__pycache__'})}
    check(seen==found,"Manifest differs from file inventory. Use a fresh extraction.")
    print("Release digests verified",len(seen),"(unsigned)")
    d=ROOT/"evidence"
    stats=verify(d)
    check(stats==load(d/"regression/matrix.txt"),"matrix summary")
    observed=audit(d/"audit")
    check(observed==load(d/"audit/rejection-trace.json"),"event summary")
    check(stats==observed["audit_run"],"replication coverage")
    for test,item in load(d/"regression/runs.json")["checks"].items():
        check(item["exit"]==0 and item["sha256"]==digest(d/"regression"/(test+".txt")),test)
    got=subprocess.check_output([sys.executable,"-B",str(ROOT/"physics/verify.py"),str(d/"physics")])
    check(json.loads(got)==load(d/"audit/numeric.json"),"numeric audit")
    original=load(d/"physics-summary.json")
    check(all(json.loads(got)[k]==v for k,v in original.items()),"initial summary")
    model=subprocess.check_output([sys.executable,"-B",str(ROOT/"tests/lifecycle.py")])
    check(json.loads(model)==load(d/"regression/policy.txt"),"lifecycle")
    for row in load(d/"audit/custody.json"):
        check(row["two_shares_recover_without_witness"] and row["three_shares_recover_together"] and
              row["abort_before_grant"]=="both grant and take rejected","custody control")
    print("Game, release model, conformance logs and instrumented replication verified.")

if __name__=="__main__":
    main()

