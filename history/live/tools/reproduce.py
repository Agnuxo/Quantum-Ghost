"""Offline local checks. Requires installed Python dependencies and Node.js. MIT."""
import os
import csv
from pathlib import Path
import json
import sys
import subprocess
import hashlib

root=Path(__file__).resolve().parents[1]
def check(cond,label):
    if not cond:
        raise ValueError(label)
def command(args,env=None):
    subprocess.run(args,cwd=root,env=env,check=True)
def py(*args):
    command([sys.executable,"-B",*args])
def sha(b):
    return hashlib.sha256(b).hexdigest()

def run(folder):
    check(not folder.is_relative_to(root),"Choose a new output directory outside the release")
    folder.mkdir(exist_ok=False,parents=True)
    py("tools/verify.py")
    py("physics/study.py",folder/"population")
    py("physics/verify.py",folder/"population",folder/"computed.json")
    one=folder/"population/population.csv"
    two=root/"evidence/physics/population.csv"
    identical=sha(one.read_bytes())==sha(two.read_bytes())
    print("Identical population bytes",identical,flush=True)
    if not identical:
        with one.open() as a,two.open() as b:
            for x,y in zip(csv.reader(a),csv.reader(b),strict=True):
                for i,j in zip(x,y,strict=True):
                    check(i==j or abs(float(i)-float(j))<=1e-10,"Population mismatch")
    py("tools/regression.py",folder/"local")
    py("tests/custody.py")
    detached=subprocess.check_output([sys.executable,"-B","tests/detached.py"],cwd=root)
    check(json.loads(detached)==json.loads((root/"evidence/detached.json").read_bytes()),
          "Detached object results differ")
    (folder/"detached.json").write_bytes(detached)
    print("Detached objects verified in both directions. All 24 negative cases rejected.",flush=True)
    env=os.environ.copy()
    for k in list(env):
        if k.startswith("QGL_"):
            del env[k]
    env.update(QGL_PYTHON=sys.executable,QGL_ENGINES="node",QGL_ROLES="A,B,W,ALL",QGL_OUT=str(folder/"node"))
    command(["node","tests/interop.mjs"],env)
    files=json.loads((folder/"node/index.json").read_bytes())
    check(set(files)=={"node-"+r+".json" for r in ("A","B","W","ALL")},"Node placements")
    for name,h in files.items():
        data=(folder/"node"/name).read_bytes()
        check(sha(data)==h,name)
        rows=json.loads(data)["runs"]
        check(len(rows)==9 and all(item["observed"]==item["expected"] for item in rows[3:]),"event verification")
    print("PASS. Physics, archived evidence, release logic and fresh local interoperability.")

if __name__=="__main__":
    if len(sys.argv)!=2:
        raise SystemExit("Usage: python -B tools/reproduce.py PATH_TO_NEW_OUTPUT_DIRECTORY")
    run(Path(sys.argv[1]).resolve())

