"""Run local checks with Python's native PQ provider and Node.js. Writes only to a new directory."""
from pathlib import Path
import subprocess,sys,json,platform,hashlib,time,datetime,re
import cryptography

root=Path(__file__).resolve().parents[1]
def check(ok,why):
    if not ok:
        raise ValueError(why)
def run(out):
    out.mkdir(parents=True,exist_ok=False)
    env=dict(system=platform.system(),python=platform.python_version(),cryptography=cryptography.__version__,
             node=subprocess.check_output(["node","--version"],text=True).strip())
    cases={"python":[sys.executable,"-B","tests/test_live.py"],
           "node":["node","--test","--test-reporter=tap","tests/local.mjs"],
           "policy":[sys.executable,"-B","tests/lifecycle.py"],
           "vector_python":[sys.executable,"-B","tests/vector.py"],
           "vector_js":["node","tests/vector.mjs"],
           "demo":[sys.executable,"-B","python/example.py"],
           "matrix":[sys.executable,"-B","tools/matrix.py"]}
    index={}
    for key,argv in cases.items():
        started=datetime.datetime.now(datetime.timezone.utc).isoformat()
        start=time.monotonic()
        result=subprocess.run(argv,cwd=root,capture_output=True,timeout=120)
        raw=(result.stdout+result.stderr).decode("utf-8").replace("\r\n","\n")
        raw=raw.replace(str(root),"<release>").replace(str(Path.home()),"<home>")
        log=out/(key+".txt")
        with log.open("x",encoding="utf-8",newline="\n") as f:
            f.write(raw)
        index[key]=dict(exit=result.returncode,utc=started,seconds=time.monotonic()-start,
                        sha256=hashlib.sha256(log.read_bytes()).hexdigest())
        check(result.returncode==0,key)
        if key=="python":
            check(re.search(r"^Ran 18 tests in ",raw,re.M) and raw.strip().endswith("OK"),key)
        if key=="node":
            check(all(re.search("^# "+k+" "+str(v)+"$",raw,re.M) for k,v in
                      [("pass",7),("tests",7),("fail",0),("skipped",0),("cancelled",0),("todo",0)]),key)
        if key=="demo":
            check("Denied" in raw and "Delivered 1063" in raw,key)
        if key=="matrix":
            m=json.loads(raw)["totals"]
            check(m["placements"]==28 and m["blocked"]==168 and m["recoveries"]==84,key)
        print(key,"PASS")
    with (out/"runs.json").open("x",encoding="utf-8") as f:
        json.dump({"host":env,"checks":index},f,indent=2)

if __name__=="__main__":
    run(Path(sys.argv[1]))

