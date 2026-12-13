"""Reproduce the two scoped symbolic checks and deliberately weakened controls. MIT.
Francisco Angulo de Lafuente • run with a ProVerif 2.05 executable path as the first argument.
"""
from pathlib import Path
import tempfile,sys,subprocess,re,json

here=Path(__file__).parent
def run(path):
    p=subprocess.run([sys.argv[1],str(path)],capture_output=True,timeout=150)
    if p.returncode:raise ValueError("ProVerif execution failed")
    results=[x.strip() for x in p.stdout.decode(errors="replace").splitlines() if x.startswith("RESULT ")]
    if not results: raise ValueError("No verification outcomes")
    return results

if __name__=="__main__":
    report={"tool":"ProVerif 2.05","scope":"Two separate idealised models. Public adversarial network, no corruption queries."}
    for model,n in (("channel",5),("release",6)):
        path=here/(model+".pv")
        answers=run(path)
        if len(answers)!=n or any(not x.endswith("is true.") for x in answers[:-1]) or not answers[-1].endswith("is false."):
            raise ValueError(model)
        report[model]=answers
    src=(here/"release.pv").read_text()
    with tempfile.TemporaryDirectory() as temp:
        for label,weak,idx in (
            ("omit_both_B_checks",src.replace("if verify(vb,pub(kb))=(b,z) then","").replace("if verify(vb2,pub(kb))=(b,z) then",""),1),
            ("disclose_wrapping_key",src.replace("event wrapped(c2);","event wrapped(c2); out(net,c1);"),4),
            ("omit_second_grant",src.replace("if verify(g2,pub(k2))=(w2,z) then",""),3)):
            f=Path(temp)/"control.pv"
            f.write_text(weak)
            out=run(f)[idx]
            if not out.endswith("is false."):raise ValueError(label)
            report[label]=out
    print(json.dumps(report,indent=2))
