"""Replay and check QGL2 measurements with public fixtures. Francisco Angulo de Lafuente. MIT."""
from pathlib import Path
import tempfile,subprocess,sys,json,statistics,itertools
from exercise import check,ROLES
here=Path(__file__).parent
def normalized(r):
    return {'positive':[{k:v for k,v in x.items() if not k.endswith('_ms')} for x in r['positive']],
            'negative':r['negative'],'sharing':r['sharing']}

def algebra():
    # Exhaustive one-bit calculation. Each of the 256 bit positions uses independent pads.
    for role in range(3):
        hist={}
        for s in (0,1):
            values=[(p,q,p^s,r,q^s,r^s)[2*role:2*role+2] for p,q,r in itertools.product((0,1),repeat=3)]
            hist[s]={z:values.count(z) for z in set(values)}
        check(hist[0]==hist[1] and len(hist[0])==4,"single share independence")
    for x,y,c in itertools.product(range(16),range(16),range(2)):
        target=c^((x&y).bit_count()%2)
        b=c
        for bit in (8,4,2,1):
            b^=int(bool(x&bit) and bool(y&bit))
        check(b==target,"live classical control")
    print("PASS one-bit fragment marginals and 512 classical parity cases")
def main():
    algebra()
    archive=json.loads((here/'measurements.json').read_text())
    check(len(archive['positive'])==21 and len(archive['negative'])==176,"coverage")
    check(all(x['expected']==x['observed'] for x in archive['negative']),"negative stages")
    check({x['bytes'] for x in archive['positive']}=={239288},"bytes")
    check({(x['witnesses'],x['payload']) for x in archive['positive']}=={('12',1),('13',1063),('23',4092)},"pairs")
    with tempfile.TemporaryDirectory() as tmp:
        output=Path(tmp)/'new.json'
        subprocess.run([sys.executable,'-B',str(here/'exercise.py'),str(output)],check=True)
        fresh=json.loads(output.read_text())
        check(normalized(archive)==normalized(fresh),"reproduction failure")
    subprocess.run([sys.executable,'-B',str(here/'directory.py')],check=True)
    subprocess.run([sys.executable,'-B',str(here/'regressions.py')],check=True)
    print("PASS QGL2. All scripted outcomes and public vectors agree.")
if __name__=="__main__":main()
