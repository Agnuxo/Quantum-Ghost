"""Reference local enrollment policy for QGL2. MIT. Francisco Angulo de Lafuente.
The authority key and the non-rollback epoch floor must come from outside this package.
"""
from quorum import H,ROLES,exact,need,roster,u32,verify,Identity,Rejected
from cryptography.exceptions import InvalidSignature

def message(epoch,pins,expiry):
    need(type(expiry) is int and 0<expiry<2**64)
    return b"QGL2/directory"+u32(epoch)+expiry.to_bytes(8,"big")+roster(epoch,pins)

class Directory:
    def __init__(self,authority,floor,clock):
        self.authority=exact(authority,1952)
        self.floor=floor
        self.clock=clock
        self.now=clock()
        self.current=None
        self.expiry=0

    def install(self,epoch,pins,expiry,signature):
        # The host must persist the maximum epoch atomically before using new keys.
        need(epoch>self.floor and self.now<=self.clock()<expiry)
        verify(self.authority,signature,message(epoch,pins,expiry))
        self.current=roster(epoch,pins)
        self.floor=epoch
        self.expiry=expiry
        self.now=self.clock()

    def __call__(self,root):
        t=self.clock()
        if t<self.now or t>=self.expiry:self.current=None
        self.now=t
        return self.current is not None and root==self.current

    def revoke(self):
        self.current=None

def test():
    n=[1000]
    root=Identity.generate()
    policy=Directory(root.public,0,lambda:n[0])
    ids={r:[Identity.generate(),Identity.generate()] for r in ROLES}
    pins={r:[k.public for k in ids[r]] for r in ROLES}
    s=root._sign(message(1,pins,1100))
    policy.install(1,pins,1100,s)
    old=roster(1,pins)
    need(policy(old))
    changed={r:list(z) for r,z in pins.items()}
    changed["B"][1]=Identity.generate().public
    count=0
    for args in [(1,pins,1100,s),(2,changed,1100,s),(2,pins,1200,s),(2,changed,1100,ids['B'][0]._sign(message(2,changed,1100)))]:
        try:policy.install(*args)
        except (InvalidSignature,Rejected):count+=1
    need(count==4)
    policy.install(2,changed,1100,root._sign(message(2,changed,1100)))
    need(not policy(old) and policy(roster(2,changed)))
    policy.revoke()
    need(not policy(roster(2,changed)))
    policy.install(3,pins,1100,root._sign(message(3,pins,1100)))
    n[0]=1100
    need(not policy(roster(3,pins)))
    n[0]=1001
    need(not policy(roster(3,pins)))
    policy.install(4,pins,1200,root._sign(message(4,pins,1200)))
    n[0]=1000
    need(not policy(roster(4,pins)))
    # An unrevoked copy of the complete signing credential is indistinguishable.
    from secrets import token_bytes
    seed=token_bytes(32)
    genuine,clone=Identity.from_seed(seed),Identity.from_seed(seed)
    statement=b"synthetic approval control"
    verify(genuine.public,clone._sign(statement),statement)
    print("PASS directory enrollment, stale epoch, key and expiry edits, authority, rotation, local revocation, deadline and clock rollback")
    print("LIMIT full credential copy accepted in isolated signature control")
if __name__=="__main__":test()
