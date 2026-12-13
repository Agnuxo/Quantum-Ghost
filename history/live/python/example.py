"""One in-memory synthetic transaction. All three local decisions are scripted for this fixture.
This file is a driver for the protocol library. Never use automatic approval for real requests.
"""
from hashlib import sha256
from secrets import token_bytes
from live import Endpoint, Identity, PAIRS, ROLES, ROUTE, Rejected


def setup(body, **options):
    ids={r:Identity.generate() for r in ROLES}
    pins={r:i.public for r,i in ids.items()}
    tx=token_bytes(32)
    return {r:Endpoint(r,ids[r],pins,tx,body if r=="A" else None,**options) for r in ROLES}


def open_pairs(nodes):
    for a,b in PAIRS:
        first=nodes[a].handshake(b,"start")
        second=nodes[b].handshake(a,"reply",first)
        third=nodes[a].handshake(b,"confirm",second)
        fourth=nodes[b].handshake(a,"finish",third)
        nodes[a].handshake(b,"accept",fourth)


def exchange(nodes,i):
    a,b=ROUTE[i]
    packet=nodes[a].send(i)
    nodes[b].receive(i,packet)
    return packet


def exercise(allowed):
    fixture=bytes((31*i+1063)%256 for i in range(1063))
    nodes=setup(fixture)
    try:
        open_pairs(nodes)
        for i in range(1,12):
            if i in (6,8,9):
                actor=nodes[ROUTE[i][0]]
                requested=actor.review()
                if i==9 and not allowed:
                    actor.abort()
                    try:
                        actor.send(i)
                    except Rejected:
                        return "Denied at the custodian. No grant emitted."
                    raise RuntimeError("Unexpected release")
                actor.approve(requested)
            exchange(nodes,i)
        message=nodes["B"].take()
        if message!=fixture:
            raise RuntimeError("Wrong result")
        return f"Delivered {len(message)} bytes. SHA-256 {sha256(message).hexdigest()}"
    finally:
        for actor in nodes.values():
            actor.abort()


if __name__=="__main__":
    print(exercise(False))
    print(exercise(True))

