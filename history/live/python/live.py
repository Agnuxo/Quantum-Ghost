"""Quantum Ghost Live, experimental single-object release with a volatile witness.
Francisco Angulo de Lafuente (Agnuxo), 2026. MIT. Use synthetic data only.
"""
from functools import wraps
from hashlib import sha256
from secrets import token_bytes
from threading import Lock
from time import monotonic
from math import isfinite
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from qgp import Session, Identity

ROLES="ABW"
PAIRS=("AB","AW","BW")
ROUTE=("", "AB","AW","BW","WA","WB","AW","AB","BW","WA","WB","BA")
GATE={"A":6,"B":8,"W":9}
MAX=16000
MAGIC=b"QGL1"


class Rejected(Exception):
    """Callers must discard all endpoints and pending network output on failure."""


def need(test):
    if not test:
        raise Rejected("Transaction rejected")


def hash32(data):
    return sha256(data).digest()


def octets(data,size):
    need(type(data) is bytes and len(data)==size)
    return data


def combine(*shares):
    n=0
    for part in shares:
        n ^= int.from_bytes(octets(part,32),"big")
    return n.to_bytes(32,"big")


def atomic(fn):
    @wraps(fn)
    def call(self,*args,**kwargs):
        if not self._lock.acquire(False):
            raise Rejected("Endpoint busy")
        try:
            need(self._state not in ("failed","done"))
            self._time()
            value=fn(self,*args,**kwargs)
            self._time()
            return value
        except Exception:
            self._forget("failed")
            raise Rejected("Transaction rejected") from None
        finally:
            self._lock.release()
    return call


class Endpoint:
    """One local role, one operation. Public methods transport only QGP frames.
    The review and approve methods are local trust decisions, never network commands.
    """
    def __init__(self,role,identity,pins,tx,payload=None,*,ttl=60,clock=monotonic):
        need(role in tuple(ROLES) and isinstance(identity,Identity))
        need(set(pins)==set(ROLES) and all(octets(pins[k],1952) for k in ROLES))
        need(len(set(pins.values()))==3 and identity.public==pins[role])
        need(isinstance(ttl,(int,float)) and 0<ttl<=300)
        self._clock=clock
        self._start=self._last=clock()
        self._deadline=self._start+ttl
        self._lock=Lock()
        self._state="pending"
        self._approved=False
        self._role=role
        self._todo=[i for i in range(1,12) if role in ROUTE[i]]
        self._tx=octets(tx,32)
        self._roster=hash32(MAGIC+b"/pins"+b"".join(pins[k] for k in ROLES))
        self._prefix=MAGIC+self._tx+self._roster
        self._peers={}
        for pair in PAIRS:
            if role in pair:
                other=pair.replace(role,"")
                ctx=MAGIC+pair.encode()+self._roster+self._tx
                self._peers[other]=Session("I" if role==pair[0] else "R",identity,pins[other],ctx)
        self._u=self._v=self._w=self._q=self._h=self._env=self._plain=None
        if role=="A":
            need(type(payload) is bytes and 1<=len(payload)<=MAX)
            key=token_bytes(32)
            self._u,self._v=token_bytes(32),token_bytes(32)
            self._w=combine(key,self._u,self._v)
            nonce=token_bytes(12)
            head=self._prefix+nonce+len(payload).to_bytes(4,"big")
            self._env=head+AESGCM(key).encrypt(nonce,payload,head)
            self._h=hash32(self._env)
        else:
            need(payload is None)

    @property
    def state(self):
        return self._state

    def _time(self):
        now=self._clock()
        need(isfinite(now) and self._last<=now<self._deadline)
        self._last=now

    def _forget(self,state):
        self._u=self._v=self._w=self._q=self._h=self._env=self._plain=None
        for peer in self._peers.values():
            peer.abort()
        self._peers.clear()
        self._state=state

    def abort(self):
        with self._lock:
            if self._state not in ("done","failed"):
                self._forget("failed")

    @atomic
    def handshake(self,peer,action,data=None):
        need(self._state=="pending" and action in ("start","reply","confirm","finish","accept"))
        channel=self._peers[peer]
        if action=="start":
            need(data is None)
            return channel.start()
        return getattr(channel,action)(data)

    def _ticket(self):
        need(self._state=="active" and self._todo[0]==GATE[self._role] and not self._approved)
        return MAGIC+b"/approve"+self._role.encode()+self._roster+self._tx+self._h+self._q

    @atomic
    def review(self):
        return self._ticket()

    @atomic
    def approve(self,ticket):
        need(type(ticket) is bytes and ticket==self._ticket())
        self._approved=True

    def _begin(self,index,sender):
        if self._state=="pending":
            need(all(session.state=="open" for session in self._peers.values()))
            self._state="active"
        need(type(index) is int and self._state=="active" and self._todo[0]==index)
        route=ROUTE[index]
        need(route[0 if sender else 1]==self._role)
        if index>=GATE[self._role]:
            need(self._approved)
        return self._peers[route[1 if sender else 0]]

    def _advance(self):
        self._todo.pop(0)
        if not self._todo:
            need(all(channel.eof() for channel in self._peers.values()))
            if self._role=="B":
                self._state="ready"
            else:
                self._forget("done")

    @atomic
    def send(self,index):
        channel=self._begin(index,True)
        msg=MAGIC+bytes([index])+self._h
        if index>=4:
            msg+=self._q
        if index==1:
            msg+=self._v+self._env
            self._v=self._env=None
        if index in (2,10):
            msg+=self._w
            self._w=None
        if index==7:
            msg+=self._u
            self._u=None
        frame=channel.seal(msg,final=index>=6)
        self._advance()
        return frame

    @atomic
    def receive(self,index,frame):
        channel=self._begin(index,False)
        data,final=channel.open(frame)
        need(final==(index>=6) and len(data)>=37 and data[:5]==MAGIC+bytes([index]))
        h=data[5:37]
        if index in (1,2):
            self._h=h
        need(h==self._h)
        rest=data[37:]
        if index>=4:
            if index in (4,5):
                self._q=octets(rest,32)
            need(rest[:32]==self._q)
            rest=rest[32:]
        if index==1:
            self._v=octets(rest[:32],32)
            env=rest[32:]
            need(101<=len(env)<=100+MAX and env[:68]==self._prefix)
            need(int.from_bytes(env[80:84],"big")==len(env)-100 and hash32(env)==h)
            self._env=env
        elif index==2:
            self._w=octets(rest,32)
        elif index==7:
            self._u=octets(rest,32)
        elif index==10:
            key=combine(self._u,self._v,rest)
            self._u=self._v=None
            env=self._env
            self._plain=AESGCM(key).decrypt(env[68:80],env[84:],env[:84])
            self._env=None
        else:
            need(not rest)
        if index==3:
            self._q=token_bytes(32)
        self._advance()

    @atomic
    def take(self):
        need(self._role=="B" and self._state=="ready" and self._plain is not None)
        value=self._plain
        self._forget("done")
        return value

