"""Local verification of the private, synthetic QGL1 profile. No live targets."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from threading import Thread, Event
from secrets import token_bytes
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"python"))
from example import setup, open_pairs, exchange
from live import Endpoint, Identity, Rejected, combine, ROUTE, MAX, ROLES
from qgp import Session

class Checks(unittest.TestCase):
    def begin(self,stop,body=b"synthetic",**kw):
        nodes=setup(body,**kw)
        self.addCleanup(lambda: [v.abort() for v in nodes.values()])
        open_pairs(nodes)
        for i in range(1,stop):
            if i in (6,8,9):
                v=nodes[ROUTE[i][0]]
                v.approve(v.review())
            exchange(nodes,i)
        return nodes

    def test_exact_delivery_and_single_read(self):
        for size in (1,1063,MAX):
            body=token_bytes(size)
            nodes=self.begin(12,body)
            self.assertEqual(nodes["B"].take(),body)
            self.assertRaises(Rejected,nodes["B"].take)

    def test_no_implicit_consent(self):
        for i,r in [(6,"A"),(8,"B"),(9,"W")]:
            end=self.begin(i)[r]
            self.assertRaises(Rejected,end.send,i)
            self.assertEqual(end.state,"failed")

    def test_stale_review_and_swapped_roles(self):
        for i,r in [(6,"A"),(8,"B"),(9,"W")]:
            old=self.begin(i)[r].review()
            later=self.begin(i)[r]
            self.assertRaises(Rejected,later.approve,old)
            current=self.begin(i)[r]
            ticket=current.review()
            self.assertEqual(len(ticket),141)
            self.assertRaises(Rejected,current.approve,ticket[:12]+b"?"+ticket[13:])

    def test_wrong_transaction(self):
        one,two=setup(b"one"),setup(b"two")
        self.assertRaises(Rejected,two["B"].handshake,"A","reply",one["A"].handshake("B","start"))

    def test_context_binding_same_pins(self):
        ids={r:Identity.generate() for r in ROLES}
        pins={r:i.public for r,i in ids.items()}
        a=Endpoint("A",ids["A"],pins,b"0"*32,b"one")
        for changed in ("tx","witness"):
            roster=dict(pins)
            if changed=="witness":
                roster["W"]=Identity.generate().public
            tx=(b"1" if changed=="tx" else b"0")*32
            b=Endpoint("B",ids["B"],roster,tx)
            sender=Endpoint("A",ids["A"],pins,b"0"*32,b"one")
            self.assertRaises(Rejected,b.handshake,"A","reply",sender.handshake("B","start"))
        a.abort()

    def test_reject_equal_pins_and_bad_lengths(self):
        names={r:Identity.generate() for r in ROLES}
        pins={r:t.public for r,t in names.items()}
        for body in (b"",b"a"*(MAX+1),None):
            self.assertRaises(Rejected,Endpoint,"A",names["A"],pins,token_bytes(32),body)
        self.assertRaises(Rejected,Endpoint,"A",names["A"],dict(pins,W=pins["B"]),token_bytes(32),b"a")

    def test_no_partial_output(self):
        for step in (1,4,7,9,10,11):
            n=self.begin(step)
            self.assertRaises(Rejected,n["B"].take)

    def test_loss_before_release(self):
        n=self.begin(10)
        n["W"].abort()
        self.assertIsNone(n["W"]._w)
        self.assertRaises(Rejected,n["W"].send,10)
        self.assertRaises(Rejected,n["B"].take)

    def test_expiry_and_backward_clock(self):
        for tick in (80,81,19):
            now=[20]
            n=self.begin(10,clock=lambda:now[0])
            now[0]=tick
            self.assertRaises(Rejected,n["W"].send,10)
            self.assertIsNone(n["W"]._w)

    def test_unavailable_grant_is_not_reissued(self):
        n=self.begin(10)
        n["W"].send(10)
        self.assertRaises(Rejected,n["W"].send,10)
        self.assertRaises(Rejected,n["B"].take)

    def test_duplicate_grant(self):
        n=self.begin(10)
        message=exchange(n,10)
        self.assertRaises(Rejected,n["B"].receive,10,message)
        self.assertRaises(Rejected,n["B"].take)

    def test_altered_record_every_step(self):
        for i in range(1,12):
            nodes=self.begin(i)
            sender,receiver=[nodes[r] for r in ROUTE[i]]
            if i in (6,8,9):
                sender.approve(sender.review())
            frame=sender.send(i)
            self.assertRaises(Rejected,receiver.receive,i,frame[:-1]+bytes([frame[-1]^1]))
            self.assertEqual(receiver.state,"failed")

    def test_authenticated_malformed_records(self):
        # Nonconforming trusted fixture deliberately wraps invalid application fields.
        for change in ("wrong type","wrong binding","wrong final","missing share","wrong challenge"):
            n=self.begin(10)
            w,b=n["W"],n["B"]
            raw=b"QGL1"+bytes([9 if change=="wrong type" else 10])
            raw+=w._h if change!="wrong binding" else bytes(32)
            raw+=w._q if change!="wrong challenge" else bytes(32)
            raw+=w._w if change!="missing share" else b""
            frame=w._peers["B"].seal(raw,final=(change!="wrong final"))
            self.assertRaises(Rejected,b.receive,10,frame)
            self.assertIsNone(b._plain)

    def test_valid_transport_wrong_share(self):
        n=self.begin(10)
        w=n["W"]
        w._w=bytes([w._w[0]^1])+w._w[1:]
        self.assertRaises(Rejected,exchange,n,10)
        self.assertIsNone(n["B"]._plain)

    def test_cross_session_message_and_reorder(self):
        a,b=self.begin(5),self.begin(5)
        self.assertRaises(Rejected,b["B"].receive,5,a["W"].send(5))
        n=self.begin(2)
        self.assertRaises(Rejected,n["W"].receive,3,b"")

    def test_two_share_versus_three(self):
        for key in range(256):
            u,v=0xa9,0x52
            self.assertEqual((key^u)^u,key)
            self.assertEqual({u^v^w for w in range(256)},set(range(256)))
        a,b,c=token_bytes(32),token_bytes(32),token_bytes(32)
        self.assertEqual(combine(combine(a,b,c),a,b),c)

    def test_concurrent_grant(self):
        w=self.begin(10)["W"]
        barrier,release=Event(),Event()
        result=[]
        prior=Session.seal
        def block(*args,**kwargs):
            barrier.set()
            if not release.wait(5):
                raise TimeoutError()
            return prior(*args,**kwargs)
        with patch.object(Session,"seal",block):
            t=Thread(target=lambda:result.append(w.send(10)))
            t.start()
            try:
                self.assertTrue(barrier.wait(5))
                self.assertRaises(Rejected,w.send,10)
            finally:
                release.set()
                t.join()
        self.assertEqual(len(result),1)
        self.assertEqual(w.state,"done")

    def test_expiry_during_seal(self):
        clock=[1]
        w=self.begin(10,clock=lambda:clock[0])["W"]
        prior=Session.seal
        def late(*args,**kwargs):
            frame=prior(*args,**kwargs)
            clock[0]+=60
            return frame
        with patch.object(Session,"seal",late):
            self.assertRaises(Rejected,w.send,10)
        self.assertIsNone(w._w)
        self.assertEqual(w.state,"failed")

if __name__=="__main__":
    unittest.main(verbosity=2)

