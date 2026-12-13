// Quantum Ghost Live. Independent Go wire implementation for synthetic tests.
// Francisco Angulo de Lafuente. MIT. This binary exposes no listening socket.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type oct = []byte
type signer = mldsa65.PrivateKey

func insist(ok bool) {
	if !ok {
		panic("refused")
	}
}
func must[T any](v T, err error) T { insist(err == nil); return v }
func cat(list ...oct) oct          { return bytes.Join(list, nil) }
func same(a, b oct) bool           { return hmac.Equal(a, b) }
func h(list ...oct) oct            { x := sha256.Sum256(cat(list...)); return x[:] }
func f(list ...oct) oct            { x := sha512.Sum384(cat(list...)); return x[:] }
func mac(k oct, list ...oct) oct {
	m := hmac.New(sha512.New384, k)
	m.Write(cat(list...))
	return m.Sum(nil)
}
func num(v int) oct    { return binary.BigEndian.AppendUint32(nil, uint32(v)) }
func random(n int) oct { x := make(oct, n); _, err := rand.Read(x); insist(err == nil); return x }
func sig(k *signer, v oct) oct {
	b := make(oct, mldsa65.SignatureSize)
	insist(mldsa65.SignTo(k, v, nil, true, b) == nil)
	return b
}
func validate(key, m, s oct) {
	var pk mldsa65.PublicKey
	insist(pk.UnmarshalBinary(key) == nil && len(s) == 3309 && mldsa65.Verify(&pk, m, nil, s))
}
func gcm(k oct) cipher.AEAD                   { return must(cipher.NewGCM(must(aes.NewCipher(k)))) }
func hdr(t byte) oct                          { return cat(oct("QGP2"), oct{t}) }
func (c *channel) check(b oct, t byte, n int) { insist(len(b) == n && same(b[:5], hdr(t))) }

type stream struct {
	chain     oct
	index     int
	closed    bool
	direction byte
}
type channel struct {
	label                                      string
	compact                                    bool
	self                                       *signer
	peer, pins                                 oct
	stage                                      int
	m1, m2, m3, transcript, fi, fr, identifier oct
	x                                          *ecdh.PrivateKey
	pq                                         *mlkem.DecapsulationKey768
	send, receive                              stream
}

func (c *channel) derive(pq, x oct) {
	c.transcript = f(oct("QGP2/transcript"), c.m1, c.m2)
	secret := cat(pq, x)
	defer clear(secret)
	defer clear(pq)
	defer clear(x)
	k := func(label string) oct { return must(hkdf.Key(sha512.New384, secret, c.transcript, "QGP2/"+label, 32)) }
	c.fi = k("finish/I")
	c.fr = k("finish/R")
	first := stream{chain: k("record/I"), direction: 16}
	second := stream{chain: k("record/R"), direction: 17}
	if c.label == "AB" {
		c.send, c.receive = second, first
	} else {
		c.send, c.receive = first, second
	}
}
func (c *channel) establish(m4 oct) {
	c.identifier = h(oct("QGP2/channel"), c.m1, c.m2, c.m3, m4)
	clear(c.fi)
	clear(c.fr)
	c.m1 = nil
	c.m2 = nil
	c.m3 = nil
	c.stage = 5
}
func (c *channel) flight(in oct) oct {
	curve := ecdh.X25519()
	switch c.stage {
	case 0:
		insist(len(in) == 0 && c.label != "AB")
		c.x = must(curve.GenerateKey(rand.Reader))
		c.pq = must(mlkem.GenerateKey768())
		prefix := cat(hdr(1), c.pins, random(32), c.pq.EncapsulationKey().Bytes(), c.x.PublicKey().Bytes())
		c.m1 = cat(prefix, sig(c.self, prefix))
		c.stage = 2
		return c.m1
	case 1:
		c.check(in, 1, 4658)
		insist(c.label == "AB" && same(in[5:101], c.pins))
		validate(c.peer, in[:1349], in[1349:])
		key := must(mlkem.NewEncapsulationKey768(in[133:1317]))
		secret, ct := key.Encapsulate()
		k := must(curve.GenerateKey(rand.Reader))
		x := must(k.ECDH(must(curve.NewPublicKey(in[1317:1349]))))
		u := cat(hdr(2), f(in), random(32), ct, k.PublicKey().Bytes())
		c.m1 = in
		c.m2 = cat(u, sig(c.self, u))
		c.derive(secret, x)
		c.stage = 3
		return c.m2
	case 2:
		c.check(in, 2, 4514)
		insist(same(in[5:53], f(c.m1)))
		validate(c.peer, in[:1205], in[1205:])
		secret := must(c.pq.Decapsulate(in[85:1173]))
		x := must(c.x.ECDH(must(curve.NewPublicKey(in[1173:1205]))))
		c.x = nil
		c.pq = nil
		c.m2 = in
		c.derive(secret, x)
		prefix := cat(hdr(3), c.transcript)
		c.m3 = cat(prefix, mac(c.fi, prefix))
		c.stage = 4
		return c.m3
	case 3:
		c.check(in, 3, 101)
		p := cat(hdr(3), c.transcript)
		insist(same(in, cat(p, mac(c.fi, p))))
		c.m3 = in
		u := cat(hdr(4), c.transcript)
		o := cat(u, mac(c.fr, u, in))
		c.establish(o)
		return o
	case 4:
		c.check(in, 4, 101)
		u := cat(hdr(4), c.transcript)
		insist(same(in, cat(u, mac(c.fr, u, c.m3))))
		c.establish(in)
		return nil
	}
	panic("state")
}
func (s *stream) next() oct {
	insist(!s.closed && s.index < 64)
	old := s.chain
	s.chain = mac(old, oct("QGP2/next"))[:32]
	defer clear(old)
	return mac(old, oct("QGP2/key"))[:32]
}
func (c *channel) header(s *stream, step byte, last bool) (oct, oct, int) {
	insist(c.stage == 5)
	size := 8192
	if c.compact {
		if step == 0 {
			size = 128
		} else if step == 1 {
			size = 4224
		} else if step == 2 || step == 3 {
			size = 256
		} else {
			size = 3456
		}
	}
	flag := byte(0)
	if last {
		flag = 1
	}
	return cat(hdr(s.direction), c.transcript, oct{flag}, num(s.index), num(size)), cat(make(oct, 8), num(s.index)), size
}
func (c *channel) seal(step byte, body oct, last bool) oct {
	s := &c.send
	prefix, iv, n := c.header(s, step, last)
	key := s.next()
	defer clear(key)
	plain := cat(num(5+len(body)), oct("QGL2"), oct{step}, body, make(oct, n-9-len(body)))
	defer clear(plain)
	s.index++
	s.closed = last
	return cat(prefix, gcm(key).Seal(nil, iv, plain, prefix))
}
func (c *channel) open(in oct, step byte, size int, last bool) oct {
	s := &c.receive
	prefix, iv, n := c.header(s, step, last)
	key := s.next()
	defer clear(key)
	insist(len(in) == n+78 && same(in[:62], prefix))
	cleartext := must(gcm(key).Open(nil, iv, in[62:], prefix))
	defer clear(cleartext)
	insist(same(cleartext[:9], cat(num(5+size), oct("QGL2"), oct{step})) && same(cleartext[9+size:], make(oct, n-9-size)))
	s.index++
	s.closed = last
	return bytes.Clone(cleartext[9 : 9+size])
}
func (c *channel) destroy() {
	clear(c.fi)
	clear(c.fr)
	clear(c.send.chain)
	clear(c.receive.chain)
	*c = channel{stage: -1}
}
