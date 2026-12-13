// Quantum Ghost Live. Francisco Angulo de Lafuente. MIT.
// Single-enrollment approval process. Trusted startup and a private control pipe required.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"os"
	"time"
)

type oct = []byte
type request struct {
	Op, Role                                                  string
	Authority, Policy, Enrollment, Signature                  oct
	Nonce, Manifest, Challenge, Digest, Hashes, Pair, Primary oct
	Limit                                                     uint64
	Through                                                   uint32
}
type reply struct {
	OK   bool
	Data oct
}
type custodian struct {
	phase                                        string
	role                                         int
	sk                                           *mldsa65.PrivateKey
	pk, authority, policy, domain, root, primary oct
	epoch                                        uint32
	expiry                                       uint64
	deadline                                     time.Time
	last                                         int64
}

func need(b bool) {
	if !b {
		panic("denied")
	}
}
func cat(x ...oct) oct    { return bytes.Join(x, nil) }
func hash(x ...oct) oct   { h := sha256.Sum256(cat(x...)); return h[:] }
func equal(a, b oct) bool { return bytes.Equal(a, b) }
func verify(pk, sig, msg oct) {
	var key mldsa65.PublicKey
	need(len(pk) == mldsa65.PublicKeySize && key.UnmarshalBinary(pk) == nil)
	need(len(sig) == mldsa65.SignatureSize && mldsa65.Verify(&key, msg, nil, sig))
}
func (c *custodian) discard() {
	if c.sk != nil {
		*c.sk = mldsa65.PrivateKey{}
		c.sk = nil
	}
}
func (c *custodian) check(limit uint64) {
	now := time.Now()
	need(now.UnixNano() >= c.last && uint64(now.Unix()) < limit && limit <= c.expiry && now.Before(c.deadline))
	c.last = now.UnixNano()
}

const roles = "AB123"
const label = "QGC1/roster"

func (c *custodian) apply(r request) (out reply) {
	defer func() {
		if recover() != nil {
			c.discard()
			c.phase = "denied"
			out = reply{}
		}
	}()
	switch r.Op {
	case "start":
		need(c.phase == "" && len(r.Role) == 1 && len(r.Authority) == 1952 && len(r.Policy) == 1952 && !equal(r.Authority, r.Policy))
		c.role = bytes.IndexByte([]byte(roles), r.Role[0])
		need(c.role >= 0)
		c.authority = r.Authority
		c.policy = r.Policy
		pk, sk, err := mldsa65.GenerateKey(rand.Reader)
		need(err == nil)
		c.sk = sk
		c.pk = pk.Bytes()
		c.phase = "new"
		out.Data = c.pk
	case "install":
		msg := r.Enrollment
		need(c.phase == "new" && len(msg) == len(label)+12+64+15*1952 && bytes.HasPrefix(msg, oct(label)))
		verify(c.authority, r.Signature, msg)
		head := msg[len(label):]
		c.epoch = binary.BigEndian.Uint32(head)
		c.expiry = binary.BigEndian.Uint64(head[4:])
		need(c.epoch > 0 && c.expiry < 1<<62 && equal(head[12:44], hash(c.authority)) && equal(head[44:76], hash(c.policy)))
		keys := head[76:]
		seen := map[string]bool{string(c.authority): true, string(c.policy): true}
		for j := 0; j < 15; j++ {
			pk := keys[j*1952 : (j+1)*1952]
			need(!seen[string(pk)])
			seen[string(pk)] = true
			if j == 2*c.role+1 {
				c.primary = pk
			}
			if j == 10+c.role {
				need(equal(pk, c.pk))
			}
		}
		c.root = hash(oct("QGL2/roster"), head[:4], keys[:10*1952])
		c.domain = hash(msg)
		c.deadline = time.Now().Add(60 * time.Second)
		c.check(c.expiry)
		c.phase = "ready"
		out.Data = c.domain
	case "approve":
		need(c.phase == "ready" && len(r.Nonce) == 32 && len(r.Manifest) == 224 && len(r.Challenge) == 32 && len(r.Digest) == 32 && len(r.Hashes) == 96)
		role := oct{roles[c.role]}
		pair := string(r.Pair)
		need((pair == "12" || pair == "13" || pair == "23") && (c.role < 2 || bytes.Contains(r.Pair, role)))
		c.check(r.Limit)
		tx := hash(oct("QGC1/session"), c.domain, r.Nonce)
		scope := hash(oct("QGL2/scope"), c.root, tx, r.Manifest)
		z := hash(oct("QGL2/release"), scope, r.Challenge, r.Digest, r.Hashes, r.Pair)
		permit := cat(oct("QGC1/allow"), c.domain, tx, z, binary.BigEndian.AppendUint64(nil, r.Limit))
		verify(c.policy, r.Signature, permit)
		verify(c.primary, r.Primary, cat(oct("QGL2/vote"), role, z))
		signed := cat(oct("QGC1/cosign"), c.domain, role, hash(r.Primary))
		sig := make(oct, mldsa65.SignatureSize)
		need(mldsa65.SignTo(c.sk, signed, nil, true, sig) == nil)
		c.discard()
		c.phase = "used"
		c.check(r.Limit)
		out.Data = sig
	case "retire":
		need((c.phase == "ready" || c.phase == "used") && r.Through >= c.epoch)
		msg := cat(oct("QGC1/retire"), hash(c.authority), binary.BigEndian.AppendUint32(nil, r.Through))
		verify(c.authority, r.Signature, msg)
		c.discard()
		c.phase = "retired"
		out.Data = hash(msg)
	default:
		panic("denied")
	}
	out.OK = true
	return
}
func main() {
	c := custodian{}
	defer c.discard()
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make(oct, 65536), 98304)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var r request
		dec := json.NewDecoder(bytes.NewReader(in.Bytes()))
		dec.DisallowUnknownFields()
		if !json.Valid(in.Bytes()) || dec.Decode(&r) != nil {
			return
		}
		result := c.apply(r)
		if out.Encode(result) != nil || !result.OK {
			return
		}
	}
}
