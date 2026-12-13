// Francisco Angulo de Lafuente. MIT. QGL2 recipient conformance process.
// The trusted lab driver supplies public pins and a separate approval signature.
// The only output derived from the recovered test object is its SHA-256 digest.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"os"
	"time"
)

type request struct {
	Op, Peer, Pair                         string
	Compact                                bool
	Tx, Frame, Manifest, Digest, Signature oct
	Pins                                   map[string][]oct
	Frames                                 map[string]oct
}
type reply struct {
	OK                             bool
	Key, Packet, Statement, Digest oct
	Packets                        map[string]oct
}
type receiver struct {
	phase                                                 string
	expires                                               time.Time
	secret                                                *signer
	public, tx, scope, root, q, v, u, envelope, hashes, z oct
	pair                                                  string
	pins                                                  map[string][]oct
	links                                                 map[string]*channel
	tickets                                               map[string]oct
}

var roster = []string{"A", "B", "1", "2", "3"}
var ordered = []string{"AB", "A1", "A2", "A3", "B1", "B2", "B3"}
var all = []string{"1", "2", "3"}

func (b *receiver) drop() {
	for _, c := range b.links {
		c.destroy()
	}
	clear(b.v)
	clear(b.u)
	*b = receiver{phase: "dead"}
}
func (b *receiver) initialize(r request) {
	insist(len(r.Pins) == 5 && len(r.Tx) == 32)
	input := cat(oct("QGL2/roster"), num(1))
	unique := map[string]bool{}
	for _, name := range roster {
		ks := r.Pins[name]
		insist(len(ks) == 2)
		for _, k := range ks {
			insist(len(k) == 1952 && !unique[string(k)])
			unique[string(k)] = true
			input = append(input, k...)
		}
	}
	insist(same(r.Pins["B"][0], b.public))
	b.pins = r.Pins
	b.root = h(input)
	b.tx = r.Tx
	b.links = map[string]*channel{}
	for _, id := range []string{"AB", "B1", "B2", "B3"} {
		i, j := id[:1], id[1:]
		context := cat(oct("QGL2"), oct(id), b.root, b.tx)
		if r.Compact {
			context = cat(context, oct("/fixed128"))
		}
		c := &channel{label: id, self: b.secret, compact: r.Compact, pins: cat(h(context), h(b.pins[i][0]), h(b.pins[j][0]))}
		peer := j
		if j == "B" {
			c.stage = 1
			peer = i
		}
		c.peer = b.pins[peer][0]
		b.links[peer] = c
	}
	b.phase = "channels"
}
func (b *receiver) statement(role string) oct { return cat(oct("QGL2/vote"), oct(role), b.z) }
func (b *receiver) recover(frames map[string]oct) oct {
	insist(len(frames) == 2)
	parts := []oct{}
	for _, v := range b.pair {
		i := string(v)
		grant := b.links[i].open(frames[i], 6, 3373, true)
		defer clear(grant)
		validate(b.pins[i][1], b.statement(i), grant[64:])
		parts = append(parts, grant[:64])
	}
	offsets := map[string][2]int{"12": {0, 0}, "13": {32, 0}, "23": {32, 32}}[b.pair]
	key := make(oct, 32)
	defer clear(key)
	for j := range key {
		key[j] = b.v[j] ^ b.u[j] ^ parts[0][j+offsets[0]] ^ parts[1][j+offsets[1]]
	}
	plain := must(gcm(key).Open(nil, b.envelope[:12], b.envelope[12:], cat(b.scope, b.q)))
	defer clear(plain)
	insist(len(plain) == 4096)
	n := int(binary.BigEndian.Uint32(plain[:4]))
	insist(n > 0 && n <= 4092 && same(plain[n+4:], make(oct, 4092-n)))
	return h(plain[4 : 4+n])
}
func (b *receiver) run(r request) (out reply) {
	defer func() {
		if recover() != nil {
			b.drop()
			out = reply{}
		}
	}()
	insist(b.phase != "dead" && time.Now().Before(b.expires))
	switch r.Op {
	case "new":
		insist(b.phase == "")
		pk, sk, err := mldsa65.GenerateKey(rand.Reader)
		insist(err == nil)
		b.public = pk.Bytes()
		b.secret = sk
		out.Key = b.public
		b.phase = "new"
	case "init":
		insist(b.phase == "new")
		b.initialize(r)
	case "flight":
		insist(b.phase == "channels")
		out.Packet = b.links[r.Peer].flight(r.Frame)
	case "begin":
		insist(b.phase == "channels" && len(r.Manifest) == 224)
		for i, name := range ordered {
			for peer, c := range b.links {
				if name == c.label {
					insist(peer != "" && c.stage == 5 && same(c.identifier, r.Manifest[32*i:32*i+32]))
				}
			}
		}
		b.scope = h(oct("QGL2/scope"), b.root, b.tx, r.Manifest)
		b.v = random(32)
		b.q = random(32)
		out.Packet = b.links["A"].seal(0, cat(b.q, b.v), false)
		b.phase = "requested"
	case "collect":
		insist(b.phase == "requested" && len(r.Frames) == 3 && (r.Pair == "12" || r.Pair == "13" || r.Pair == "23"))
		b.pair = r.Pair
		b.envelope = b.links["A"].open(r.Frame, 1, 4124, false)
		b.tickets = map[string]oct{}
		for _, i := range all {
			token := b.links[i].open(r.Frames[i], 2, 124, false)
			b.tickets[i] = token
			b.hashes = cat(b.hashes, h(token))
		}
		d := h(b.envelope)
		insist(same(d, r.Digest))
		b.z = h(oct("QGL2/release"), b.scope, b.q, d, b.hashes, oct(r.Pair))
		out.Packet = b.links["A"].seal(3, cat(d, b.hashes, oct(r.Pair)), true)
		b.phase = "collected"
	case "review":
		insist(b.phase == "collected")
		packet := b.links["A"].open(r.Frame, 4, 3341, true)
		defer clear(packet)
		validate(b.pins["A"][1], b.statement("A"), packet[32:])
		b.u = bytes.Clone(packet[:32])
		out.Statement = b.statement("B")
		b.phase = "approval"
	case "approve":
		insist(b.phase == "approval")
		validate(b.pins["B"][1], b.statement("B"), r.Signature)
		out.Packets = map[string]oct{}
		for _, i := range all {
			out.Packets[i] = b.links[i].seal(5, cat(b.tickets[i], r.Signature), true)
		}
		b.phase = "approved"
	case "release":
		insist(b.phase == "approved")
		out.Digest = b.recover(r.Frames)
		insist(time.Now().Before(b.expires))
		b.drop()
		out.OK = true
		return
	case "abort":
		b.drop()
		out.OK = true
		return
	default:
		panic("unknown operation")
	}
	insist(time.Now().Before(b.expires))
	out.OK = true
	return
}
func main() {
	b := receiver{expires: time.Now().Add(60 * time.Second)}
	defer b.drop()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make(oct, 65536), 256*1024)
	enc := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var r request
		if json.Unmarshal(scanner.Bytes(), &r) != nil {
			b.drop()
			return
		}
		if enc.Encode(b.run(r)) != nil {
			return
		}
	}
}
