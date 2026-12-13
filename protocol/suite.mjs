// QGO1. MIT. Francisco Angulo de Lafuente · https://orcid.org/0009-0001-1634-7063
// Interoperability implementation. Only HQC uses the local Python provider.
import {
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
const req = createRequire(
  process.env.QGF_DEPS
    ? resolve(process.env.QGF_DEPS, "package.json")
    : import.meta.url,
);
const { ml_kem768: ml } = req("@noble/post-quantum/ml-kem.js");
const { ml_dsa65: ds } = req("@noble/post-quantum/ml-dsa.js");
const { slh_dsa_sha2_192f: slh } = req("@noble/post-quantum/slh-dsa.js");
const { x25519: x } = req("@noble/curves/ed25519.js");
const enc = (s) => Buffer.from(s),
  cat = (...a) => new Uint8Array(Buffer.concat(a));
const P = enc("QGO1"),
  suite = enc(
    "QGO1/ML-KEM-768+HQC-192-pqcrypto1+X25519/ML-DSA-65+SLH-DSA-SHA2-192f/HKDF-SHA384/AES256GCM",
  );
const hash = (n, ...a) =>
  new Uint8Array(
    createHash(n)
      .update(cat(...a))
      .digest(),
  );
const h = (...a) => hash("sha384", ...a),
  d = (...a) => hash("sha256", ...a);
const mac = (k, ...a) =>
  new Uint8Array(
    createHmac("sha384", k)
      .update(cat(...a))
      .digest(),
  );
const eq = (a, b) => a.length === b.length && timingSafeEqual(a, b);
function need(ok) {
  if (!ok) throw Error("QGO1 refused");
}
function exact(v, n) {
  need(v instanceof Uint8Array && v.length === n);
  return v;
}
const u32 = (n) => Uint8Array.of(n >>> 24, n >>> 16, n >>> 8, n),
  hdr = (n) => cat(P, Uint8Array.of(n));
const raw = (n) => new Uint8Array(randomBytes(n));
let proc,
  lines,
  busy = false;
async function hqc(op, ...args) {
  need(!busy);
  busy = true;
  try {
    if (!proc) {
      proc = spawn(
        process.env.QGF_PYTHON || "python",
        ["-u", fileURLToPath(new URL("./hqc.py", import.meta.url))],
        { stdio: ["pipe", "pipe", "inherit"] },
      );
      lines = createInterface({ input: proc.stdout })[Symbol.asyncIterator]();
    }
    proc.stdin.write(
      JSON.stringify([op, ...args.map((a) => Buffer.from(a).toString("hex"))]) +
        "\n",
    );
    const result = JSON.parse((await lines.next()).value);
    need(Array.isArray(result));
    return result.map((s) => new Uint8Array(Buffer.from(s, "hex")));
  } finally {
    busy = false;
  }
}
export function close() {
  proc?.stdin.end();
}
export class Identity {
  #m;
  #s;
  static generate() {
    return new Identity();
  }
  constructor() {
    const m = ds.keygen(),
      s = slh.keygen();
    this.#m = m.secretKey;
    this.#s = s.secretKey;
    this.publicKey = cat(m.publicKey, s.publicKey);
  }
  sign(m) {
    const first = ds.sign(m, this.#m);
    return cat(first, slh.sign(cat(P, enc("/second"), h(m, first)), this.#s));
  }
  destroy() {
    this.#m.fill(0);
    this.#s.fill(0);
  }
}
export const signApproval = (i, m) => i.sign(m);
export function checkApproval(pk, m, s) {
  exact(pk, 2000);
  exact(s, 38973);
  return (
    ds.verify(s.slice(0, 3309), m, pk.slice(0, 1952)) &&
    slh.verify(
      s.slice(3309),
      cat(P, enc("/second"), h(m, s.slice(0, 3309))),
      pk.slice(1952),
    )
  );
}
export async function generate() {
  const m = ml.keygen(),
    [p, c] = await hqc("keygen"),
    k = x.keygen();
  return [
    exact(cat(m.publicKey, p, k.publicKey), 5730),
    [m.secretKey, c, k.secretKey],
  ];
}
export async function encaps(pk) {
  exact(pk, 5730);
  const a = ml.encapsulate(pk.slice(0, 1184)),
    [b, t] = await hqc("encaps", pk.slice(1184, -32)),
    k = x.keygen();
  return [
    exact(cat(a.cipherText, b, k.publicKey), 10098),
    [a.sharedSecret, t, x.getSharedSecret(k.secretKey, pk.slice(-32))],
  ];
}
export async function decaps([a, b, c], ct) {
  exact(ct, 10098);
  const [s] = await hqc("decaps", b, ct.slice(1088, -32));
  return [
    ml.decapsulate(ct.slice(0, 1088), a),
    s,
    x.getSharedSecret(c, ct.slice(-32)),
  ];
}
export function derive(label, salt, ikm) {
  return new Uint8Array(
    hkdfSync("sha384", ikm, exact(salt, 48), cat(suite, enc("/" + label)), 32),
  );
}
export function combine(label, salt, ss, g) {
  need(ss.length === 3 && (label === "object") === (g !== undefined));
  const parts = ss.map((s, i) => cat(enc("LHX"[i]), exact(s, 32)));
  if (g !== undefined) parts.push(cat(enc("G"), exact(g, 32)));
  return derive(label, salt, cat(...parts));
}
export const baseFor = (ctx, req, ct) =>
  h(suite, enc("/setup"), exact(ctx, 32), exact(req, 5762), exact(ct, 10098));
export const saltFor = (base, u, v, c) =>
  h(
    suite,
    enc("/object"),
    exact(base, 48),
    exact(u, 60),
    exact(v, 60),
    exact(c, 64),
  );
async function aes(op, key, iv, data, ad) {
  const api = globalThis.crypto.subtle,
    k = await api.importKey("raw", key, "AES-GCM", false, [op]);
  return new Uint8Array(
    await api[op](
      { name: "AES-GCM", iv, additionalData: ad, tagLength: 128 },
      k,
      data,
    ),
  );
}
export async function share(op, r, s, base, b, nonce) {
  need([..."AB12"].includes(r));
  const label = "share/" + r,
    key = derive(label, base, exact(s, 32)),
    ad = cat(suite, enc("/" + label), base);
  const n = "AB".includes(r) ? 32 : 64;
  if (op === "seal") {
    const iv = nonce ?? raw(12);
    return cat(iv, await aes("encrypt", key, exact(iv, 12), exact(b, n), ad));
  }
  need(op === "open");
  exact(b, n + 28);
  return aes("decrypt", key, b.slice(0, 12), b.slice(12), ad);
}
const order = ["AB", "A1", "A2", "B1", "B2"];
export const group = (r, k) => order.filter((p) => p[k - 1] === r);
export const location = (b) => h(suite, enc("/attachment"), b);
const leaf = (p, b) => h(suite, enc("/leaf"), enc(p), b);
const statement = (r, k, v) => cat(P, enc("/vector" + r), Uint8Array.of(k), v);
export function certificate(id, r, k, drafts) {
  const names = group(r, k);
  need(names.length > 0 && names.length === Object.keys(drafts).length);
  const items = cat(...names.map((p) => leaf(p, drafts[p])));
  return cat(items, id.sign(statement(r, k, items)));
}
export function authenticate(pk, p, k, b, blob) {
  const r = p[k - 1],
    names = group(r, k);
  const i = names.indexOf(p) * 48;
  exact(blob, 48 * names.length + 38973);
  need(
    i >= 0 &&
      eq(location(blob), b.slice(-48)) &&
      eq(blob.slice(i, i + 48), leaf(p, b.slice(0, -48))),
  );
  need(
    checkApproval(
      pk,
      statement(r, k, blob.slice(0, -38973)),
      blob.slice(-38973),
    ),
  );
}
export class Session {
  #pair;
  #pending;
  #id;
  #pk;
  #priv;
  #ss;
  #a;
  #b;
  #t;
  #third;
  #keys = {};
  #tx;
  #bind;
  #out = 0;
  #in = 0;
  #local = false;
  #remote = false;
  #state;
  #done;
  constructor(role, id, peer, ctx) {
    need(["I", "R"].includes(role) && !eq(peer, id.publicKey));
    this.#id = id;
    this.#pair = Buffer.from(ctx.slice(4, 6)).toString("ascii");
    need(
      order.includes(this.#pair) && ctx.length === 70 && eq(ctx.slice(0, 4), P),
    );
    this.#pk = exact(peer, 2000);
    this.#tx = role === "I" ? 16 : 17;
    this.#state = role === "I" ? "init" : "listen";
    const [a, b] = role === "I" ? [id.publicKey, peer] : [peer, id.publicKey];
    this.#bind = cat(d(suite, ctx), d(a), d(b));
  }
  get state() {
    return this.#state;
  }
  get binding() {
    need(this.state === "open");
    return this.#done.slice();
  }
  abort() {
    for (const s of [
      ...(this.#priv ?? []),
      ...(this.#ss ?? []),
      ...Object.values(this.#keys),
    ])
      s.fill(0);
    this.#keys = {};
    this.#priv = this.#ss = undefined;
    this.#state = "dead";
  }
  async offerDraft() {
    need(this.state === "init");
    const [pk, sk] = await generate();
    this.#priv = sk;
    this.#pending = cat(hdr(1), this.#bind, raw(32), pk);
    this.#state = "draft1";
    return this.#pending.slice();
  }
  commitOne(ref) {
    need(this.state === "draft1");
    this.#a = cat(this.#pending, exact(ref, 48));
    this.#pending = undefined;
    this.#state = "wait2";
    return this.#a.slice();
  }
  #derive(ss, b) {
    this.#b = b;
    this.#ss = ss;
    this.#t = h(suite, enc("/transcript"), this.#a, b);
  }
  async replyDraft(frame, cert) {
    const a = exact(frame, 5911).slice();
    need(
      this.state === "listen" && eq(a.slice(0, 101), cat(hdr(1), this.#bind)),
    );
    authenticate(this.#pk, this.#pair, 1, a, cert);
    this.#a = a;
    const [ct, ss] = await encaps(a.slice(133, 5863));
    this.#pending = cat(hdr(2), h(a), raw(32), ct);
    this.#ss = ss;
    this.#state = "draft2";
    return this.#pending.slice();
  }
  commitTwo(ref) {
    need(this.state === "draft2");
    this.#derive(this.#ss, cat(this.#pending, exact(ref, 48)));
    this.#pending = undefined;
    this.#state = "wait3";
    return this.#b.slice();
  }
  #finish(n, prev = new Uint8Array()) {
    const k = combine(n === 3 ? "finish/I" : "finish/R", this.#t, this.#ss);
    const pre = cat(hdr(n), this.#t);
    return cat(pre, mac(k, pre, prev));
  }
  async confirm(frame, cert) {
    const b = exact(frame, 10231).slice();
    need(this.state === "wait2" && eq(b.slice(0, 53), cat(hdr(2), h(this.#a))));
    authenticate(this.#pk, this.#pair, 2, b, cert);
    this.#derive(await decaps(this.#priv, b.slice(85, 10183)), b);
    this.#priv.forEach((k) => k.fill(0));
    this.#priv = undefined;
    this.#third = this.#finish(3);
    this.#state = "wait4";
    return this.#third.slice();
  }
  #open(c, f) {
    const end = cat(this.#a, this.#b, c, f);
    this.#t = h(suite, enc("/traffic"), end);
    this.#done = d(P, enc("/channel"), end);
    for (const i of [16, 17])
      this.#keys[i] = combine(
        i === 16 ? "record/I" : "record/R",
        this.#t,
        this.#ss,
      );
    this.#ss.forEach((k) => k.fill(0));
    this.#ss = this.#a = this.#b = undefined;
    this.#state = "open";
  }
  finish(c) {
    need(this.state === "wait3" && eq(exact(c, 101), this.#finish(3)));
    const f = this.#finish(4, c);
    this.#open(c, f);
    return f;
  }
  accept(f) {
    need(
      this.state === "wait4" && eq(exact(f, 101), this.#finish(4, this.#third)),
    );
    this.#open(this.#third, f);
  }
  #key(i) {
    const k = this.#keys[i];
    this.#keys[i] = mac(k, enc("QGO1/next")).slice(0, 32);
    const out = mac(k, enc("QGO1/key")).slice(0, 32);
    k.fill(0);
    return out;
  }
  #advance(tx, final) {
    if (tx) {
      this.#out++;
      this.#local = final;
    } else {
      this.#in++;
      this.#remote = final;
    }
    if (this.#local && this.#remote) {
      this.abort();
      this.#state = "closed";
    }
  }
  async seal(body, last) {
    need(
      this.state === "open" &&
        !this.#local &&
        this.#out < 4 &&
        typeof last === "boolean" &&
        body.length <= 40000,
    );
    const seq = u32(this.#out),
      ad = cat(
        hdr(this.#tx),
        this.#t,
        Uint8Array.of(+last),
        seq,
        u32(body.length),
      );
    const b = await aes(
      "encrypt",
      this.#key(this.#tx),
      cat(new Uint8Array(8), seq),
      body,
      ad,
    );
    this.#advance(true, last);
    return cat(ad, b);
  }
  async open(frame) {
    need(
      this.state === "open" &&
        !this.#remote &&
        this.#in < 4 &&
        frame instanceof Uint8Array &&
        frame.length >= 78 &&
        frame.length <= 40078,
    );
    const v = frame.slice(),
      rx = this.#tx ^ 1,
      seq = u32(this.#in);
    need(
      v[53] < 2 &&
        eq(v.slice(0, 53), cat(hdr(rx), this.#t)) &&
        eq(v.slice(54, 62), cat(seq, u32(v.length - 78))),
    );
    const data = await aes(
      "decrypt",
      this.#key(rx),
      cat(new Uint8Array(8), seq),
      v.slice(62),
      v.slice(0, 62),
    );
    const final = !!v[53];
    this.#advance(false, final);
    return { data, final };
  }
}

export function grantKey(slot,scope,q,digest,final,commit,ret,fresh){
  const ad=h(suite,enc("/observation"),enc(slot),scope,q,digest,final,commit);
  return [derive("grant/"+slot,ad,cat(enc("B"),exact(ret,32),enc("W"),exact(fresh,32))),ad];
}
