// QGF1 public vector replay. MIT. Francisco Angulo de Lafuente.
import { readFileSync } from "node:fs";
import { createHash, createHmac, createCipheriv } from "node:crypto";
import { combine, checkApproval, baseFor, saltFor, share } from "./suite.mjs";
import { split, join } from "./parties.mjs";
import assert from "node:assert/strict";
const { inputs, expected } = JSON.parse(
  readFileSync(new URL("./vectors.json", import.meta.url)),
);
const f = Object.fromEntries(
  Object.entries(inputs).map(([k, v]) => [k, Buffer.from(v, "hex")]),
);
const cat = (...a) => Buffer.concat(a),
  enc = (s) => Buffer.from(s);
const h = (...a) =>
    createHash("sha384")
      .update(cat(...a))
      .digest(),
  d = (...a) =>
    createHash("sha256")
      .update(cat(...a))
      .digest();
const suite = enc(
  "QGF1/ML-KEM-768+HQC-192-pqcrypto1+X25519/ML-DSA-65+SLH-DSA-SHA2-192f/HKDF-SHA384/AES256GCM",
);
const triple = (x) => [0, 32, 64].map((i) => x.subarray(i, i + 32));
const { one: a, two: b, three: c, four: r, pkI, pkR, ghost: g, u, v } = f,
  ss = triple(f.channelSecrets);
assert.deepEqual(
  a.slice(0, 101),
  cat(enc("QGF1\x01"), d(suite, enc("QGF1/public-vector")), d(pkI), d(pkR)),
);
assert.deepEqual(b.slice(0, 53), cat(enc("QGF1\x02"), h(a)));
assert(checkApproval(pkI, a.slice(0, 5863), a.slice(5863)));
assert(checkApproval(pkR, b.slice(0, 10183), b.slice(10183)));
const t = h(suite, enc("/transcript"), a, b);
for (const [i, flight, prev, label] of [
  [3, c, enc(""), "finish/I"],
  [4, r, c, "finish/R"],
]) {
  const pre = cat(enc("QGF1"), Buffer.from([i]), t);
  assert.deepEqual(
    flight,
    cat(
      pre,
      createHmac("sha384", combine(label, t, ss))
        .update(cat(pre, prev))
        .digest(),
    ),
  );
}
const tr = h(suite, enc("/traffic"), a, b, c, r);
const out = {
  traffic: tr,
  I: combine("record/I", tr, ss),
  R: combine("record/R", tr, ss),
  binding: d(enc("QGF1/channel"), a, b, c, r),
};
const mask = Buffer.from(g.map((x, i) => x ^ u[i] ^ v[i])),
  pads = triple(f.pads);
const parts = split(mask, () => pads.shift());
for (const [j, k] of ["12", "13", "23"])
  assert.deepEqual(Buffer.from(join({ [j]: parts[j], [k]: parts[k] })), mask);
const os = triple(f.objectSecrets),
  base = baseFor(f.ctx, f.request, f.ct);
for (const [i, z] of [..."AB123"].entries())
  out[z] = await share(
    "seal",
    z,
    os[Math.min(i, 2)],
    base,
    { A: u, B: v, ...parts }[z],
    f.ivs.slice(12 * i, 12 * i + 12),
  );
const salt = saltFor(
    base,
    out.A,
    out.B,
    cat(...[..."123"].map((k) => d(out[k]))),
  ),
  key = combine("object", salt, os, g),
  iv = f.ivs.slice(-12);
const plain = Buffer.alloc(4096);
plain.writeUInt32BE(f.data.length);
f.data.copy(plain, 4);
const cipher = createCipheriv("aes-256-gcm", key, iv);
cipher.setAAD(salt);
Object.assign(out, {
  base,
  salt,
  key,
  box: cat(iv, cipher.update(plain), cipher.final(), cipher.getAuthTag()),
});
assert.deepEqual(
  Object.fromEntries(
    Object.entries(out).map(([k, v]) => [k, Buffer.from(v).toString("hex")]),
  ),
  expected,
);
console.log("PASS JavaScript known answers");
