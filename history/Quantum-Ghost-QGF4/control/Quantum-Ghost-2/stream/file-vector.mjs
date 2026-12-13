// QGF2.1 whole-file interoperability oracle. Public test data only. MIT.
// Deliberately limited to small public vectors. Never logs key material.
import {
  createHash,
  hkdfSync,
  createCipheriv,
  createDecipheriv,
  randomBytes,
} from "node:crypto";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const unit = 4092,
  wire = 4108,
  cap = unit * 512;
const sha = (x) => createHash("sha384").update(x).digest();
function num(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
}
function aes(master, head, i, open) {
  const ad = Buffer.concat([head, num(i)]);
  const key = hkdfSync(
    "sha384",
    master,
    head.subarray(8, 40),
    Buffer.concat([Buffer.from("QG21/page"), ad]),
    32,
  );
  const nonce = Buffer.concat([Buffer.alloc(8), num(i)]);
  const box = (open ? createDecipheriv : createCipheriv)(
    "aes-256-gcm",
    key,
    nonce,
  );
  box.setAAD(ad);
  return box;
}
function inspect(file, desc, expected, suite) {
  assert.equal(desc.length, 180);
  assert(["QGF2", "QG22"].includes(suite));
  const head = desc.subarray(0, 44);
  assert(head.subarray(0, 8).equals(Buffer.from("QG21" + suite)));
  assert(head.equals(file.subarray(0, 44)));
  const size = Number(desc.readBigUInt64BE(44)),
    n = head.readUInt32BE(40);
  assert(size > 0 && size <= cap && Math.ceil(size / unit) === n);
  assert.equal(file.length, 44 + wire * n);
  assert(sha(file).equals(desc.subarray(84, 132)));
  const chunks = [];
  for (let i = 0; i < n; ++i) {
    const data = file.subarray(44 + i * wire, 44 + (i + 1) * wire);
    const box = aes(desc.subarray(52, 84), head, i, true);
    box.setAuthTag(data.subarray(unit));
    chunks.push(box.update(data.subarray(0, unit)), box.final());
  }
  const whole = Buffer.concat(chunks);
  assert(whole.subarray(size).every((v) => v === 0));
  const digest = sha(whole.subarray(0, size));
  assert(digest.equals(desc.subarray(132)) && digest.equals(expected));
  return whole.subarray(0, size);
}
function seal(data, suite) {
  assert(
    data.length > 0 && data.length <= cap && ["QGF2", "QG22"].includes(suite),
  );
  const n = Math.ceil(data.length / unit),
    key = randomBytes(32);
  const head = Buffer.concat([
    Buffer.from("QG21" + suite),
    randomBytes(32),
    num(n),
  ]);
  const out = [head];
  for (let i = 0; i < n; i++) {
    const block = Buffer.alloc(unit);
    data.copy(block, 0, i * unit, (i + 1) * unit);
    const ctx = aes(key, head, i, false);
    out.push(ctx.update(block), ctx.final(), ctx.getAuthTag());
  }
  const file = Buffer.concat(out);
  const desc = Buffer.concat([
    head,
    Buffer.alloc(4),
    num(data.length),
    key,
    sha(file),
    sha(data),
  ]);
  return { file: file.toString("hex"), desc: desc.toString("hex") };
}
const example = JSON.parse(
  readFileSync(
    process.argv[2] || new URL("./file-vector.json", import.meta.url),
  ),
);
const B = (s) => Buffer.from(s, "hex");
for (const v of example) {
  const file = B(v.file),
    d = B(v.desc),
    h = B(v.digest);
  const clear = inspect(file, d, h, v.profile);
  for (const off of [0, 4, 43, 51, 60, 99, 179]) {
    const bad = Buffer.from(d);
    bad[off] ^= 1;
    assert.throws(() => inspect(file, bad, h, v.profile));
  }
  const altered = Buffer.from(file);
  altered[55] ^= 1;
  const forged = Buffer.from(d);
  sha(altered).copy(forged, 84);
  assert.throws(() => inspect(altered, forged, h, v.profile));
  const trade = seal(clear, v.profile);
  assert(inspect(B(trade.file), B(trade.desc), h, v.profile).equals(clear));
  if (process.argv[3] === "roundtrip") console.log(JSON.stringify(trade));
}
if (process.argv[3] !== "roundtrip")
  console.log("PASS Node file vectors and rejection checks");
