// Public QGF2 attachment known answers. MIT. Francisco Angulo de Lafuente.
import { readFileSync } from "node:fs";
import { createDecipheriv } from "node:crypto";
import assert from "node:assert/strict";
import { authenticate, location, checkApproval } from "./suite.mjs";
const v = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url)));
const f = Object.fromEntries(
  Object.entries(v).map(([k, x]) => [k, Buffer.from(x, "hex")]),
);
for (const k of ["AB", "A1", "A2", "A3"])
  authenticate(f.pk, k, 1, f[k], f.cert);
assert.throws(() => authenticate(f.pk, "AB", 1, f.A1, f.cert));
assert.deepEqual(Buffer.from(location(f.blob)), f.ref.subarray(0, 48));
const dec = createDecipheriv(
  "aes-256-gcm",
  f.ref.subarray(48),
  f.blob.subarray(0, 12),
);
dec.setAAD(
  Buffer.concat([Buffer.from("QGF2/approvalA"), f.ctx, f.q, f.digest]),
);
dec.setAuthTag(f.blob.subarray(-16));
const sig = Buffer.concat([dec.update(f.blob.subarray(12, -16)), dec.final()]);
assert(checkApproval(f.approval, f.msg, sig));
console.log("PASS JavaScript attachment vector");
