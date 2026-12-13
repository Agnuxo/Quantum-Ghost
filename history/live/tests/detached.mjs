// Synthetic fixtures only. The binary pipe is a local test boundary, never a transport.
// Francisco Angulo de Lafuente, 2026. MIT.
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {CAPSULE_SIZE, LIMIT, pack, unpack, InvalidObject} from "../js/detached.mjs";
const [mode, sizeText] = process.argv.slice(2);
const n = Number(sizeText);
function check(ok) { if (!ok) throw new Error("Detached fixture mismatch"); }
const pattern = Buffer.from(Array.from({length: 256}, (_, i) => i));
const fixture = size => Buffer.allocUnsafe(size).fill(pattern);
const flipped = (bytes, i) => {
  const b = Buffer.from(bytes);
  b[i] ^= 1;
  return b;
};
const withHash = (capsule, blob) => {
  const c = Buffer.from(capsule);
  createHash("sha256").update(blob).digest().copy(c, 4);
  return c;
};
if (mode === "negative") {
  const source = fixture(257);
  const pending = pack(source);
  source.fill(0);
  const {capsule: c, blob: b} = await pending;
  const other = await pack(fixture(257));
  check(!Buffer.from(c).equals(other.capsule) && !Buffer.from(b).equals(other.blob));
  const tag = flipped(b, b.length - 1), len = flipped(b, 19), magic = flipped(b, 0);
  const cases = [
    ["empty", () => pack(new Uint8Array(0))],
    ["oversize", () => pack(new Uint8Array(LIMIT + 1))],
    ["short capsule", () => unpack(c.subarray(1), b)],
    ["bad capsule magic", () => unpack(flipped(c, 0), b)],
    ["wrong key", () => unpack(flipped(c, 67), b)],
    ["wrong digest", () => unpack(flipped(c, 4), b)],
    ["swapped object", () => unpack(c, other.blob)],
    ["corrupt ciphertext", () => unpack(c, flipped(b, 20))],
    ["truncated blob", () => unpack(c, b.subarray(0, b.length - 1))],
    ["bad blob magic", () => unpack(withHash(c, magic), magic)],
    ["false length", () => unpack(withHash(c, len), len)],
    ["bad tag with recomputed digest", () => unpack(withHash(c, tag), tag)]
  ];
  const rejected = [];
  for (const [label, attempt] of cases) {
    try { await attempt(); } catch (e) {
      if (!(e instanceof InvalidObject)) throw e;
      rejected.push(label);
      continue;
    }
    throw new Error("Unexpected acceptance of " + label);
  }
  const recovered = unpack(c, b);
  c.fill(0);
  b.fill(0);
  check(fixture(257).equals(await recovered));
  process.stdout.write(JSON.stringify(rejected));
} else {
  check([1, 16001, 1048576, LIMIT].includes(n));
  if (mode === "pack") {
    const data = await pack(fixture(n));
    process.stdout.write(data.capsule);
    process.stdout.write(data.blob);
  } else if (mode === "open") {
    const wire = readFileSync(0);
    check(wire.length === n + 36 + CAPSULE_SIZE);
    const bytes = await unpack(wire.subarray(0, CAPSULE_SIZE), wire.subarray(CAPSULE_SIZE));
    check(fixture(n).equals(bytes));
    process.stdout.write("PASS");
  } else throw new Error("Unknown synthetic fixture");
}
