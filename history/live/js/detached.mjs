// Francisco Angulo de Lafuente, 2026. MIT.
// QGL1 detached object profile. Never publish or log the secret capsule.
export const LIMIT = 64 * 1024 * 1024;
export const CAPSULE_SIZE = 68;
export class InvalidObject extends Error {
  constructor() { super("Detached object rejected"); }
}
const crypto = globalThis.crypto;
const magic = s => new TextEncoder().encode(s);
const blobMagic = magic("QGB1");
const capsuleMagic = magic("QGK1");
function check(ok) { if (!ok) throw new InvalidObject(); }
function snapshot(bytes, min, max) {
  check(bytes instanceof Uint8Array && bytes.length >= min && bytes.length <= max);
  return new Uint8Array(bytes);
}
function equal(left, right) {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}
const digest = async data => new Uint8Array(await crypto.subtle.digest("SHA-256", data));
const keyFor = (key, use) => crypto.subtle.importKey("raw", key, "AES-GCM", false, [use]);
const params = header => ({
  name: "AES-GCM", iv: header.subarray(4, 16), additionalData: header, tagLength: 128
});

// The blob can travel separately. Pass the capsule only into a fresh QGL1 operation.
export async function pack(bytes) {
  const data = snapshot(bytes, 1, LIMIT);
  const raw = new Uint8Array(32);
  try {
    crypto.getRandomValues(raw);
    const header = new Uint8Array(20);
    header.set(blobMagic);
    crypto.getRandomValues(header.subarray(4, 16));
    new DataView(header.buffer).setUint32(16, data.length, false);
    const key = await keyFor(raw, "encrypt");
    const encrypted = await crypto.subtle.encrypt(params(header), key, data);
    const blob = new Uint8Array(data.length + 36);
    blob.set(header);
    blob.set(new Uint8Array(encrypted), 20);
    const capsule = new Uint8Array(CAPSULE_SIZE);
    capsule.set(capsuleMagic);
    capsule.set(await digest(blob), 4);
    capsule.set(raw, 36);
    return {capsule, blob};
  } finally {
    data.fill(0);
    raw.fill(0);
  }
}

// Use only with a capsule released through the authorized recipient API.
export async function unpack(secret, input) {
  const capsule = snapshot(secret, CAPSULE_SIZE, CAPSULE_SIZE);
  try {
    const blob = snapshot(input, 37, LIMIT + 36);
    check(equal(capsule.subarray(0, 4), capsuleMagic));
    check(equal(blob.subarray(0, 4), blobMagic));
    check(new DataView(blob.buffer).getUint32(16, false) === blob.length - 36);
    check(equal(await digest(blob), capsule.subarray(4, 36)));
    const key = await keyFor(capsule.subarray(36), "decrypt");
    const plain = await crypto.subtle.decrypt(params(blob.subarray(0, 20)), key, blob.subarray(20));
    return new Uint8Array(plain);
  } catch {
    throw new InvalidObject();
  } finally {
    capsule.fill(0);
  }
}
