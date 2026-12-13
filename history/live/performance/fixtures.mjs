// Trusted synthetic test adapter. Never expose this interface to peers. MIT.
// Francisco Angulo de Lafuente • public keys, public fixtures and protected frames only.
import { createHash } from "node:crypto";
import { createInterface } from "node:readline";
import {
  Party,
  Identity,
  roster,
  signApproval,
  split,
  join,
} from "./parties.mjs";
let ids = {},
  nodes = {},
  revoked = false,
  t = 0,
  offer = null;
function map(x, f) {
  if (typeof x === "string" || x instanceof Uint8Array) return f(x);
  if (x == null) return null;
  if (Array.isArray(x)) return x.map((y) => map(y, f));
  return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, map(v, f)]));
}
const unhex = (x) => new Uint8Array(Buffer.from(x, "hex")),
  hex = (x) => Buffer.from(x).toString("hex");
const eq = (a, b) => a.length === b.length && a.every((x, j) => x === b[j]);
async function run({ role: r, op, args, mode, cmd }) {
  if (op === "new") {
    ids[r] = [Identity.generate(), Identity.generate()];
    return ids[r].map((i) => i.publicKey);
  }
  if (op === "clear") {
    for (const node of Object.values(nodes)) node.abort();
    for (const pair of Object.values(ids)) for (const id of pair) id.destroy();
    nodes = {};
    ids = {};
    revoked = false;
    t = 0;
    offer = null;
    return;
  }
  if (op === "expired") {
    t = 61;
    return;
  }
  if (op === "revoked") {
    revoked = true;
    return;
  }
  const a = map(args ?? [], unhex);
  if (op === "vector") {
    let i = 0;
    const shares = split(a[0], () => a[1][i++]);
    return [
      shares,
      ...["12", "13", "23"].map(([x, y]) =>
        join({ [x]: shares[x], [y]: shares[y] }),
      ),
    ];
  }
  if (op === "init") {
    const root = await roster(1, a[0]);
    nodes[r] = await Party.create(
      r,
      ids[r][0],
      a[0],
      1,
      a[1],
      (v) => !revoked && eq(v, root),
      () => t,
    );
    return;
  }
  if (op === "batch") return nodes[r].batch(cmd[1], a[0]);
  if (op === "handshake") return nodes[r].handshake(cmd[0], cmd[1], ...a);
  if (mode === "cancel") {
    let invoked = false;
    const task = nodes[r][op](...a, () => {
      invoked = true;
      throw Error("unexpected callback");
    });
    nodes[r].abort();
    try {
      await task;
    } catch {
      return new TextEncoder().encode(invoked ? "invoked" : "cancelled");
    }
    return new TextEncoder().encode("accepted");
  }
  if (op === "offer")
    a.push((out) => {
      offer = out;
      return mode !== "refuse";
    });
  if (["sender", "receiver", "witness"].includes(op))
    a.push((m, meta) => {
      if (
        r === "A" &&
        !["root", "tx", "digest"].every((k) => eq(offer[k], meta[k]))
      )
        throw Error("object intent");
      const digest = (...xs) => {
        const h = createHash("sha256");
        for (const x of xs) h.update(x);
        return h.digest();
      };
      const scope = digest("QGF2/scope", meta.root, meta.tx, meta.manifest);
      const approved = digest(
        "QGF2/release",
        scope,
        meta.q,
        meta.digest,
        meta.hashes,
        meta.pair,
      );
      if (!eq(m.slice(10), approved)) throw Error("binding");
      if (mode === "pending")
        return new Promise((resolve) =>
          setTimeout(() => {
            nodes[r].abort();
            resolve(signApproval(ids[r][1], m));
          }, 5),
        );
      if (mode === "deny") throw Error("denied");
      if (mode === "changed") m[m.length - 1] ^= 1;
      return signApproval(ids[r][mode === "transport" ? 0 : 1], m);
    });
  return nodes[r][op](...a);
}
for await (const s of createInterface({ input: process.stdin })) {
  try {
    const x = await run(JSON.parse(s));
    process.stdout.write(JSON.stringify({ ok: true, val: map(x, hex) }) + "\n");
  } catch {
    process.stdout.write('{"ok":false}\n');
  }
}
close();
import { close } from "./suite.mjs";
