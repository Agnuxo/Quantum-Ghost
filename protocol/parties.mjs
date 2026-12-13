// Francisco Angulo de Lafuente. MIT. QGO1 research profile.
// Trusted local dispatch only. Serialize all API calls, including shutdown.
import {
  Identity,
  group,
  certificate,
  location,
  Session,
  grantKey,
  checkApproval,
  signApproval,
  combine,
  encaps,
  decaps,
  generate,
  baseFor,
  saltFor,
  share,
} from "./suite.mjs";
export { Identity, signApproval };
const api = globalThis.crypto.subtle;
const enc = (x) => new TextEncoder().encode(x);
const P = enc("QGO1"),
  roles = [..."AB12"],
  witnesses = [..."12"];
export const pairs = ["AB", "A1", "A2", "B1", "B2"];
function need(x) {
  if (!x) throw Error("Operation refused");
}
function bytes(x, n) {
  need(x instanceof Uint8Array && x.length === n);
  return new Uint8Array(x);
}
function cat(...xs) {
  const out = new Uint8Array(xs.reduce((n, x) => n + x.length, 0));
  let i = 0;
  for (const a of xs) {
    out.set(a, i);
    i += a.length;
  }
  return out;
}
const draw = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const u32 = (n) => Uint8Array.of(n >>> 24, n >>> 16, n >>> 8, n);
const H = async (...xs) =>
  new Uint8Array(await api.digest("SHA-256", cat(...xs)));
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const only = (o, s) =>
  Object.keys(o).sort().join("") === s && Object.keys(o).length === s.length;
function xor(...xs) {
  const y = new Uint8Array(32);
  for (const x of xs) {
    need(x.length === 32);
    for (let i = 0; i < 32; i++) y[i] ^= x[i];
  }
  return y;
}
export function split(s, random = draw) {
  const pad = random(32);
  return { 1: cat(pad, random(32)), 2: cat(xor(pad, s), random(32)) };
}
export function join(x) {
  need(only(x, "12"));
  return xor(bytes(x["1"], 64).slice(0, 32), bytes(x["2"], 64).slice(0, 32));
}
async function aes(op, key, iv, data, aad) {
  const k = await api.importKey("raw", key, "AES-GCM", false, [op]);
  return new Uint8Array(
    await api[op](
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      k,
      data,
    ),
  );
}
export async function roster(epoch, pins) {
  need(
    Number.isInteger(epoch) &&
      epoch > 0 &&
      epoch < 4294967296 &&
      only(pins, "12AB"),
  );
  const keys = [];
  for (const r of roles) {
    need(pins[r].length === 2);
    for (const key of pins[r]) {
      const pub = bytes(key, 2000);
      need(
        keys.every(
          (x) =>
            !eq(x.slice(0, 1952), pub.slice(0, 1952)) &&
            !eq(x.slice(1952), pub.slice(1952)),
        ),
      );
      keys.push(pub);
    }
  }
  return H(P, enc("/roster"), u32(epoch), ...keys);
}
export class Party {
  #id;
  #attachment;
  #links = {};
  #state = "opening";
  #role;
  #keys;
  #policy;
  #now;
  #end;
  #clock;
  #tx;
  #root;
  #ctx;
  #u;
  #v;
  #priv;
  #req;
  #ct;
  #commits;
  #c;
  #returns = {};
  #pair;
  #manifest;
  #cancelled = false;
  #q;
  #digest;
  #ticket;
  #aad;
  #hashes;
  #commit;
  #final;
  #box;
  #busy = false;
  static async create(
    r,
    id,
    keys,
    epoch,
    tx,
    policy,
    clock = () => performance.now() / 1000,
  ) {
    const p = new Party();
    need(roles.includes(r));
    p.#role = r;
    p.#id = id;
    p.#clock = clock;
    p.#now = clock();
    p.#end = p.#now + 60;
    p.#policy = policy;
    p.#keys = structuredClone(keys);
    p.#tx = bytes(tx, 32);
    p.#root = await roster(epoch, p.#keys);
    need(eq(id.publicKey, p.#keys[r][0]));
    for (const pair of pairs)
      if (pair.includes(r)) {
        const peer = pair.replace(r, "");
        p.#links[peer] = new Session(
          r === pair[0] ? "I" : "R",
          id,
          p.#keys[peer][0],
          cat(P, enc(pair), p.#root, p.#tx),
        );
      }
    p.#live();
    return p;
  }
  #live() {
    const t = this.#clock();
    need(
      !this.#cancelled &&
        this.#state !== "dead" &&
        t >= this.#now &&
        t < this.#end &&
        this.#policy(this.#root.slice()) === true,
    );
    this.#now = t;
  }
  #clear() {
    for (const a of [this.#u, this.#v, this.#c]) a?.fill(0);
    this.#priv?.forEach((k) => k.fill(0));
    this.#priv = undefined;
    this.#u = this.#v = this.#c = undefined;
    for (const x of Object.values(this.#returns)) x.fill(0);
    for (const link of Object.values(this.#links)) link.abort();
    this.#state = "dead";
  }
  abort() {
    this.#cancelled = true;
    if (this.#busy) {
      for (const x of [this.#u, this.#v, this.#c, ...Object.values(this.#returns)]) x?.fill(0);
      return;
    }
    this.#clear();
  }
  toJSON() {
    throw Error("Live state cannot be exported");
  }
  async #run(state, f) {
    need(!this.#busy);
    this.#busy = true;
    try {
      this.#live();
      need(this.#state === state);
      const result = await f();
      this.#live();
      return result;
    } catch {
      this.#clear();
      throw Error("Operation refused");
    } finally {
      this.#busy = false;
    }
  }
  batch(k, incoming) {
    return this.#run("opening", async () => {
      const names = group(this.#role, k);
      need((k === 1 || k === 2) && names.length > 0);
      if (k === 1) need(incoming == null);
      else
        need(
          Object.keys(incoming).length === names.length &&
            names.every((p) => Object.hasOwn(incoming, p)),
        );
      const drafts = {},
        links = {},
        frames = {};
      for (const p of names) {
        const link = (links[p] = this.#links[p.replace(this.#role, "")]);
        drafts[p] =
          k === 1
            ? await link.offerDraft()
            : await link.replyDraft(...incoming[p]);
      }
      this.#live();
      const blob = certificate(this.#id, this.#role, k, drafts),
        ref = location(blob);
      for (const p of names)
        frames[p] = k === 1 ? links[p].commitOne(ref) : links[p].commitTwo(ref);
      return [frames, blob];
    });
  }
  handshake(peer, op, ...args) {
    return this.#run("opening", async () => {
      need(["confirm", "finish", "accept"].includes(op));
      return this.#links[peer][op](...args);
    });
  }
  attachment() {
    this.#live();
    return this.#attachment.slice();
  }
  #auth(r) {
    return cat(P, enc("/approval" + r), this.#ctx, this.#q, this.#digest);
  }
  async #detach(s) {
    need(!this.#attachment);
    const k = draw(32),
      iv = draw(12);
    this.#attachment = cat(
      iv,
      await aes("encrypt", k, iv, bytes(s, 38973), this.#auth(this.#role)),
    );
    const ref = cat(location(this.#attachment), k);
    k.fill(0);
    return ref;
  }
  async #resolve(r, ref, raw) {
    const blob = bytes(raw, 39001);
    need(ref.length === 80 && eq(location(blob), ref.slice(0, 48)));
    return aes(
      "decrypt",
      ref.slice(48),
      blob.slice(0, 12),
      blob.slice(12),
      this.#auth(r),
    );
  }
  bind(manifest) {
    return this.#run("opening", async () => {
      const m = bytes(manifest, 160);
      for (const [i, pair] of pairs.entries())
        if (pair.includes(this.#role)) {
          need(
            eq(
              m.slice(i * 32, i * 32 + 32),
              this.#links[pair.replace(this.#role, "")].binding,
            ),
          );
        }
      this.#manifest = m;
      this.#ctx = await H(P, enc("/scope"), this.#root, this.#tx, m);
      this.#state = { A: "offer", B: "begin" }[this.#role] ?? "store";
    });
  }
  #send(peer, step, body, last = false) {
    return this.#links[peer].seal(cat(P, Uint8Array.of(step), body), last);
  }
  async #read(peer, step, wire, n, last = false) {
    const { data, final } = await this.#links[peer].open(wire);
    need(
      final === last &&
        data.length === n + 5 &&
        eq(data.subarray(0, 4), P) &&
        data[4] === step,
    );
    return data.slice(5);
  }
  #vote(r) {
    return cat(P, enc("/vote" + r), this.#final);
  }
  #verify(r, sig) {
    need(checkApproval(this.#keys[r][1], this.#vote(r), bytes(sig, 38973)));
  }
  async #approve(fn) {
    const meta = structuredClone({
      root: this.#root,
      tx: this.#tx,
      manifest: this.#manifest,
      q: this.#q,
      digest: this.#digest,
      hashes: this.#hashes,
      pair: this.#pair,
    });
    this.#live();
    const s = bytes(await fn(this.#vote(this.#role), meta), 38973);
    this.#live();
    this.#verify(this.#role, s);
    return s;
  }
  begin() {
    return this.#run("begin", async () => {
      this.#q = draw(32);
      const [pk, sk] = await generate();
      this.#priv = sk;
      this.#req = cat(this.#q, pk);
      this.#state = "collect";
      return this.#send("A", 0, this.#req);
    });
  }
  offer(request, input, onOffer) {
    return this.#run("offer", async () => {
      need(
        input instanceof Uint8Array &&
          input.length >= 1 &&
          input.length <= 4092,
      );
      const plain = cat(
        u32(input.length),
        input,
        new Uint8Array(4092 - input.length),
      );
      const b = await this.#read("B", 0, request, 5762);
      this.#q = b.slice(0, 32);
      const [ct, ss] = await encaps(b.slice(32));
      const base = baseFor(this.#ctx, b, ct);
      const g = draw(32),
        u = draw(32),
        v = draw(32),
        parts = split(xor(g, u, v));
      this.#u = await share("seal", "A", ss[0], base, u);
      const wv = await share("seal", "B", ss[1], base, v);
      const wraps = {},
        hs = [];
      for (const r of witnesses) {
        wraps[r] = await share("seal", r, ss[2], base, parts[r]);
        hs.push(await H(wraps[r]));
      }
      const commits = cat(...hs),
        salt = saltFor(base, this.#u, wv, commits);
      const key = combine("object", salt, ss, g),
        iv = draw(12);
      try {
        const box = cat(
          ct,
          wv,
          commits,
          iv,
          await aes("encrypt", key, iv, plain, salt),
        );
        this.#digest = await H(box);
        this.#live();
        need(
          onOffer(
            structuredClone({
              root: this.#root,
              tx: this.#tx,
              digest: this.#digest,
            }),
          ) === true,
        );
        this.#live();
        const messages = { B: await this.#send("B", 1, box) };
        for (const r of witnesses)
          messages[r] = await this.#send(
            r,
            1,
            cat(this.#q, this.#digest, wraps[r]),
          );
        this.#state = "sender";
        return messages;
      } finally {
        for (const t of [plain, key, g, u, v, ...ss, ...Object.values(parts)])
          t.fill(0);
      }
    });
  }
  store(packet) {
    return this.#run("store", async () => {
      const b = await this.#read("A", 1, packet, 156);
      this.#q = b.slice(0, 32);
      this.#digest = b.slice(32, 64);
      this.#c = draw(32);
      const q = draw(32),
        iv = draw(12);
      this.#aad = cat(this.#ctx, this.#q, this.#digest, enc(this.#role), q);
      const token = cat(
        q,
        iv,
        await aes("encrypt", this.#c, iv, b.subarray(64), this.#aad),
      );
      b.fill(0);
      this.#commit = await H(token);
      this.#state = "witness";
      return {
        A: await this.#send("A", 2, this.#commit, true),
        B: await this.#send("B", 2, token),
      };
    });
  }
  collect(box, tickets, pair) {
    return this.#run("collect", async () => {
      need(only(tickets, "12"));
      this.#pair = bytes(pair, 2);
      need(["12"].some((s) => eq(this.#pair, enc(s))));
      const body = await this.#read("A", 1, box, 14346);
      this.#digest = await H(body);
      this.#ct = body.slice(0, 10098);
      this.#v = body.slice(10098, 10158);
      this.#commits = body.slice(10158, 10222);
      this.#box = body.slice(10222);
      this.#ticket = {};
      const hs = [];
      for (const r of witnesses) {
        this.#ticket[r] = await this.#read(r, 2, tickets[r], 152);
        hs.push(await H(this.#ticket[r]));
      }
      this.#hashes = cat(...hs);
      this.#final = await H(
        P,
        enc("/release"),
        this.#ctx,
        this.#q,
        this.#digest,
        this.#hashes,
        this.#pair,
      );
      this.#state = "receiver";
      return this.#send(
        "A",
        3,
        cat(this.#digest, this.#hashes, this.#pair),
        true,
      );
    });
  }
  sender(proof, acks, approve) {
    return this.#run("sender", async () => {
      need(only(acks, "12"));
      const hs = [];
      for (const r of witnesses)
        hs.push(await this.#read(r, 2, acks[r], 32, true));
      const hashes = cat(...hs);
      const agreed = await this.#read("B", 3, proof, 98, true);
      this.#pair = agreed.slice(96);
      this.#hashes = hashes;
      need(
        eq(agreed.slice(0, 96), cat(this.#digest, hashes)) &&
          ["12"].some((s) => eq(this.#pair, enc(s))),
      );
      this.#final = await H(
        P,
        enc("/release"),
        this.#ctx,
        this.#q,
        this.#digest,
        hashes,
        this.#pair,
      );
      const sig = await this.#detach(await this.#approve(approve));
      const packets = { B: await this.#send("B", 4, cat(this.#u, sig), true) };
      this.#u.fill(0);
      for (const r of witnesses)
        packets[r] = await this.#send(r, 4, cat(hashes, this.#pair, sig), true);
      this.#state = "spent";
      return packets;
    });
  }
  receiver(packet, blobA, approve) {
    return this.#run("receiver", async () => {
      const b = await this.#read("A", 4, packet, 140, true);
      try {
        this.#verify("A", await this.#resolve("A", b.slice(60), blobA));
        this.#u = b.slice(0, 60);
      } finally {
        b.fill(0);
      }
      const sig = await this.#detach(await this.#approve(approve));
      const packets = {};
      for (const r of witnesses) {
        this.#returns[r]=draw(32);
        packets[r] = await this.#send(r, 5, cat(this.#ticket[r], sig, this.#returns[r]), true);
      }
      this.#state = "release";
      return packets;
    });
  }
  witness(first, second, blobA, blobB, approve) {
    return this.#run("witness", async () => {
      const a = await this.#read("A", 4, first, 146, true);
      const b = await this.#read("B", 5, second, 264, true);
      const pos = (Number(this.#role) - 1) * 32;
      need(
        eq(await H(b.slice(0, 152)), this.#commit) &&
          eq(a.slice(pos, pos + 32), this.#commit),
      );
      this.#hashes = a.slice(0, 64);
      this.#pair = a.slice(64, 66);
      need(
        ["12"].some((s) => eq(enc(s), this.#pair) && s.includes(this.#role)),
      );
      this.#final = await H(
        P,
        enc("/release"),
        this.#ctx,
        this.#q,
        this.#digest,
        this.#hashes,
        this.#pair,
      );
      this.#verify("A", await this.#resolve("A", a.slice(66), blobA));
      this.#verify("B", await this.#resolve("B", b.slice(152,232), blobB));
      const sig = await this.#approve(approve);
      const fresh = draw(32), iv = draw(12);
      const [k, ad] = grantKey(this.#role, this.#ctx, this.#q, this.#digest, this.#final, this.#commit, b.slice(232), fresh);
      try {
        const grant = cat(fresh, iv, await aes("encrypt", k, iv, this.#c, ad));
        this.#state = "spent";
        return await this.#send("B", 6, cat(grant, sig), true);
      } finally {
        k.fill(0); this.#c.fill(0); fresh.fill(0);
      }
    });
  }
  release(grants) {
    return this.#run("release", async () => {
      const ids = Object.keys(grants);
      need(
        ids.length === 2 &&
          ids.every((i) => witnesses.includes(i)) &&
          eq(enc(ids.sort().join("")), this.#pair),
      );
      const parts = {};
      for (const r of ids) {
        const b = await this.#read(r, 6, grants[r], 39065, true);
        this.#verify(r, b.slice(92));
        const j = (Number(r) - 1) * 32;
        const ticket = this.#ticket[r];
        const [k, ad] = grantKey(r, this.#ctx, this.#q, this.#digest, this.#final, await H(ticket), this.#returns[r], b.slice(0,32));
        const c = await aes("decrypt", k, b.slice(32,44), b.slice(44,92), ad);
        try {
          const aad = cat(this.#ctx, this.#q, this.#digest, enc(r), ticket.slice(0,32));
          parts[r] = await aes("decrypt", c, ticket.slice(32,44), ticket.slice(44), aad);
          need(eq(await H(parts[r]), this.#commits.slice(j,j+32)));
        } finally { c.fill(0); k.fill(0); this.#returns[r].fill(0); }
        b.fill(0);
      }
      const ss = await decaps(this.#priv, this.#ct);
      this.#priv.forEach((k) => k.fill(0));
      this.#priv = undefined;
      const base = baseFor(this.#ctx, this.#req, this.#ct),
        salt = saltFor(base, this.#u, this.#v, this.#commits);
      const u = await share("open", "A", ss[0], base, this.#u),
        v = await share("open", "B", ss[1], base, this.#v);
      for (const r of ids)
        parts[r] = await share("open", r, ss[2], base, parts[r]);
      const key = combine("object", salt, ss, xor(u, v, join(parts)));
      for (const x of [this.#u, this.#v, u, v, ...ss, ...Object.values(parts)])
        x.fill(0);
      try {
        const clear = await aes(
          "decrypt",
          key,
          this.#box.slice(0, 12),
          this.#box.slice(12),
          salt,
        );
        const n = new DataView(clear.buffer).getUint32(0, false);
        need(
          n >= 1 && n <= 4092 && clear.subarray(4 + n).every((x) => x === 0),
        );
        this.#state = "spent";
        for (const link of Object.values(this.#links))
          if (link.state !== "closed") link.abort();
        const out = clear.slice(4, 4 + n);
        clear.fill(0);
        return out;
      } finally {
        key.fill(0);
      }
    });
  }
}
