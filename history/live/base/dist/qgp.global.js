/*!
Quantum Ghost Protocol · experimental reference under MIT
MIT License

Copyright (c) 2026 Francisco Angulo de Lafuente

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
Bundled third-party packages under MIT
@noble/hashes
The MIT License (MIT)

Copyright (c) 2022 Paul Miller (https://paulmillr.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the “Software”), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
@noble/post-quantum
The MIT License (MIT)

Copyright (c) 2024 Paul Miller (https://paulmillr.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the “Software”), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
var QGP = (() => {
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };
  var __copyProps = (to, from, except, desc) => {
    if (from && typeof from === "object" || typeof from === "function") {
      for (let key of __getOwnPropNames(from))
        if (!__hasOwnProp.call(to, key) && key !== except)
          __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
    }
    return to;
  };
  var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

  // js/qgp.js
  var qgp_exports = {};
  __export(qgp_exports, {
    Identity: () => Identity,
    ProtocolError: () => ProtocolError,
    Session: () => Session
  });

  // node_modules/@noble/hashes/utils.js
  function isBytes(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
  }
  var atitle = (title) => title ? `"${title}" ` : "";
  var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  function anumber(n, title = "") {
    if (typeof n !== "number")
      throw new TypeError(atitle(title) + "expected number, got " + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
      throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
    return n;
  }
  function _checkOutputLength(length, title = "outputLen") {
    anumber(length, title);
    if (length >= 2 ** 29)
      throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
    return length;
  }
  function abool(value, title = "") {
    if (typeof value !== "boolean")
      throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function abytes(value, length, title = "") {
    if (isBytes(value) && (length === void 0 || value.length === length))
      return value;
    if (length !== void 0)
      anumber(length, "length");
    const bytes2 = isBytes(value);
    const ofLen = length !== void 0 ? ` of length ${length}` : "";
    const got = bytes2 ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes2)
      throw new TypeError(message);
    throw new RangeError(message);
  }
  function ahash(h) {
    if (typeof h !== "function" || typeof h.create !== "function")
      throw new TypeError("expected hash wrapped by utils.createHasher");
    if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
      throw new TypeError("expected a byte-stream hash");
    anumber(h.outputLen);
    anumber(h.blockLen);
    if (h.outputLen < 1 || h.blockLen < 1)
      throw new Error("hash blockLen / outputLen must be >= 1");
  }
  var aobject = (value, label) => {
    if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
      throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
  };
  var aopts = (value, label) => {
    aobject(value, label);
    if (ArrayBuffer.isView(value))
      throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
    if (hasOwn(value, "__proto__"))
      throw new TypeError(`"${label}.__proto__" is not allowed`);
  };
  function aexists(instance, checkFinished = true) {
    if (checkFinished !== true && checkFinished !== false)
      throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
    if (instance.destroyed)
      throw new Error("hash was destroyed");
    if (checkFinished && instance.finished)
      throw new Error("digest() was already called");
  }
  function aoutput(out, instance) {
    abytes(out, void 0, "output");
    const min = instance.outputLen;
    if (!(out.length >= min)) {
      throw new RangeError('"output" expected length >= ' + min);
    }
  }
  function _i32(arr) {
    return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
  }
  function clean(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
  function byteSwap(word) {
    return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
  }
  function byteSwap32(arr) {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = byteSwap(arr[i]);
    }
    return arr;
  }
  var swap32IfBE = isLE ? (u) => u : byteSwap32;
  var hasHexBuiltin = /* @__PURE__ */ (() => (
    // @ts-ignore
    typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
  ))();
  var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
  function bytesToHex(bytes2) {
    abytes(bytes2);
    if (hasHexBuiltin)
      return bytes2.toHex();
    const batch = [];
    let hex = "";
    for (const byte of bytes2) {
      batch.push(hexes[byte]);
      if (batch.length === 4096) {
        hex += batch.join("");
        batch.length = 0;
      }
    }
    return hex + batch.join("");
  }
  function concatBytes(...arrays) {
    let sum = 0;
    for (let i = 0; i < arrays.length; i++) {
      const a = arrays[i];
      abytes(a);
      sum += a.length;
    }
    const res = new Uint8Array(sum);
    for (let i = 0, pad = 0; i < arrays.length; i++) {
      const a = arrays[i];
      res.set(a, pad);
      pad += a.length;
    }
    return res;
  }
  function checkOpts(defaults, opts, title = "opts", keys = []) {
    aopts(defaults, "defaults");
    if (opts !== void 0)
      aopts(opts, title);
    const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
    if (opts === void 0)
      return merged;
    const proto = Object.getPrototypeOf(opts);
    if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
      return merged;
    for (const k of keys.concat(Object.keys(defaults))) {
      if (hasOwn(opts, k)) {
        if (!Object.prototype.propertyIsEnumerable.call(opts, k))
          merged[k] = opts[k];
      } else if (k in opts) {
        for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
          if (!hasOwn(p, k))
            continue;
          if (p === Object.prototype)
            break;
          throw new TypeError(`"${k}" option must be an own property`);
        }
      }
    }
    return merged;
  }
  function _hashOnce(hash2, message) {
    try {
      _checkOutputLength(hash2.outputLen);
      return hash2.update(message).digest();
    } catch (error) {
      hash2.destroy();
      throw error;
    }
  }
  function _digestOutput(hash2) {
    let out;
    try {
      out = new Uint8Array(_checkOutputLength(hash2.outputLen));
      hash2.digestInto(out);
      return out;
    } catch (error) {
      if (out)
        clean(out);
      hash2.destroy();
      throw error;
    }
  }
  function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
    const U8_PROTOTYPE = Uint8Array.prototype;
    const GET_PROTOTYPE = Object.getPrototypeOf;
    const IS_VIEW = ArrayBuffer.isView;
    const HAS_OWN = Object.prototype.hasOwnProperty;
    const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
    const oneShot = (msg, opts) => (
      // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
      // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
      // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
      onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
    );
    return Object.freeze(Object.assign(oneShot, stateful));
  }
  function _initHasher(hashC, hashCons, info) {
    const tmp = hashCons(void 0);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = (opts) => hashCons(opts);
    if (info)
      Object.assign(hashC, info);
    return Object.freeze(hashC);
  }
  function _createHasher(hashCons, info) {
    const hashC = (msg, opts) => {
      const h = hashCons(opts);
      try {
        return h.update(msg).digest();
      } catch (error) {
        h.destroy();
        throw error;
      }
    };
    return _initHasher(hashC, hashCons, info);
  }
  function _createXOFHasher(hashCons, info) {
    const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
    return _initHasher(hashC, hashCons, info);
  }
  function randomBytes(bytesLength = 32) {
    anumber(bytesLength, "bytesLength");
    const cr = typeof globalThis === "object" ? globalThis.crypto : null;
    if (typeof cr?.getRandomValues !== "function")
      throw new Error("crypto.getRandomValues must be defined");
    if (bytesLength > 65536)
      throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
    return cr.getRandomValues(new Uint8Array(bytesLength));
  }
  var oidNist = (suffix) => ({
    // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
    // Larger suffix values would need base-128 OID encoding and a different length byte.
    oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
  });

  // node_modules/@noble/hashes/sha3.js
  var SHA3_IOTA = /* @__PURE__ */ (() => {
    const t = new Int32Array(48);
    for (let round = 0, R = 1; round < 24; round++) {
      for (let j = 0; j < 7; j++) {
        R = (R << 1 ^ (R >> 7) * 113) & 255;
        if (R & 2) {
          if (j === 0)
            t[round] ^= 1;
          else
            t[round + 24] ^= 1 << (1 << j - 1) - 1;
        }
      }
    }
    return t;
  })();
  var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
  var rotl = (x, s) => x << s | x >>> 32 - s;
  function keccakP1600BI(s, rounds) {
    const t = SHA3_SCRATCH;
    let v;
    let c0, c1, c2, c3, c4;
    let c5, c6, c7, c8, c9;
    let d0, d1, d2, d3, d4;
    let d5, d6, d7, d8, d9;
    let e0, e1, e2, e3, e4;
    c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
    c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
    c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
    c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
    c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
    c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
    c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
    c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
    c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
    c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
    const start = 24 - rounds;
    for (let round = start & ~1; round < 24; round++) {
      if (round < start)
        t.set(s);
      else {
        const a = s, b = t;
        d0 = rotl(c3, 1) ^ c8;
        d1 = c2 ^ c9;
        d2 = rotl(c5, 1) ^ c0;
        d3 = c4 ^ c1;
        d4 = rotl(c7, 1) ^ c2;
        d5 = c6 ^ c3;
        d6 = rotl(c9, 1) ^ c4;
        d7 = c8 ^ c5;
        d8 = rotl(c1, 1) ^ c6;
        d9 = c0 ^ c7;
        e0 = a[0] ^ d0;
        e1 = rotl(a[12] ^ d2, 22);
        e2 = rotl(a[25] ^ d5, 22);
        e3 = rotl(a[37] ^ d7, 11);
        e4 = rotl(a[48] ^ d8, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
        b[0] = v;
        c0 = v;
        v = e1 ^ ~e2 & e3;
        b[2] = v;
        c2 = v;
        v = ~e2 ^ (e3 | e4);
        b[4] = v;
        c4 = v;
        v = e3 ^ e4 & e0;
        b[6] = v;
        c6 = v;
        v = e4 ^ (e0 | e1);
        b[8] = v;
        c8 = v;
        e0 = rotl(a[6] ^ d6, 14);
        e1 = rotl(a[18] ^ d8, 10);
        e2 = rotl(a[21] ^ d1, 2);
        e3 = rotl(a[33] ^ d3, 23);
        e4 = rotl(a[45] ^ d5, 31);
        v = e0 ^ e1 & e2;
        b[10] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[12] = v;
        c2 ^= v;
        v = e2 ^ (~e3 | e4);
        b[14] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[16] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[18] = v;
        c8 ^= v;
        e0 = rotl(a[3] ^ d3, 1);
        e1 = rotl(a[14] ^ d4, 3);
        e2 = rotl(a[27] ^ d7, 13);
        e3 = rotl(a[38] ^ d8, 4);
        e4 = rotl(a[40] ^ d0, 9);
        v = e0 ^ e1 & e2;
        b[20] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[22] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[24] = v;
        c4 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[26] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[28] = v;
        c8 ^= v;
        e0 = rotl(a[9] ^ d9, 14);
        e1 = rotl(a[10] ^ d0, 18);
        e2 = rotl(a[22] ^ d2, 5);
        e3 = rotl(a[35] ^ d5, 8);
        e4 = rotl(a[46] ^ d6, 28);
        v = e0 ^ (e1 | e2);
        b[30] = v;
        c0 ^= v;
        v = e1 ^ e2 & ~e3;
        b[32] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[34] = v;
        c4 ^= v;
        v = e3 ^ (e4 | e0);
        b[36] = v;
        c6 ^= v;
        v = e4 ^ e0 & e1;
        b[38] = v;
        c8 ^= v;
        e0 = rotl(a[4] ^ d4, 31);
        e1 = rotl(a[17] ^ d7, 28);
        e2 = rotl(a[29] ^ d9, 20);
        e3 = rotl(a[31] ^ d1, 21);
        e4 = rotl(a[42] ^ d2, 1);
        v = e0 ^ e1 & e2;
        b[40] = v;
        c0 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[42] = v;
        c2 ^= v;
        v = e2 ^ (e3 | e4);
        b[44] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[46] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[48] = v;
        c8 ^= v;
        e0 = a[1] ^ d1;
        e1 = rotl(a[13] ^ d3, 22);
        e2 = rotl(a[24] ^ d4, 21);
        e3 = rotl(a[36] ^ d6, 10);
        e4 = rotl(a[49] ^ d9, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
        b[1] = v;
        c1 = v;
        v = e1 ^ ~e2 & e3;
        b[3] = v;
        c3 = v;
        v = ~e2 ^ (e3 | e4);
        b[5] = v;
        c5 = v;
        v = e3 ^ e4 & e0;
        b[7] = v;
        c7 = v;
        v = e4 ^ (e0 | e1);
        b[9] = v;
        c9 = v;
        e0 = rotl(a[7] ^ d7, 14);
        e1 = rotl(a[19] ^ d9, 10);
        e2 = rotl(a[20] ^ d0, 1);
        e3 = rotl(a[32] ^ d2, 22);
        e4 = rotl(a[44] ^ d4, 30);
        v = e0 ^ e1 & e2;
        b[11] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[13] = v;
        c3 ^= v;
        v = e2 ^ (~e3 | e4);
        b[15] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[17] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[19] = v;
        c9 ^= v;
        e0 = a[2] ^ d2;
        e1 = rotl(a[15] ^ d5, 3);
        e2 = rotl(a[26] ^ d6, 12);
        e3 = rotl(a[39] ^ d9, 4);
        e4 = rotl(a[41] ^ d1, 9);
        v = e0 ^ e1 & e2;
        b[21] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[23] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[25] = v;
        c5 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[27] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[29] = v;
        c9 ^= v;
        e0 = rotl(a[8] ^ d8, 13);
        e1 = rotl(a[11] ^ d1, 18);
        e2 = rotl(a[23] ^ d3, 5);
        e3 = rotl(a[34] ^ d4, 7);
        e4 = rotl(a[47] ^ d7, 28);
        v = e0 ^ (e1 | e2);
        b[31] = v;
        c1 ^= v;
        v = e1 ^ e2 & ~e3;
        b[33] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[35] = v;
        c5 ^= v;
        v = e3 ^ (e4 | e0);
        b[37] = v;
        c7 ^= v;
        v = e4 ^ e0 & e1;
        b[39] = v;
        c9 ^= v;
        e0 = rotl(a[5] ^ d5, 31);
        e1 = rotl(a[16] ^ d6, 27);
        e2 = rotl(a[28] ^ d8, 19);
        e3 = rotl(a[30] ^ d0, 20);
        e4 = rotl(a[43] ^ d3, 1);
        v = e0 ^ e1 & e2;
        b[41] = v;
        c1 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[43] = v;
        c3 ^= v;
        v = e2 ^ (e3 | e4);
        b[45] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[47] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[49] = v;
        c9 ^= v;
      }
      round++;
      {
        const a = t, b = s;
        d0 = rotl(c3, 1) ^ c8;
        d1 = c2 ^ c9;
        d2 = rotl(c5, 1) ^ c0;
        d3 = c4 ^ c1;
        d4 = rotl(c7, 1) ^ c2;
        d5 = c6 ^ c3;
        d6 = rotl(c9, 1) ^ c4;
        d7 = c8 ^ c5;
        d8 = rotl(c1, 1) ^ c6;
        d9 = c0 ^ c7;
        e0 = a[0] ^ d0;
        e1 = rotl(a[12] ^ d2, 22);
        e2 = rotl(a[25] ^ d5, 22);
        e3 = rotl(a[37] ^ d7, 11);
        e4 = rotl(a[48] ^ d8, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
        b[0] = v;
        c0 = v;
        v = e1 ^ ~e2 & e3;
        b[2] = v;
        c2 = v;
        v = ~e2 ^ (e3 | e4);
        b[4] = v;
        c4 = v;
        v = e3 ^ e4 & e0;
        b[6] = v;
        c6 = v;
        v = e4 ^ (e0 | e1);
        b[8] = v;
        c8 = v;
        e0 = rotl(a[6] ^ d6, 14);
        e1 = rotl(a[18] ^ d8, 10);
        e2 = rotl(a[21] ^ d1, 2);
        e3 = rotl(a[33] ^ d3, 23);
        e4 = rotl(a[45] ^ d5, 31);
        v = e0 ^ e1 & e2;
        b[10] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[12] = v;
        c2 ^= v;
        v = e2 ^ (~e3 | e4);
        b[14] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[16] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[18] = v;
        c8 ^= v;
        e0 = rotl(a[3] ^ d3, 1);
        e1 = rotl(a[14] ^ d4, 3);
        e2 = rotl(a[27] ^ d7, 13);
        e3 = rotl(a[38] ^ d8, 4);
        e4 = rotl(a[40] ^ d0, 9);
        v = e0 ^ e1 & e2;
        b[20] = v;
        c0 ^= v;
        v = e1 ^ (e2 | e3);
        b[22] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[24] = v;
        c4 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[26] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[28] = v;
        c8 ^= v;
        e0 = rotl(a[9] ^ d9, 14);
        e1 = rotl(a[10] ^ d0, 18);
        e2 = rotl(a[22] ^ d2, 5);
        e3 = rotl(a[35] ^ d5, 8);
        e4 = rotl(a[46] ^ d6, 28);
        v = e0 ^ (e1 | e2);
        b[30] = v;
        c0 ^= v;
        v = e1 ^ e2 & ~e3;
        b[32] = v;
        c2 ^= v;
        v = e2 ^ e3 & e4;
        b[34] = v;
        c4 ^= v;
        v = e3 ^ (e4 | e0);
        b[36] = v;
        c6 ^= v;
        v = e4 ^ e0 & e1;
        b[38] = v;
        c8 ^= v;
        e0 = rotl(a[4] ^ d4, 31);
        e1 = rotl(a[17] ^ d7, 28);
        e2 = rotl(a[29] ^ d9, 20);
        e3 = rotl(a[31] ^ d1, 21);
        e4 = rotl(a[42] ^ d2, 1);
        v = e0 ^ e1 & e2;
        b[40] = v;
        c0 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[42] = v;
        c2 ^= v;
        v = e2 ^ (e3 | e4);
        b[44] = v;
        c4 ^= v;
        v = e3 ^ e4 & e0;
        b[46] = v;
        c6 ^= v;
        v = e4 ^ (e0 | e1);
        b[48] = v;
        c8 ^= v;
        e0 = a[1] ^ d1;
        e1 = rotl(a[13] ^ d3, 22);
        e2 = rotl(a[24] ^ d4, 21);
        e3 = rotl(a[36] ^ d6, 10);
        e4 = rotl(a[49] ^ d9, 7);
        v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
        b[1] = v;
        c1 = v;
        v = e1 ^ ~e2 & e3;
        b[3] = v;
        c3 = v;
        v = ~e2 ^ (e3 | e4);
        b[5] = v;
        c5 = v;
        v = e3 ^ e4 & e0;
        b[7] = v;
        c7 = v;
        v = e4 ^ (e0 | e1);
        b[9] = v;
        c9 = v;
        e0 = rotl(a[7] ^ d7, 14);
        e1 = rotl(a[19] ^ d9, 10);
        e2 = rotl(a[20] ^ d0, 1);
        e3 = rotl(a[32] ^ d2, 22);
        e4 = rotl(a[44] ^ d4, 30);
        v = e0 ^ e1 & e2;
        b[11] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[13] = v;
        c3 ^= v;
        v = e2 ^ (~e3 | e4);
        b[15] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[17] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[19] = v;
        c9 ^= v;
        e0 = a[2] ^ d2;
        e1 = rotl(a[15] ^ d5, 3);
        e2 = rotl(a[26] ^ d6, 12);
        e3 = rotl(a[39] ^ d9, 4);
        e4 = rotl(a[41] ^ d1, 9);
        v = e0 ^ e1 & e2;
        b[21] = v;
        c1 ^= v;
        v = e1 ^ (e2 | e3);
        b[23] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[25] = v;
        c5 ^= v;
        v = e3 ^ (e4 | ~e0);
        b[27] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[29] = v;
        c9 ^= v;
        e0 = rotl(a[8] ^ d8, 13);
        e1 = rotl(a[11] ^ d1, 18);
        e2 = rotl(a[23] ^ d3, 5);
        e3 = rotl(a[34] ^ d4, 7);
        e4 = rotl(a[47] ^ d7, 28);
        v = e0 ^ (e1 | e2);
        b[31] = v;
        c1 ^= v;
        v = e1 ^ e2 & ~e3;
        b[33] = v;
        c3 ^= v;
        v = e2 ^ e3 & e4;
        b[35] = v;
        c5 ^= v;
        v = e3 ^ (e4 | e0);
        b[37] = v;
        c7 ^= v;
        v = e4 ^ e0 & e1;
        b[39] = v;
        c9 ^= v;
        e0 = rotl(a[5] ^ d5, 31);
        e1 = rotl(a[16] ^ d6, 27);
        e2 = rotl(a[28] ^ d8, 19);
        e3 = rotl(a[30] ^ d0, 20);
        e4 = rotl(a[43] ^ d3, 1);
        v = e0 ^ e1 & e2;
        b[41] = v;
        c1 ^= v;
        v = e1 ^ (e2 | ~e3);
        b[43] = v;
        c3 ^= v;
        v = e2 ^ (e3 | e4);
        b[45] = v;
        c5 ^= v;
        v = e3 ^ e4 & e0;
        b[47] = v;
        c7 ^= v;
        v = e4 ^ (e0 | e1);
        b[49] = v;
        c9 ^= v;
      }
    }
  }
  function unshuffle32(x) {
    let t = (x ^ x >>> 1) & 572662306;
    x ^= t ^ t << 1;
    t = (x ^ x >>> 2) & 202116108;
    x ^= t ^ t << 2;
    t = (x ^ x >>> 4) & 15728880;
    x ^= t ^ t << 4;
    t = (x ^ x >>> 8) & 65280;
    return x ^ t ^ t << 8;
  }
  function shuffle32(x) {
    let t = (x ^ x >>> 8) & 65280;
    x ^= t ^ t << 8;
    t = (x ^ x >>> 4) & 15728880;
    x ^= t ^ t << 4;
    t = (x ^ x >>> 2) & 202116108;
    x ^= t ^ t << 2;
    t = (x ^ x >>> 1) & 572662306;
    return x ^ t ^ t << 1;
  }
  function toBI(s, words) {
    for (let i = 0; i < words; i += 2) {
      const lo = unshuffle32(s[i]);
      const hi = unshuffle32(s[i + 1]);
      s[i] = lo & 65535 | hi << 16;
      s[i + 1] = lo >>> 16 | hi & 4294901760;
    }
  }
  function fromBI(s, words) {
    for (let i = 0; i < words; i += 2) {
      const ev = s[i];
      const od = s[i + 1];
      s[i] = shuffle32(ev & 65535 | od << 16);
      s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
    }
  }
  function flipLC(s) {
    s[2] = ~s[2];
    s[3] = ~s[3];
    s[14] = ~s[14];
    s[15] = ~s[15];
    s[16] = ~s[16];
    s[17] = ~s[17];
    s[28] = ~s[28];
    s[29] = ~s[29];
    s[34] = ~s[34];
    s[35] = ~s[35];
    s[44] = ~s[44];
    s[45] = ~s[45];
  }
  function wipeScratch() {
    for (let i = 0; i < 50; i++)
      SHA3_SCRATCH[i] = 0;
  }
  function keccakP1600(s, rounds) {
    toBI(s, 50);
    flipLC(s);
    keccakP1600BI(s, rounds);
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
  }
  function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
    toBI(s, 50);
    flipLC(s);
    for (let b = 0; b < blocks; b++, offset += rateWords) {
      for (let i = 0; i < rateWords; i += 2) {
        const lo = unshuffle32(data[offset + i]);
        const hi = unshuffle32(data[offset + i + 1]);
        s[i] ^= lo & 65535 | hi << 16;
        s[i + 1] ^= lo >>> 16 | hi & 4294901760;
      }
      keccakP1600BI(s, rounds);
    }
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
  }
  var setBytes = Uint8Array.prototype.set;
  var checkRounds = (rounds) => {
    anumber(rounds, "rounds");
    if (rounds < 1 || rounds > 24)
      throw new Error('"rounds" expected integer 1..24');
  };
  function keccakP(s, rounds = 24) {
    if (!(s instanceof Uint32Array))
      throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
    if (s.length !== 50)
      throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
    checkRounds(rounds);
    keccakP1600(_i32(s), rounds);
  }
  var Keccak = class _Keccak {
    state;
    pos = 0;
    posOut = 0;
    finished = false;
    state32;
    // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
    stateI32;
    stateI32Src;
    destroyed = false;
    blockLen;
    suffix;
    outputLen;
    canXOF;
    enableXOF = false;
    rounds;
    // NOTE: we accept arguments in bytes instead of bits here.
    constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
      anumber(blockLen, "blockLen");
      anumber(suffix, "suffix");
      anumber(rounds, "rounds");
      abool(enableXOF, "enableXOF");
      this.blockLen = blockLen;
      this.suffix = suffix;
      this.outputLen = outputLen;
      this.enableXOF = enableXOF;
      this.canXOF = enableXOF;
      this.rounds = rounds;
      anumber(outputLen, "outputLen");
      if (!(0 < blockLen && blockLen < 200))
        throw new Error('"blockLen" must be 1..199');
      const buffer = new ArrayBuffer(200);
      this.state = new Uint8Array(buffer);
      this.state32 = this.stateI32Src = new Uint32Array(buffer);
      this.stateI32 = new Int32Array(buffer);
    }
    clone() {
      return this._cloneInto();
    }
    keccak() {
      const { state32, rounds } = this;
      if (this.stateI32Src !== state32) {
        this.stateI32 = _i32(state32);
        this.stateI32Src = state32;
      }
      checkRounds(rounds);
      swap32IfBE(state32);
      keccakP1600(this.stateI32, rounds);
      swap32IfBE(state32);
      this.posOut = 0;
      this.pos = 0;
    }
    update(data) {
      aexists(this);
      abytes(data);
      const { blockLen, state, state32 } = this;
      const len = data.length;
      const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
      const blockLen32 = blockLen >>> 2;
      const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
      const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
      for (let pos = 0; pos < len; ) {
        if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
          if (this.stateI32Src !== state32) {
            this.stateI32 = _i32(state32);
            this.stateI32Src = state32;
          }
          const stateI32 = this.stateI32;
          const blocks = Math.floor((len - pos) / blockLen);
          if (canBatchBI && blocks >= 2) {
            checkRounds(this.rounds);
            absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
            pos += blocks * blockLen;
            this.posOut = 0;
            continue;
          }
          for (let i = 0, o = pos / 4; i < blockLen32; i++)
            stateI32[i] ^= dataI32[o + i];
          pos += blockLen;
          this.pos = blockLen;
          this.keccak();
          continue;
        }
        const take = Math.min(blockLen - this.pos, len - pos);
        for (let i = 0; i < take; i++)
          state[this.pos++] ^= data[pos++];
        if (this.pos === blockLen)
          this.keccak();
      }
      return this;
    }
    finish() {
      if (this.finished)
        return;
      this.finished = true;
      const { state, suffix, pos, blockLen } = this;
      state[pos] ^= suffix;
      if ((suffix & 128) !== 0 && pos === blockLen - 1)
        this.keccak();
      state[blockLen - 1] ^= 128;
      this.keccak();
    }
    writeInto(out, length) {
      aexists(this, false);
      abytes(out);
      this.finish();
      const bufferOut = this.state;
      const { blockLen } = this;
      for (let pos = 0, len = length ?? out.length; pos < len; ) {
        if (this.posOut >= blockLen)
          this.keccak();
        const take = Math.min(blockLen - this.posOut, len - pos);
        setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
        this.posOut += take;
        pos += take;
      }
      return out;
    }
    xofInto(out) {
      if (!this.enableXOF)
        throw new Error("XOF is not enabled");
      return this.writeInto(out);
    }
    xof(bytes2) {
      return this.xofInto(new Uint8Array(_checkOutputLength(bytes2, "bytes")));
    }
    digestInto(out) {
      aoutput(out, this);
      if (this.finished)
        throw new Error("digest() was already called");
      this.writeInto(out, this.outputLen);
      this.destroy();
    }
    digest() {
      aexists(this);
      return _digestOutput(this);
    }
    destroy() {
      this.destroyed = true;
      this.state.fill(0);
    }
    _cloneInto(to) {
      const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
      to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
      to.blockLen = blockLen;
      to.state32.set(this.state32);
      to.pos = this.pos;
      to.posOut = this.posOut;
      to.finished = this.finished;
      to.rounds = rounds;
      to.suffix = suffix;
      to.outputLen = outputLen;
      to.enableXOF = enableXOF;
      to.canXOF = this.canXOF;
      to.destroyed = this.destroyed;
      return to;
    }
  };
  function keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32) {
    for (let i = 0; i < len; i++)
      state[i] = input[i];
    state[len] ^= suffix;
    const inWords = (len >>> 3) + 1 << 1;
    const lastInTail = len >= blockLen - 8;
    if (lastInTail)
      state[blockLen - 1] ^= 128;
    swap32IfBE(state32);
    toBI(stateI32, inWords);
    if (!lastInTail)
      stateI32[(blockLen >>> 2) - 1] = -2147483648;
    flipLC(stateI32);
    keccakP1600BI(stateI32, 24);
    flipLC(stateI32);
    fromBI(stateI32, outputLen + 7 >>> 3 << 1);
    swap32IfBE(state32);
    wipeScratch();
    const out = new Uint8Array(outputLen);
    for (let i = 0; i < outputLen; i++)
      out[i] = state[i];
    return out;
  }
  var KeccakFixed = class _KeccakFixed {
    state;
    pos = 0;
    posOut = 0;
    finished = false;
    state32;
    stateI32;
    destroyed = false;
    blockLen;
    suffix;
    outputLen;
    canXOF = false;
    constructor(blockLen, suffix, outputLen) {
      this.blockLen = blockLen;
      this.suffix = suffix;
      this.outputLen = outputLen;
      const buffer = new ArrayBuffer(200);
      this.state = new Uint8Array(buffer);
      this.state32 = new Uint32Array(buffer);
      this.stateI32 = new Int32Array(buffer);
    }
    clone() {
      return this._cloneInto();
    }
    keccak() {
      const { state32 } = this;
      swap32IfBE(state32);
      keccakP1600(this.stateI32, 24);
      swap32IfBE(state32);
      this.posOut = 0;
      this.pos = 0;
    }
    update(data) {
      aexists(this);
      abytes(data);
      const { blockLen, state, stateI32 } = this;
      const len = data.length;
      const blockLen32 = blockLen >>> 2;
      const dataI32 = data.byteOffset % 4 === 0 && len >= blockLen ? _i32(data) : void 0;
      for (let pos = 0; pos < len; ) {
        if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
          const blocks = Math.floor((len - pos) / blockLen);
          if (isLE && blocks >= 2) {
            absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, 24);
            pos += blocks * blockLen;
            this.posOut = 0;
            continue;
          }
          for (let i = 0, o = pos / 4; i < blockLen32; i++)
            stateI32[i] ^= dataI32[o + i];
          pos += blockLen;
          this.keccak();
          continue;
        }
        const take = Math.min(blockLen - this.pos, len - pos);
        for (let i = 0; i < take; i++)
          state[this.pos++] ^= data[pos++];
        if (this.pos === blockLen)
          this.keccak();
      }
      return this;
    }
    digestInto(out) {
      aexists(this);
      aoutput(out, this);
      this.finished = true;
      const { state, suffix, pos, blockLen, outputLen } = this;
      state[pos] ^= suffix;
      state[blockLen - 1] ^= 128;
      this.keccak();
      for (let i = 0; i < outputLen; i++)
        out[i] = state[i];
      this.destroy();
    }
    digest() {
      aexists(this);
      const out = new Uint8Array(this.outputLen);
      this.digestInto(out);
      return out;
    }
    destroy() {
      this.destroyed = true;
      this.state.fill(0);
    }
    _cloneInto(to) {
      const { blockLen, suffix, outputLen } = this;
      to ||= new _KeccakFixed(blockLen, suffix, outputLen);
      to.blockLen = blockLen;
      to.state32.set(this.state32);
      to.pos = this.pos;
      to.posOut = this.posOut;
      to.finished = this.finished;
      to.suffix = suffix;
      to.outputLen = outputLen;
      to.destroyed = this.destroyed;
      return to;
    }
  };
  var genKeccak = (suffix, blockLen, outputLen, info) => {
    const stateful = _createHasher(() => new KeccakFixed(blockLen, suffix, outputLen), info);
    const buf = new ArrayBuffer(200);
    const sharedState = new Uint8Array(buf);
    const sharedState32 = new Uint32Array(buf);
    const sharedStateI32 = new Int32Array(buf);
    let busy = false;
    const hashOneShot = (input, len) => {
      const shared = !busy;
      const b = shared ? buf : new ArrayBuffer(200);
      const state = shared ? sharedState : new Uint8Array(b);
      const state32 = shared ? sharedState32 : new Uint32Array(b);
      const stateI32 = shared ? sharedStateI32 : new Int32Array(b);
      if (shared)
        busy = true;
      try {
        return keccakOneShotCore(input, len, suffix, blockLen, outputLen, state, state32, stateI32);
      } finally {
        for (let i = 0; i < 50; i++)
          stateI32[i] = 0;
        if (shared)
          busy = false;
      }
    };
    return _wrapShortHash(stateful, blockLen - 1, hashOneShot);
  };
  var sha3_256 = /* @__PURE__ */ genKeccak(
    6,
    136,
    32,
    /* @__PURE__ */ oidNist(8)
  );
  var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
    opts = checkOpts({}, opts, "opts", ["dkLen"]);
    return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
  }, info);
  var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

  // node_modules/@noble/post-quantum/utils.js
  /*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
  var abytesDoc = abytes;
  var randomBytes2 = randomBytes;
  function aobject2(value, title = "object") {
    if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
      throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
    return value;
  }
  function equalBytes(a, b) {
    a = abytes(a);
    b = abytes(b);
    if (a.length !== b.length)
      return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++)
      diff |= a[i] ^ b[i];
    return diff === 0;
  }
  function copyBytes(bytes2) {
    return new Uint8Array(abytes(bytes2));
  }
  function validateOpts(opts) {
    if (isBytes(opts))
      throw new TypeError('"opts" expected object, got Uint8Array');
    if (ArrayBuffer.isView(opts))
      throw new TypeError('"opts" expected object, got ArrayBuffer view');
    aobject2(opts, "opts");
  }
  var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  function getOwnOption(opts, key) {
    if (hasOwn2(opts, key))
      return opts[key];
    if (!(key in opts))
      return void 0;
    for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
      if (!hasOwn2(p, key))
        continue;
      if (p === Object.prototype)
        return void 0;
      throw new TypeError(`"${key}" option must be an own property`);
    }
    return void 0;
  }
  var VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
    "context"
  ]);
  var SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
    "context",
    "extraEntropy"
  ]);
  function checkOptKeys(opts, allowed) {
    validateOpts(opts);
    for (const k of Object.keys(opts)) {
      if (allowed.includes(k))
        continue;
      if (opts[k] === void 0)
        continue;
      throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
    }
    const normalized = /* @__PURE__ */ Object.create(null);
    for (const k of allowed) {
      const v = getOwnOption(opts, k);
      if (v !== void 0)
        normalized[k] = v;
    }
    return Object.freeze(normalized);
  }
  function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.context !== void 0)
      abytes(normalized.context, void 0, "opts.context");
    return normalized;
  }
  function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.context !== void 0)
      abytes(normalized.context, void 0, "opts.context");
    if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
      abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
    return normalized;
  }
  function cleanBytes(...list) {
    for (const t of list) {
      if (Array.isArray(t))
        for (const b of t)
          b.fill(0);
      else
        t.fill(0);
    }
  }
  var EMPTY = /* @__PURE__ */ Uint8Array.of();
  function getMessage(msg, ctx = EMPTY) {
    abytes(msg, void 0, "msg");
    abytes(ctx, void 0, "ctx");
    if (ctx.length > 255)
      throw new RangeError("context should be 255 bytes or less");
    return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
  }
  var oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
  var XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
    "060960864801650304020b": 32,
    // id-shake128, SHAKE128(M, 256)
    "060960864801650304020c": 64
    // id-shake256, SHAKE256(M, 512)
  }))();
  function checkHash(hash2, requiredStrength = 0) {
    if (typeof hash2 !== "function" || typeof hash2.create !== "function")
      throw new TypeError('"hash" expected hash function, got type=' + typeof hash2);
    ahash(hash2);
    anumber(requiredStrength, "requiredStrength");
    const oid = hash2.oid;
    abytes(oid, void 0, "hash.oid");
    if (!equalBytes(oid.subarray(0, 10), oidNistP))
      throw new Error('"hash.oid" is invalid: expected NIST hash');
    const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
    if (xofLen !== void 0 && hash2.outputLen !== xofLen) {
      throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash2.outputLen);
    }
    const collisionResistance = hash2.outputLen * 8 / 2;
    if (requiredStrength > collisionResistance) {
      throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
    }
  }
  function getMessagePrehash(hash2, msg, ctx = EMPTY) {
    checkHash(hash2);
    abytes(msg, void 0, "msg");
    abytes(ctx, void 0, "ctx");
    if (ctx.length > 255)
      throw new RangeError("context should be 255 bytes or less");
    const { outputLen, oid } = hash2;
    const hashed = abytes(hash2(msg), outputLen, "hash(msg)");
    return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
  }

  // node_modules/@noble/post-quantum/ml-kem.js
  /*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
  var N = 256;
  var Q = 3329;
  var Q_HALF = 1664;
  var F = 3303;
  var ROOT_OF_UNITY = 17;
  var QINV = -3327;
  var F_MONT = 512;
  var PARAMS = /* @__PURE__ */ (() => Object.freeze({
    512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
    768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
    1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
  }))();
  var NTT_TABLES = /* @__PURE__ */ (() => {
    const cmodQ = (x) => {
      const r = (x % Q + Q) % Q;
      return r > Q_HALF ? r - Q : r;
    };
    const pows = new Uint16Array(128);
    let p = 1;
    for (let i = 0; i < 128; i++) {
      pows[i] = p;
      p = p * ROOT_OF_UNITY % Q;
    }
    const zetasMont = new Int16Array(128);
    let z1 = 0;
    for (let i = 0; i < 128; i++) {
      let brv = 0;
      for (let b = 0, x = i; b < 7; b++, x >>= 1)
        brv = brv << 1 | x & 1;
      const z = pows[brv];
      if (i === 1)
        z1 = z;
      zetasMont[i] = cmodQ(z * 65536);
    }
    const gammasMont = new Int16Array(128);
    for (let i = 0; i < 128; i++) {
      const zm = zetasMont[64 + (i >> 1)];
      gammasMont[i] = i & 1 ? -zm : zm;
    }
    const z1fMont = cmodQ(z1 * F * 65536);
    return { zetasMont, gammasMont, z1fMont };
  })();
  function nttForward(a, off) {
    const { zetasMont } = NTT_TABLES;
    let k = 0;
    for (let len = 128; len >= 8; len >>= 2) {
      const half = len >> 1, step = len << 1;
      for (let start = 0; start < N; start += step) {
        const z0 = zetasMont[++k], k1 = k << 1;
        const z1 = zetasMont[k1], z2 = zetasMont[k1 + 1];
        for (let j = off + start, end = off + start + half; j < end; j++) {
          const j1 = j + half, j2 = j + len, j3 = j2 + half;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const p2 = Math.imul(x2, z0);
          const t2 = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
          const p3 = Math.imul(x3, z0);
          const t3 = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
          const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
          const q1 = Math.imul(y1, z1);
          const u1 = q1 - Math.imul(Math.imul(q1, QINV) << 16 >> 16, Q) >> 16;
          const q3 = Math.imul(y3, z2);
          const u3 = q3 - Math.imul(Math.imul(q3, QINV) << 16 >> 16, Q) >> 16;
          a[j] = y0 + u1 | 0;
          a[j1] = y0 - u1 | 0;
          a[j2] = y2 + u3 | 0;
          a[j3] = y2 - u3 | 0;
        }
      }
      k += N / len;
    }
    for (let start = 0; start < N; start += 4) {
      const z = zetasMont[++k], j = off + start;
      const x0 = a[j], x2 = a[j + 2], p0 = Math.imul(x2, z);
      const t0 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      a[j] = x0 + t0 | 0;
      a[j + 2] = x0 - t0 | 0;
      const x1 = a[j + 1], x3 = a[j + 3], p1 = Math.imul(x3, z);
      const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      a[j + 1] = x1 + t1 | 0;
      a[j + 3] = x1 - t1 | 0;
    }
  }
  function nttInverse(a, off) {
    const { zetasMont, z1fMont } = NTT_TABLES;
    let k = 127;
    for (let start = 0; start < N; start += 4) {
      const z = zetasMont[k--], j = off + start;
      const x0 = a[j], x2 = a[j + 2], d0 = x2 - x0 | 0, p0 = Math.imul(d0, z);
      a[j] = x0 + x2 | 0;
      a[j + 2] = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      const x1 = a[j + 1], x3 = a[j + 3], d1 = x3 - x1 | 0, p1 = Math.imul(d1, z);
      a[j + 1] = x1 + x3 | 0;
      a[j + 3] = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    }
    for (let len = 4; len <= 16; len <<= 2) {
      const dbl = len << 1, step = len << 2;
      for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
        const kR = kp << 1, kL = kR + 1;
        const zL2 = zetasMont[kL], zR2 = zetasMont[kR], zP = zetasMont[kp];
        for (let j = off + start, end = off + start + len; j < end; j++) {
          const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL2);
          const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
          const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR2);
          const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
          a[j] = y0 + y2 | 0;
          const d2 = y2 - y0 | 0, p2 = Math.imul(d2, zP);
          a[j2] = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
          a[j1] = y1 + y3 | 0;
          const d3 = y3 - y1 | 0, p3 = Math.imul(d3, zP);
          a[j3] = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
        }
      }
    }
    const zL = zetasMont[3], zR = zetasMont[2];
    for (let j = off, end = off + 64; j < end; j++) {
      const j1 = j + 64, j2 = j + 128, j3 = j + 192;
      const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
      const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL);
      const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
      const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR);
      const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      const s0 = y0 + y2 | 0, pS0 = Math.imul(s0, F_MONT);
      a[j] = pS0 - Math.imul(Math.imul(pS0, QINV) << 16 >> 16, Q) >> 16;
      const d2 = y2 - y0 | 0, pD2 = Math.imul(d2, z1fMont);
      a[j2] = pD2 - Math.imul(Math.imul(pD2, QINV) << 16 >> 16, Q) >> 16;
      const s1 = y1 + y3 | 0, pS1 = Math.imul(s1, F_MONT);
      a[j1] = pS1 - Math.imul(Math.imul(pS1, QINV) << 16 >> 16, Q) >> 16;
      const d3 = y3 - y1 | 0, pD3 = Math.imul(d3, z1fMont);
      a[j3] = pD3 - Math.imul(Math.imul(pD3, QINV) << 16 >> 16, Q) >> 16;
    }
  }
  function pack12(out, outOff, p, pOff) {
    for (let i = 0; i < 128; i++) {
      const j = pOff + (i << 1), o = outOff + i * 3;
      const t0 = p[j], t1 = p[j + 1];
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 4;
      out[o + 2] = t1 >> 4;
    }
  }
  function unpack12(out, outOff, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 3;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
      const d0 = (b0 | (b1 & 15) << 8) - Q, d1 = (b1 >> 4 | b2 << 4) - Q;
      out[j] = d0 + (d0 >> 31 & Q);
      out[j + 1] = d1 + (d1 >> 31 & Q);
    }
  }
  function unpack12Checked(out, outOff, src, srcOff, fn) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 3;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
      const t0 = b0 | (b1 & 15) << 8, t1 = b1 >> 4 | b2 << 4;
      if (t0 >= Q || t1 >= Q)
        throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
      out[j] = t0;
      out[j + 1] = t1;
    }
  }
  function compressPack1(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i;
      const t0 = (p[j] - 833 ^ p[j] - 2497) >>> 31, t1 = (p[j + 1] - 833 ^ p[j + 1] - 2497) >>> 31, t2 = (p[j + 2] - 833 ^ p[j + 2] - 2497) >>> 31, t3 = (p[j + 3] - 833 ^ p[j + 3] - 2497) >>> 31, t4 = (p[j + 4] - 833 ^ p[j + 4] - 2497) >>> 31, t5 = (p[j + 5] - 833 ^ p[j + 5] - 2497) >>> 31, t6 = (p[j + 6] - 833 ^ p[j + 6] - 2497) >>> 31, t7 = (p[j + 7] - 833 ^ p[j + 7] - 2497) >>> 31;
      out[o] = t0 | t1 << 1 | t2 << 2 | t3 << 3 | t4 << 4 | t5 << 5 | t6 << 6 | t7 << 7;
    }
  }
  function unpackDecompress1(out, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = srcOff + i;
      const b0 = src[o];
      out[j] = -(b0 & 1) & 1665;
      out[j + 1] = -(b0 >> 1 & 1) & 1665;
      out[j + 2] = -(b0 >> 2 & 1) & 1665;
      out[j + 3] = -(b0 >> 3 & 1) & 1665;
      out[j + 4] = -(b0 >> 4 & 1) & 1665;
      out[j + 5] = -(b0 >> 5 & 1) & 1665;
      out[j + 6] = -(b0 >> 6 & 1) & 1665;
      out[j + 7] = -(b0 >> 7) & 1665;
    }
  }
  function compressPack4(out, outOff, p) {
    for (let i = 0; i < 128; i++) {
      const j = i << 1, o = outOff + i;
      const t0 = Math.imul(p[j], 1260) + 131068 >>> 18 & 15, t1 = Math.imul(p[j + 1], 1260) + 131068 >>> 18 & 15;
      out[o] = t0 | t1 << 4;
    }
  }
  function unpackDecompress4(out, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = i << 1, o = srcOff + i;
      const b0 = src[o];
      out[j] = Math.imul(b0 & 15, Q) + 8 >>> 4;
      out[j + 1] = Math.imul(b0 >> 4, Q) + 8 >>> 4;
    }
  }
  function compress10(x) {
    const u = (x << 10) + 1664, q = Math.imul(u >> 7, 20158) >> 19;
    return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 1023;
  }
  function compressPack10(out, outOff, p) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = outOff + i * 5;
      const t0 = compress10(p[j]), t1 = compress10(p[j + 1]), t2 = compress10(p[j + 2]), t3 = compress10(p[j + 3]);
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 2;
      out[o + 2] = t1 >> 6 | t2 << 4;
      out[o + 3] = t2 >> 4 | t3 << 6;
      out[o + 4] = t3 >> 2;
    }
  }
  function unpackDecompress10(out, src, srcOff) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = Math.imul(b0 | (b1 & 3) << 8, Q) + 512 >>> 10;
      out[j + 1] = Math.imul(b1 >> 2 | (b2 & 15) << 6, Q) + 512 >>> 10;
      out[j + 2] = Math.imul(b2 >> 4 | (b3 & 63) << 4, Q) + 512 >>> 10;
      out[j + 3] = Math.imul(b3 >> 6 | b4 << 2, Q) + 512 >>> 10;
    }
  }
  function barrettCanon(v) {
    const q = Math.imul(v, 20159) + 33554432 >> 26;
    const r = v - Math.imul(q, Q) | 0;
    return r + (r >> 31 & Q) | 0;
  }
  function barrettLarge(v) {
    const q1 = Math.imul(v >> 14, 20159) + 2048 >> 12;
    const r1 = v - Math.imul(q1, Q) | 0;
    const q2 = Math.imul(r1, 20159) + 33554432 >> 26;
    return r1 - Math.imul(q2, Q) | 0;
  }
  function canonModQ(v) {
    const r = barrettLarge(v);
    return r + (r >> 31 & Q) | 0;
  }
  function baseMulAccum(acc, a, aOff, b, bOff) {
    const { gammasMont } = NTT_TABLES;
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      const a0 = a[aOff + i2];
      const a1 = a[aOff + i2 + 1];
      const b0 = b[bOff + i2];
      const b1 = b[bOff + i2 + 1];
      const p1 = Math.imul(a1, b1);
      const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
      acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(t1, gammasMont[i]) | 0;
      acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
  }
  function precomputeBaseMulG(vec, outG, K) {
    const { gammasMont } = NTT_TABLES;
    for (let j = 0; j < K; j++) {
      const vOff = j * N;
      const gOff = j * 128;
      for (let i = 0; i < 128; i++) {
        const p = Math.imul(vec[vOff + (i << 1) + 1], gammasMont[i]);
        outG[gOff + i] = p - Math.imul(Math.imul(p, QINV) << 16 >> 16, Q) >> 16;
      }
    }
  }
  function baseMulAccumG(acc, a, b, bOff, bG, bGOff) {
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      const a0 = a[i2];
      const a1 = a[i2 + 1];
      const b0 = b[bOff + i2];
      const b1 = b[bOff + i2 + 1];
      acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(a1, bG[bGOff + i]) | 0;
      acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
  }
  function baseMulDotG(out, a, aBase, b, bG, K) {
    for (let i = 0; i < 128; i++) {
      const i2 = i << 1;
      let c0 = 0;
      let c1 = 0;
      for (let j = 0; j < K; j++) {
        const aj = aBase + j * N + i2;
        const bj = j * N + i2;
        const a0 = a[aj];
        const a1 = a[aj + 1];
        const b0 = b[bj];
        const b1 = b[bj + 1];
        c0 = c0 + Math.imul(a0, b0) + Math.imul(a1, bG[j * 128 + i]) | 0;
        c1 = c1 + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
      }
      out[i2] = barrettLarge(c0);
      out[i2 + 1] = barrettLarge(c1);
    }
  }
  function reducePolyForINTT(acc) {
    for (let i = 0; i < N; i++)
      acc[i] = barrettLarge(acc[i]);
  }
  function newSponge() {
    const b = new Uint8Array(200);
    return { b, w: new Uint32Array(b.buffer) };
  }
  function permute(s) {
    swap32IfBE(s.w);
    keccakP(s.w);
    swap32IfBE(s.w);
  }
  function hashG33(s, seed, k, out) {
    const { b } = s;
    b.fill(0);
    b.set(seed, 0);
    b[32] = k;
    b[33] = 6;
    b[71] = 128;
    permute(s);
    out.set(b.subarray(0, 64));
  }
  function hashG64(s, m, h, out) {
    const { b } = s;
    b.fill(0);
    b.set(m, 0);
    b.set(h, 32);
    b[64] = 6;
    b[71] = 128;
    permute(s);
    out.set(b.subarray(0, 64));
  }
  function sampleNTT(s, out, off, rho, x, y) {
    const { b } = s;
    b.fill(0);
    b.set(rho, 0);
    b[32] = x;
    b[33] = y;
    b[34] = 31;
    b[167] = 128;
    let j = 0;
    while (j < N) {
      permute(s);
      let i = 0;
      for (; i < 168 && j < N - 1; i += 3) {
        const b0 = b[i];
        const b1 = b[i + 1];
        const b2 = b[i + 2];
        const d1 = b0 | (b1 & 15) << 8;
        const d2 = b1 >> 4 | b2 << 4;
        out[off + j] = d1;
        j += d1 - Q >>> 31;
        out[off + j] = d2;
        j += d2 - Q >>> 31;
      }
      for (; i < 168 && j < N; i += 3) {
        const b0 = b[i];
        const b1 = b[i + 1];
        const b2 = b[i + 2];
        const d1 = b0 | (b1 & 15) << 8;
        if (d1 < Q) {
          out[off + j++] = d1;
          break;
        }
        const d2 = b1 >> 4 | b2 << 4;
        if (d2 < Q)
          out[off + j++] = d2;
      }
    }
  }
  function cbd2(out, off, buf) {
    for (let i = 0; i < 32; i++) {
      const o = i << 2, j = off + (i << 3);
      const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16 | buf[o + 3] << 24;
      const d = (t & 1431655765) + (t >>> 1 & 1431655765);
      out[j] = (d & 3) - (d >>> 2 & 3);
      out[j + 1] = (d >>> 4 & 3) - (d >>> 6 & 3);
      out[j + 2] = (d >>> 8 & 3) - (d >>> 10 & 3);
      out[j + 3] = (d >>> 12 & 3) - (d >>> 14 & 3);
      out[j + 4] = (d >>> 16 & 3) - (d >>> 18 & 3);
      out[j + 5] = (d >>> 20 & 3) - (d >>> 22 & 3);
      out[j + 6] = (d >>> 24 & 3) - (d >>> 26 & 3);
      out[j + 7] = (d >>> 28 & 3) - (d >>> 30 & 3);
    }
  }
  function sampleCBD2(s, out, off, seed, nonce2) {
    const { b } = s;
    b.fill(0);
    b.set(seed, 0);
    b[32] = nonce2;
    b[33] = 31;
    b[135] = 128;
    permute(s);
    cbd2(out, off, b);
  }
  function selectKey(cipherText, cipherText2, Khat, Kbar) {
    let diff = 0;
    for (let i = 0; i < cipherText.length; i++)
      diff |= cipherText[i] ^ cipherText2[i];
    const mask = diff - 1 >> 31 & 255;
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++)
      out[i] = Kbar[i] ^ mask & (Khat[i] ^ Kbar[i]);
    return out;
  }
  function createKyber(params, coders) {
    const { K, ETA1, du, dv } = params;
    const { cPackU, uDecompU, cPackV, uDecompV, cbd1 } = coders;
    const dkPkeLen = 384 * K;
    const pkLen = dkPkeLen + 32;
    const skLen = 2 * dkPkeLen + 96;
    const duBytes = 32 * du;
    const dvBytes = 32 * dv;
    const ctLen = K * duBytes + dvBytes;
    const msgLen = 32;
    const seedLen = 64;
    const encryptCore = (tHat, A, rho, msg, seed, sponge) => {
      const rHat = new Int32Array(K * N);
      const rHatG = new Int32Array(K * 128);
      const tmp = new Int32Array(N);
      const polyE = new Int32Array(N);
      const polyA = A === null ? new Int32Array(N) : null;
      const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
      try {
        for (let i = 0; i < K; i++) {
          cbd1(sponge, rHat, i * N, seed, i, buf192);
          nttForward(rHat, i * N);
        }
        precomputeBaseMulG(rHat, rHatG, K);
        const cipherText = new Uint8Array(ctLen);
        for (let i = 0; i < K; i++) {
          if (A !== null) {
            baseMulDotG(tmp, A, i * K * N, rHat, rHatG, K);
          } else {
            tmp.fill(0);
            for (let j = 0; j < K; j++) {
              sampleNTT(sponge, polyA, 0, rho, i, j);
              baseMulAccumG(tmp, polyA, rHat, j * N, rHatG, j * 128);
            }
            reducePolyForINTT(tmp);
          }
          nttInverse(tmp, 0);
          sampleCBD2(sponge, polyE, 0, seed, K + i);
          for (let m = 0; m < N; m++)
            tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
          cPackU(cipherText, i * duBytes, tmp);
        }
        baseMulDotG(tmp, tHat, 0, rHat, rHatG, K);
        nttInverse(tmp, 0);
        sampleCBD2(sponge, polyE, 0, seed, 2 * K);
        for (let m = 0; m < N; m++)
          tmp[m] = tmp[m] + polyE[m] | 0;
        unpackDecompress1(polyE, msg, 0);
        for (let m = 0; m < N; m++)
          tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
        cPackV(cipherText, K * duBytes, tmp);
        return cipherText;
      } finally {
        rHat.fill(0);
        rHatG.fill(0);
        tmp.fill(0);
        polyE.fill(0);
        if (polyA !== null)
          polyA.fill(0);
        if (buf192 !== void 0)
          buf192.fill(0);
      }
    };
    const decryptCore = (cipherText, privateKey) => {
      const tmp = new Int32Array(N);
      const polyU = new Int32Array(N);
      const polyS = new Int32Array(N);
      try {
        for (let i = 0; i < K; i++) {
          uDecompU(polyU, cipherText, i * duBytes);
          nttForward(polyU, 0);
          unpack12(polyS, 0, privateKey, i * 384);
          baseMulAccum(tmp, polyS, 0, polyU, 0);
        }
        reducePolyForINTT(tmp);
        nttInverse(tmp, 0);
        uDecompV(polyU, cipherText, K * duBytes);
        for (let m = 0; m < N; m++)
          polyU[m] = barrettCanon(polyU[m] - tmp[m] | 0);
        const msg = new Uint8Array(msgLen);
        compressPack1(msg, 0, polyU);
        return msg;
      } finally {
        tmp.fill(0);
        polyU.fill(0);
        polyS.fill(0);
      }
    };
    const kemLengths = Object.freeze({
      secretKey: skLen,
      publicKey: pkLen,
      cipherText: ctLen,
      seed: seedLen,
      msg: msgLen,
      msgRand: msgLen
    });
    return Object.freeze({
      info: Object.freeze({ type: "ml-kem" }),
      lengths: kemLengths,
      keygen: (seed) => {
        const ownSeed = seed === void 0;
        const s = ownSeed ? randomBytes2(seedLen) : seed;
        const sponge = newSponge();
        const seedHash = new Uint8Array(64);
        const sHat = new Int32Array(K * N);
        const sHatG = new Int32Array(K * 128);
        const polyE = new Int32Array(N);
        const polyA = new Int32Array(N);
        const acc = new Int32Array(N);
        const buf192 = ETA1 === 3 ? new Uint8Array(192) : void 0;
        let publicKeyHash;
        try {
          abytesDoc(s, seedLen, "seed");
          hashG33(sponge, s.subarray(0, 32), K, seedHash);
          const rho = seedHash.subarray(0, 32);
          const sigma = seedHash.subarray(32, 64);
          const publicKey = new Uint8Array(pkLen);
          const secretKey = new Uint8Array(skLen);
          for (let i = 0; i < K; i++) {
            cbd1(sponge, sHat, i * N, sigma, i, buf192);
            nttForward(sHat, i * N);
            const base = i * N;
            for (let m = 0; m < N; m++)
              sHat[base + m] = barrettCanon(sHat[base + m]);
            pack12(secretKey, i * 384, sHat, base);
          }
          precomputeBaseMulG(sHat, sHatG, K);
          for (let i = 0; i < K; i++) {
            cbd1(sponge, polyE, 0, sigma, K + i, buf192);
            nttForward(polyE, 0);
            acc.fill(0);
            for (let j = 0; j < K; j++) {
              sampleNTT(sponge, polyA, 0, rho, j, i);
              baseMulAccumG(acc, polyA, sHat, j * N, sHatG, j * 128);
            }
            for (let m = 0; m < N; m++)
              acc[m] = canonModQ(acc[m] + polyE[m] | 0);
            pack12(publicKey, i * 384, acc, 0);
          }
          publicKey.set(rho, dkPkeLen);
          publicKeyHash = sha3_256(publicKey);
          secretKey.set(publicKey, dkPkeLen);
          secretKey.set(publicKeyHash, dkPkeLen + pkLen);
          secretKey.set(s.subarray(32, 64), skLen - 32);
          return { publicKey, secretKey };
        } finally {
          sponge.b.fill(0);
          seedHash.fill(0);
          sHat.fill(0);
          sHatG.fill(0);
          polyE.fill(0);
          polyA.fill(0);
          acc.fill(0);
          if (buf192 !== void 0)
            buf192.fill(0);
          if (publicKeyHash !== void 0)
            publicKeyHash.fill(0);
          if (ownSeed)
            s.fill(0);
        }
      },
      getPublicKey: (secretKey) => {
        abytesDoc(secretKey, skLen, "secretKey");
        return Uint8Array.from(secretKey.subarray(dkPkeLen, dkPkeLen + pkLen));
      },
      encapsulate: (publicKey, msg) => {
        const ownMsg = msg === void 0;
        const m = ownMsg ? randomBytes2(msgLen) : msg;
        const sponge = newSponge();
        const kr = new Uint8Array(64);
        const tHat = new Int32Array(K * N);
        try {
          publicKey = copyBytes(abytesDoc(publicKey, pkLen, "publicKey"));
          abytesDoc(m, msgLen, "message");
          for (let i = 0; i < K; i++)
            unpack12Checked(tHat, i * N, publicKey, i * 384, "encapsulate");
          hashG64(sponge, m, sha3_256(publicKey), kr);
          const cipherText = encryptCore(tHat, null, publicKey.subarray(dkPkeLen), m, kr.subarray(32, 64), sponge);
          return {
            cipherText,
            sharedSecret: copyBytes(kr.subarray(0, 32))
          };
        } finally {
          sponge.b.fill(0);
          kr.fill(0);
          tHat.fill(0);
          if (ownMsg)
            m.fill(0);
        }
      },
      decapsulate: (cipherText, secretKey) => {
        abytesDoc(secretKey, skLen, "secretKey");
        cipherText = copyBytes(abytesDoc(cipherText, ctLen, "cipherText"));
        const ek = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
        const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
        if (!equalBytes(sha3_256(ek), storedHash))
          throw new Error("invalid secretKey: hash check failed");
        const z = secretKey.subarray(skLen - 32, skLen);
        const sponge = newSponge();
        const kr = new Uint8Array(64);
        const tHat = new Int32Array(K * N);
        let msg;
        let cipherText2;
        let Kbar;
        try {
          msg = decryptCore(cipherText, secretKey);
          hashG64(sponge, msg, storedHash, kr);
          for (let i = 0; i < K; i++)
            unpack12(tHat, i * N, ek, i * 384);
          cipherText2 = encryptCore(tHat, null, ek.subarray(dkPkeLen), msg, kr.subarray(32, 64), sponge);
          Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
          return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
        } finally {
          sponge.b.fill(0);
          kr.fill(0);
          tHat.fill(0);
          if (msg !== void 0)
            msg.fill(0);
          if (cipherText2 !== void 0)
            cipherText2.fill(0);
          if (Kbar !== void 0)
            Kbar.fill(0);
        }
      },
      /**
       * Experimental prototype: pre-expand a public key so repeated encapsulate/decapsulate
       * against the same key skip re-validation, H(ek), t̂ decoding and the K² SampleNTT
       * XOF expansions of Â. Only public data is cached; see {@link KEMPrepared}.
       */
      prepare: (publicKey) => {
        abytesDoc(publicKey, pkLen, "publicKey");
        const ek = copyBytes(publicKey);
        const tHat = new Int32Array(K * N);
        for (let i = 0; i < K; i++)
          unpack12Checked(tHat, i * N, ek, i * 384, "prepare");
        const publicKeyHash = sha3_256(ek);
        const A = new Int32Array(K * K * N);
        const rho = ek.subarray(dkPkeLen);
        const prepSponge = newSponge();
        try {
          for (let i = 0; i < K; i++)
            for (let j = 0; j < K; j++)
              sampleNTT(prepSponge, A, (i * K + j) * N, rho, i, j);
        } finally {
          prepSponge.b.fill(0);
        }
        let cleaned = false;
        return Object.freeze({
          publicKey: ek,
          encapsulate: (msg) => {
            if (cleaned)
              throw new Error("ML-KEM.encapsulate: prepared key used after clean()");
            const ownMsg = msg === void 0;
            const m = ownMsg ? randomBytes2(msgLen) : msg;
            const sponge = newSponge();
            const kr = new Uint8Array(64);
            try {
              abytesDoc(m, msgLen, "message");
              hashG64(sponge, m, publicKeyHash, kr);
              const cipherText = encryptCore(tHat, A, null, m, kr.subarray(32, 64), sponge);
              return {
                cipherText,
                sharedSecret: copyBytes(kr.subarray(0, 32))
              };
            } finally {
              sponge.b.fill(0);
              kr.fill(0);
              if (ownMsg)
                m.fill(0);
            }
          },
          decapsulate: (cipherText, secretKey) => {
            if (cleaned)
              throw new Error("ML-KEM.decapsulate: prepared key used after clean()");
            abytesDoc(secretKey, skLen, "secretKey");
            cipherText = copyBytes(abytesDoc(cipherText, ctLen, "cipherText"));
            const ekEmbedded = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
            const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
            if (!equalBytes(ekEmbedded, ek) || !equalBytes(storedHash, publicKeyHash))
              throw new Error("ML-KEM.decapsulate: secretKey does not match prepared publicKey");
            const z = secretKey.subarray(skLen - 32, skLen);
            const sponge = newSponge();
            const kr = new Uint8Array(64);
            let msg;
            let cipherText2;
            let Kbar;
            try {
              msg = decryptCore(cipherText, secretKey);
              hashG64(sponge, msg, publicKeyHash, kr);
              cipherText2 = encryptCore(tHat, A, null, msg, kr.subarray(32, 64), sponge);
              Kbar = shake256.create({ dkLen: 32 }).update(z).update(cipherText).digest();
              return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
            } finally {
              sponge.b.fill(0);
              kr.fill(0);
              if (msg !== void 0)
                msg.fill(0);
              if (cipherText2 !== void 0)
                cipherText2.fill(0);
              if (Kbar !== void 0)
                Kbar.fill(0);
            }
          },
          clean: () => {
            if (!cleaned) {
              tHat.fill(0);
              A.fill(0);
              cleaned = true;
            }
          }
        });
      }
    });
  }
  var ml_kem768 = /* @__PURE__ */ (() => createKyber(PARAMS[768], {
    cPackU: compressPack10,
    uDecompU: unpackDecompress10,
    cPackV: compressPack4,
    uDecompV: unpackDecompress4,
    cbd1: sampleCBD2
  }))();

  // node_modules/@noble/post-quantum/ml-dsa.js
  /*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
  var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
    "extraEntropy",
    "externalMu"
  ]);
  var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
  function validateInternalOpts(opts, allowed) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.externalMu !== void 0)
      abool(normalized.externalMu, "opts.externalMu");
    return normalized;
  }
  var N2 = 256;
  var Q2 = 8380417;
  var Q_HALF2 = 4190208;
  var ROOT_OF_UNITY2 = 1753;
  var F2 = 8347681;
  var F_S = -32736;
  var D = 13;
  var T0_BIAS = 4096;
  var GAMMA1_17 = 131072;
  var GAMMA1_19 = 524288;
  var GAMMA2_1 = Math.floor((Q2 - 1) / 88) | 0;
  var GAMMA2_2 = Math.floor((Q2 - 1) / 32) | 0;
  var PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
    2: Object.freeze({
      K: 4,
      L: 4,
      D,
      GAMMA1: 2 ** 17,
      GAMMA2: GAMMA2_1,
      TAU: 39,
      ETA: 2,
      OMEGA: 80
    }),
    3: Object.freeze({
      K: 6,
      L: 5,
      D,
      GAMMA1: 2 ** 19,
      GAMMA2: GAMMA2_2,
      TAU: 49,
      ETA: 4,
      OMEGA: 55
    }),
    5: Object.freeze({
      K: 8,
      L: 7,
      D,
      GAMMA1: 2 ** 19,
      GAMMA2: GAMMA2_2,
      TAU: 60,
      ETA: 2,
      OMEGA: 75
    })
  }))();
  var NTT_TABLES2 = /* @__PURE__ */ (() => {
    const pows = new Int32Array(N2);
    pows[0] = 1;
    for (let i = 1; i < N2; i++)
      pows[i] = pows[i - 1] * ROOT_OF_UNITY2 % Q2;
    const zetasS = new Int32Array(N2);
    const zetasF = new Float64Array(N2);
    for (let i = 0; i < N2; i++) {
      let brv = 0;
      for (let b = 0, x = i; b < 8; b++, x >>= 1)
        brv = brv << 1 | x & 1;
      const z = pows[brv];
      const zs = z > Q_HALF2 ? z - Q2 : z;
      zetasS[i] = zs;
      zetasF[i] = zs / Q2;
    }
    const z1Raw = pows[128];
    const z1fRaw = z1Raw * F2 % Q2;
    const z1fS = z1fRaw > Q_HALF2 ? z1fRaw - Q2 : z1fRaw;
    return { zetasS, zetasF, z1fS, z1fF: z1fS / Q2, invQ: 1 / Q2, fF: F_S / Q2 };
  })();
  function nttForward2(a, off) {
    const { zetasS, zetasF } = NTT_TABLES2;
    let k = 0;
    for (let len = 128; len >= 2; len >>= 2) {
      const half = len >> 1, step = len << 1;
      for (let start = 0; start < N2; start += step) {
        const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
        const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
        for (let j = off + start, end = off + start + half; j < end; j++) {
          const j1 = j + half, j2 = j + len, j3 = j2 + half;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q2) | 0;
          const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q2) | 0;
          const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
          const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q2) | 0;
          const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q2) | 0;
          a[j] = y0 + u1 | 0;
          a[j1] = y0 - u1 | 0;
          a[j2] = y2 + u3 | 0;
          a[j3] = y2 - u3 | 0;
        }
      }
      k += N2 / len;
    }
  }
  function nttInverse2(a, off) {
    const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES2;
    for (let len = 1; len < 64; len <<= 2) {
      const dbl = len << 1, step = len << 2;
      for (let start = 0, kp = 128 / len - 1; start < N2; start += step, kp--) {
        const kR = kp << 1, kL = kR + 1;
        const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
        const zP = zetasS[kp], zPF = zetasF[kp];
        for (let j = off + start, end = off + start + len; j < end; j++) {
          const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
          const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
          const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
          const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q2) | 0;
          const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
          const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q2) | 0;
          a[j] = y0 + y2 | 0;
          const d2 = y2 - y0 | 0;
          a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q2) | 0;
          a[j1] = y1 + y3 | 0;
          const d3 = y3 - y1 | 0;
          a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q2) | 0;
        }
      }
    }
    const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
    for (let j = off, end = off + 64; j < end; j++) {
      const j1 = j + 64, j2 = j + 128, j3 = j + 192;
      const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
      const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
      const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q2) | 0;
      const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
      const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q2) | 0;
      const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
      a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q2) | 0;
      a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q2) | 0;
      const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
      a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q2) | 0;
      a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q2) | 0;
    }
  }
  function mulNTTInto(dst, a, aOff, b) {
    const { invQ } = NTT_TABLES2;
    for (let i = 0; i < N2; i++) {
      const ai = a[aOff + i];
      const bi = b[i];
      const q = ai * bi * invQ | 0;
      dst[i] = Math.imul(ai, bi) - Math.imul(q, Q2) | 0;
    }
  }
  function polyChknormCentered(p, off, B) {
    let bad = 0;
    for (let i = off; i < off + N2; i++) {
      const v = p[i];
      const m = v >> 31;
      const abs = (v ^ m) - m;
      bad |= B - 1 - abs >> 31;
    }
    return bad !== 0;
  }
  function polyCenter(p) {
    for (let c = 0; c < N2; c++) {
      let t = p[c];
      t = t + (t >> 31 & Q2) | 0;
      p[c] = t - (Q_HALF2 - t >> 31 & Q2) | 0;
    }
  }
  function power2RoundInto(t1, t0, t, s2, s2Off) {
    for (let c = 0; c < N2; c++) {
      let v = t[c] + s2[s2Off + c] | 0;
      v = v + (v >> 31 & Q2) | 0;
      v = v + (v >> 31 & Q2) | 0;
      v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
      const r1 = v + 4095 >> D;
      t1[c] = r1;
      t0[c] = v - (r1 << D);
    }
  }
  function packT1(out, outOff, p) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = outOff + i * 5;
      const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 2;
      out[o + 2] = t1 >> 6 | t2 << 4;
      out[o + 3] = t2 >> 4 | t3 << 6;
      out[o + 4] = t3 >> 2;
    }
  }
  function unpackT1(out, src, srcOff) {
    for (let i = 0; i < 64; i++) {
      const j = i << 2, o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = b0 | (b1 & 3) << 8;
      out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
      out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
      out[j + 3] = b3 >> 6 | b4 << 2;
    }
  }
  function packT0(out, outOff, p) {
    for (let i = 0; i < 32; i++) {
      const j = i << 3, o = outOff + i * 13;
      const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
      out[o] = t0;
      out[o + 1] = t0 >> 8 | t1 << 5;
      out[o + 2] = t1 >> 3;
      out[o + 3] = t1 >> 11 | t2 << 2;
      out[o + 4] = t2 >> 6 | t3 << 7;
      out[o + 5] = t3 >> 1;
      out[o + 6] = t3 >> 9 | t4 << 4;
      out[o + 7] = t4 >> 4;
      out[o + 8] = t4 >> 12 | t5 << 1;
      out[o + 9] = t5 >> 7 | t6 << 6;
      out[o + 10] = t6 >> 2;
      out[o + 11] = t6 >> 10 | t7 << 3;
      out[o + 12] = t7 >> 5;
    }
  }
  function unpackT0(out, outOff, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = outOff + (i << 3), o = srcOff + i * 13;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
      out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
      out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
      out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
      out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
      out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
      out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
      out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
      out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
    }
  }
  function packEta2(out, outOff, p, pOff) {
    for (let i = 0; i < 32; i++) {
      const j = pOff + (i << 3), o = outOff + i * 3;
      const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
      out[o] = t0 | t1 << 3 | t2 << 6;
      out[o + 1] = t2 >> 2 | t3 << 1 | t4 << 4 | t5 << 7;
      out[o + 2] = t5 >> 1 | t6 << 2 | t7 << 5;
    }
  }
  function unpackEta2(out, outOff, src, srcOff) {
    for (let i = 0; i < 32; i++) {
      const j = outOff + (i << 3), o = srcOff + i * 3;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
      const t0 = b0 & 7, t1 = b0 >> 3 & 7, t2 = b0 >> 6 | (b1 & 1) << 2, t3 = b1 >> 1 & 7, t4 = b1 >> 4 & 7, t5 = b1 >> 7 | (b2 & 3) << 1, t6 = b2 >> 2 & 7, t7 = b2 >> 5;
      if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4))
        throw new Error("malformed key s1/s2 outside of ETA range [-2, 2]");
      out[j] = 2 - t0;
      out[j + 1] = 2 - t1;
      out[j + 2] = 2 - t2;
      out[j + 3] = 2 - t3;
      out[j + 4] = 2 - t4;
      out[j + 5] = 2 - t5;
      out[j + 6] = 2 - t6;
      out[j + 7] = 2 - t7;
    }
  }
  function packEta4(out, outOff, p, pOff) {
    for (let i = 0; i < 128; i++) {
      const j = pOff + (i << 1), o = outOff + i;
      const t0 = 4 - p[j], t1 = 4 - p[j + 1];
      out[o] = t0 | t1 << 4;
    }
  }
  function unpackEta4(out, outOff, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i;
      const b0 = src[o];
      const t0 = b0 & 15, t1 = b0 >> 4;
      if (t0 > 8 || t1 > 8)
        throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");
      out[j] = 4 - t0;
      out[j + 1] = 4 - t1;
    }
  }
  function packZ18(out, outOff, p, pOff) {
    for (let i = 0; i < 64; i++) {
      const j = pOff + (i << 2), o = outOff + i * 9;
      const t0 = GAMMA1_17 - p[j], t1 = GAMMA1_17 - p[j + 1], t2 = GAMMA1_17 - p[j + 2], t3 = GAMMA1_17 - p[j + 3];
      out[o] = t0;
      out[o + 1] = t0 >> 8;
      out[o + 2] = t0 >> 16 | t1 << 2;
      out[o + 3] = t1 >> 6;
      out[o + 4] = t1 >> 14 | t2 << 4;
      out[o + 5] = t2 >> 4;
      out[o + 6] = t2 >> 12 | t3 << 6;
      out[o + 7] = t3 >> 2;
      out[o + 8] = t3 >> 10;
    }
  }
  function unpackZ18(out, outOff, src, srcOff) {
    for (let i = 0; i < 64; i++) {
      const j = outOff + (i << 2), o = srcOff + i * 9;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8];
      out[j] = GAMMA1_17 - (b0 | b1 << 8 | (b2 & 3) << 16);
      out[j + 1] = GAMMA1_17 - (b2 >> 2 | b3 << 6 | (b4 & 15) << 14);
      out[j + 2] = GAMMA1_17 - (b4 >> 4 | b5 << 4 | (b6 & 63) << 12);
      out[j + 3] = GAMMA1_17 - (b6 >> 6 | b7 << 2 | b8 << 10);
    }
  }
  function packZ20(out, outOff, p, pOff) {
    for (let i = 0; i < 128; i++) {
      const j = pOff + (i << 1), o = outOff + i * 5;
      const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
      out[o] = t0;
      out[o + 1] = t0 >> 8;
      out[o + 2] = t0 >> 16 | t1 << 4;
      out[o + 3] = t1 >> 4;
      out[o + 4] = t1 >> 12;
    }
  }
  function unpackZ20(out, outOff, src, srcOff) {
    for (let i = 0; i < 128; i++) {
      const j = outOff + (i << 1), o = srcOff + i * 5;
      const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
      out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
      out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
    }
  }
  function newSponge2() {
    const buf = new ArrayBuffer(200);
    return { st: new Uint8Array(buf), st32: new Uint32Array(buf) };
  }
  function permute2(st32) {
    swap32IfBE(st32);
    keccakP(st32);
    swap32IfBE(st32);
  }
  function shake256Absorb(sp, in1, in2, in3) {
    const { st, st32 } = sp;
    st32.fill(0);
    let pos = 0;
    const absorb = (buf) => {
      const len = buf.length;
      let i = 0;
      if (pos === 0 && (buf.byteOffset & 3) === 0 && len >= 136) {
        const b32 = new Uint32Array(buf.buffer, buf.byteOffset, len >> 2);
        let w = 0;
        while (len - i >= 136) {
          for (let k = 0; k < 34; k++)
            st32[k] ^= b32[w + k];
          permute2(st32);
          w += 34;
          i += 136;
        }
      }
      while (i < len) {
        st[pos++] ^= buf[i++];
        if (pos === 136) {
          permute2(st32);
          pos = 0;
        }
      }
    };
    absorb(in1);
    if (in2)
      absorb(in2);
    if (in3)
      absorb(in3);
    st[pos] ^= 31;
    st[135] ^= 128;
    permute2(st32);
  }
  function shake256Fixed(sp, in1, in2, in3, out) {
    shake256Absorb(sp, in1, in2, in3);
    const { st, st32 } = sp;
    let pos = 0;
    const len = out.length;
    while (pos < len) {
      if (pos > 0)
        permute2(st32);
      const take = Math.min(136, len - pos);
      out.set(st.subarray(0, take), pos);
      pos += take;
    }
  }
  function expandPolyA(sp, rho, j, i, out, outOff) {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rho, 0);
    st[32] = j;
    st[33] = i;
    st[34] = 31;
    st[167] = 128;
    let cnt = 0;
    while (cnt < N2) {
      permute2(st32);
      for (let p = 0; p < 168 && cnt < N2; p += 3) {
        const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
        if (t < Q2)
          out[outOff + cnt++] = t;
      }
    }
  }
  function expandPolyAMAC(sp, rho, j, i, acc, sHat, sOff) {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rho, 0);
    st[32] = j;
    st[33] = i;
    st[34] = 31;
    st[167] = 128;
    let cnt = 0;
    while (cnt < N2) {
      permute2(st32);
      for (let p = 0; p < 168 && cnt < N2; p += 3) {
        const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
        if (t < Q2) {
          acc[cnt] += t * sHat[sOff + cnt];
          cnt++;
        }
      }
    }
  }
  function expandEta(sp, rhoPrime, nonce2, eta, out, outOff) {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rhoPrime, 0);
    st[64] = nonce2 & 255;
    st[65] = nonce2 >> 8 & 255;
    st[66] = 31;
    st[135] = 128;
    let cnt = 0;
    if (eta === 2) {
      while (cnt < N2) {
        permute2(st32);
        for (let p = 0; p < 136 && cnt < N2; p++) {
          const b = st[p];
          const t0 = b & 15;
          const t1 = b >> 4;
          if (t0 < 15)
            out[outOff + cnt++] = 2 - (t0 - (205 * t0 >> 10) * 5);
          if (t1 < 15 && cnt < N2)
            out[outOff + cnt++] = 2 - (t1 - (205 * t1 >> 10) * 5);
        }
      }
    } else {
      while (cnt < N2) {
        permute2(st32);
        for (let p = 0; p < 136 && cnt < N2; p++) {
          const b = st[p];
          const t0 = b & 15;
          const t1 = b >> 4;
          if (t0 < 9)
            out[outOff + cnt++] = 4 - t0;
          if (t1 < 9 && cnt < N2)
            out[outOff + cnt++] = 4 - t1;
        }
      }
    }
  }
  function sampleInBall(sp, seed, tau, out) {
    out.fill(0);
    shake256Absorb(sp, seed, null, null);
    const { st, st32 } = sp;
    let signsLo = (st[0] | st[1] << 8 | st[2] << 16 | st[3] << 24) >>> 0;
    let signsHi = (st[4] | st[5] << 8 | st[6] << 16 | st[7] << 24) >>> 0;
    let pos = 8;
    const start = N2 - tau;
    for (let i = start; i < N2; i++) {
      let b;
      do {
        if (pos >= 136) {
          permute2(st32);
          pos = 0;
        }
        b = st[pos++];
      } while (b > i);
      out[i] = out[b];
      const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
      if (i - start < 32)
        signsLo >>>= 1;
      else
        signsHi >>>= 1;
      out[b] = 1 - (bit << 1);
    }
  }
  function getRounding(GAMMA2) {
    const isGamma2_2 = GAMMA2 === GAMMA2_2;
    const ALPHA = 2 * GAMMA2;
    const highBitsAndPackW1 = (w, wOff, w1, w1Out, w1PackOff) => {
      if (isGamma2_2) {
        for (let c = 0; c < N2; c += 2) {
          let v0 = w[wOff + c];
          v0 = v0 + (v0 >> 31 & Q2) | 0;
          v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
          w[wOff + c] = v0;
          const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
          w1[wOff + c] = h0;
          let v1 = w[wOff + c + 1];
          v1 = v1 + (v1 >> 31 & Q2) | 0;
          v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
          w[wOff + c + 1] = v1;
          const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
          w1[wOff + c + 1] = h1;
          w1Out[w1PackOff++] = h0 | h1 << 4;
        }
      } else {
        for (let c = 0; c < N2; c += 4) {
          let v0 = w[wOff + c];
          v0 = v0 + (v0 >> 31 & Q2) | 0;
          v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
          w[wOff + c] = v0;
          let h0 = Math.imul(v0 + 127 >> 7, 11275) + (1 << 23) >> 24;
          h0 ^= 43 - h0 >> 31 & h0;
          w1[wOff + c] = h0;
          let v1 = w[wOff + c + 1];
          v1 = v1 + (v1 >> 31 & Q2) | 0;
          v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
          w[wOff + c + 1] = v1;
          let h1 = Math.imul(v1 + 127 >> 7, 11275) + (1 << 23) >> 24;
          h1 ^= 43 - h1 >> 31 & h1;
          w1[wOff + c + 1] = h1;
          let v2 = w[wOff + c + 2];
          v2 = v2 + (v2 >> 31 & Q2) | 0;
          v2 = v2 - (Q2 - 1 - v2 >> 31 & Q2) | 0;
          w[wOff + c + 2] = v2;
          let h2 = Math.imul(v2 + 127 >> 7, 11275) + (1 << 23) >> 24;
          h2 ^= 43 - h2 >> 31 & h2;
          w1[wOff + c + 2] = h2;
          let v3 = w[wOff + c + 3];
          v3 = v3 + (v3 >> 31 & Q2) | 0;
          v3 = v3 - (Q2 - 1 - v3 >> 31 & Q2) | 0;
          w[wOff + c + 3] = v3;
          let h3 = Math.imul(v3 + 127 >> 7, 11275) + (1 << 23) >> 24;
          h3 ^= 43 - h3 >> 31 & h3;
          w1[wOff + c + 3] = h3;
          w1Out[w1PackOff++] = h0 | h1 << 6;
          w1Out[w1PackOff++] = h1 >> 2 | h2 << 4;
          w1Out[w1PackOff++] = h2 >> 4 | h3 << 2;
        }
      }
    };
    const lowBitsSub = (r0All, rOff, w, cs2) => {
      if (isGamma2_2) {
        for (let c = 0; c < N2; c++) {
          let t = cs2[c];
          t = t + (t >> 31 & Q2) | 0;
          t = t - (Q_HALF2 - t >> 31 & Q2) | 0;
          let v = w[rOff + c] - t | 0;
          v = v + (v >> 31 & Q2) | 0;
          v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
          const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
          let a0 = v - Math.imul(a1, ALPHA) | 0;
          a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
          r0All[rOff + c] = a0;
        }
      } else {
        for (let c = 0; c < N2; c++) {
          let t = cs2[c];
          t = t + (t >> 31 & Q2) | 0;
          t = t - (Q_HALF2 - t >> 31 & Q2) | 0;
          let v = w[rOff + c] - t | 0;
          v = v + (v >> 31 & Q2) | 0;
          v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
          let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
          a1 ^= 43 - a1 >> 31 & a1;
          let a0 = v - Math.imul(a1, ALPHA) | 0;
          a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
          r0All[rOff + c] = a0;
        }
      }
    };
    const useHintAndPackW1 = (wApprox, hRow, w1Out, w1PackOff) => {
      if (isGamma2_2) {
        for (let c = 0; c < N2; c += 2) {
          let v0 = wApprox[c];
          v0 = v0 + (v0 >> 31 & Q2) | 0;
          v0 = v0 - (Q2 - 1 - v0 >> 31 & Q2) | 0;
          let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
          if (hRow[c]) {
            let a00 = v0 - Math.imul(a10, ALPHA) | 0;
            a00 = a00 - (Q_HALF2 - a00 >> 31 & Q2) | 0;
            a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
          }
          let v1 = wApprox[c + 1];
          v1 = v1 + (v1 >> 31 & Q2) | 0;
          v1 = v1 - (Q2 - 1 - v1 >> 31 & Q2) | 0;
          let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
          if (hRow[c + 1]) {
            let a01 = v1 - Math.imul(a11, ALPHA) | 0;
            a01 = a01 - (Q_HALF2 - a01 >> 31 & Q2) | 0;
            a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
          }
          w1Out[w1PackOff++] = a10 | a11 << 4;
        }
      } else {
        const useOne = (idx) => {
          let v = wApprox[idx];
          v = v + (v >> 31 & Q2) | 0;
          v = v - (Q2 - 1 - v >> 31 & Q2) | 0;
          let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
          a1 ^= 43 - a1 >> 31 & a1;
          if (hRow[idx]) {
            let a0 = v - Math.imul(a1, ALPHA) | 0;
            a0 = a0 - (Q_HALF2 - a0 >> 31 & Q2) | 0;
            a1 = a0 > 0 ? a1 === 43 ? 0 : a1 + 1 : a1 === 0 ? 43 : a1 - 1;
          }
          return a1;
        };
        for (let c = 0; c < N2; c += 4) {
          const a0 = useOne(c);
          const a1 = useOne(c + 1);
          const a2 = useOne(c + 2);
          const a3 = useOne(c + 3);
          w1Out[w1PackOff++] = a0 | a1 << 6;
          w1Out[w1PackOff++] = a1 >> 2 | a2 << 4;
          w1Out[w1PackOff++] = a2 >> 4 | a3 << 2;
        }
      }
    };
    return { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 };
  }
  function getDilithium(opts_) {
    const opts = opts_;
    const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
    const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
    if (![2, 4].includes(ETA))
      throw new Error("Wrong ETA");
    if (![GAMMA1_17, GAMMA1_19].includes(GAMMA1))
      throw new Error("Wrong GAMMA1");
    if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2))
      throw new Error("Wrong GAMMA2");
    const BETA = TAU * ETA;
    const isGamma2_2 = GAMMA2 === GAMMA2_2;
    const INV_Q = 1 / Q2;
    const { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 } = getRounding(GAMMA2);
    const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
    const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
    const W1_POLY_BYTES = isGamma2_2 ? 128 : 192;
    const PK_LEN = 32 + K * 320;
    const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
    const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
    const packEta = ETA === 2 ? packEta2 : packEta4;
    const unpackEta = ETA === 2 ? unpackEta2 : unpackEta4;
    const packZ = GAMMA1 === GAMMA1_17 ? packZ18 : packZ20;
    const unpackZ = GAMMA1 === GAMMA1_17 ? unpackZ18 : unpackZ20;
    const matRowMul = (w, wOff, A, aRow, z) => {
      const a0 = aRow;
      const a1 = aRow + 256;
      const a2 = aRow + 512;
      const a3 = aRow + 768;
      if (L === 7) {
        const a4 = aRow + 1024;
        const a5 = aRow + 1280;
        const a6 = aRow + 1536;
        for (let c = 0; c < N2; c++) {
          const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c] + A[a5 + c] * z[1280 + c] + A[a6 + c] * z[1536 + c];
          w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
        }
      } else if (L === 5) {
        const a4 = aRow + 1024;
        for (let c = 0; c < N2; c++) {
          const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c];
          w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
        }
      } else {
        for (let c = 0; c < N2; c++) {
          const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c];
          w[wOff + c] = sum - (sum * INV_Q | 0) * Q2 | 0;
        }
      }
    };
    const expandMask = (sp, rhoPrime, kappa, maskBuf, out, outOff) => {
      const { st, st32 } = sp;
      st32.fill(0);
      st.set(rhoPrime, 0);
      st[64] = kappa & 255;
      st[65] = kappa >> 8 & 255;
      st[66] = 31;
      st[135] = 128;
      let off = 0;
      for (let b = 0; b < 4; b++) {
        permute2(st32);
        maskBuf.set(st.subarray(0, 136), off);
        off += 136;
      }
      permute2(st32);
      maskBuf.set(st.subarray(0, Z_POLY_BYTES - 544), off);
      unpackZ(out, outOff, maskBuf, 0);
    };
    const signRandBytes = 32;
    const internal = Object.freeze({
      info: Object.freeze({ type: "internal-ml-dsa" }),
      lengths: Object.freeze({
        secretKey: SK_LEN,
        publicKey: PK_LEN,
        seed: 32,
        signature: SIG_LEN,
        signRand: signRandBytes
      }),
      keygen: (seed) => {
        const seedDst = new Uint8Array(32 + 2);
        const randSeed = seed === void 0;
        if (randSeed)
          seed = randomBytes2(32);
        abytesDoc(seed, 32, "seed");
        seedDst.set(seed);
        if (randSeed)
          cleanBytes(seed);
        seedDst[32] = K;
        seedDst[33] = L;
        const sp = newSponge2();
        const seedExpanded = new Uint8Array(128);
        const s1 = new Int32Array(L * N2);
        const s2 = new Int32Array(K * N2);
        const s1Hat = new Int32Array(L * N2);
        const acc = new Float64Array(N2);
        const t = new Int32Array(N2);
        const t0 = new Int32Array(N2);
        const t1 = new Int32Array(N2);
        try {
          shake256Fixed(sp, seedDst, null, null, seedExpanded);
          const rho = seedExpanded.subarray(0, 32);
          const rhoPrime = seedExpanded.subarray(32, 96);
          const K_ = seedExpanded.subarray(96, 128);
          for (let i = 0; i < L; i++)
            expandEta(sp, rhoPrime, i, ETA, s1, i * N2);
          for (let i = 0; i < K; i++)
            expandEta(sp, rhoPrime, L + i, ETA, s2, i * N2);
          s1Hat.set(s1);
          for (let i = 0; i < L; i++)
            nttForward2(s1Hat, i * N2);
          const publicKey = new Uint8Array(PK_LEN);
          publicKey.set(rho, 0);
          const secretKey = new Uint8Array(SK_LEN);
          secretKey.set(rho, 0);
          secretKey.set(K_, 32);
          let skOff = 64 + TR_BYTES;
          for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
            packEta(secretKey, skOff, s1, i * N2);
          for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
            packEta(secretKey, skOff, s2, i * N2);
          for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
            acc.fill(0);
            for (let j = 0; j < L; j++)
              expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N2);
            for (let c = 0; c < N2; c++) {
              const s = acc[c];
              t[c] = s - (s * INV_Q | 0) * Q2 | 0;
            }
            nttInverse2(t, 0);
            power2RoundInto(t1, t0, t, s2, i * N2);
            packT1(publicKey, pkOff, t1);
            packT0(secretKey, skOff, t0);
          }
          shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
          return { publicKey, secretKey };
        } finally {
          cleanBytes(sp.st, seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1);
          acc.fill(0);
        }
      },
      getPublicKey: (secretKey) => {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        const rho = secretKey.subarray(0, 32);
        const sp = newSponge2();
        const s1Hat = new Int32Array(L * N2);
        const s2 = new Int32Array(K * N2);
        const acc = new Float64Array(N2);
        const tmp = new Int32Array(N2);
        const t1 = new Int32Array(N2);
        try {
          let off = 64 + TR_BYTES;
          for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
            unpackEta(s1Hat, i * N2, secretKey, off);
            nttForward2(s1Hat, i * N2);
          }
          for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
            unpackEta(s2, i * N2, secretKey, off);
          }
          const publicKey = new Uint8Array(PK_LEN);
          publicKey.set(rho, 0);
          for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
            acc.fill(0);
            for (let j = 0; j < L; j++)
              expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N2);
            for (let c = 0; c < N2; c++) {
              const s = acc[c];
              tmp[c] = s - (s * INV_Q | 0) * Q2 | 0;
            }
            nttInverse2(tmp, 0);
            power2RoundInto(t1, tmp, tmp, s2, i * N2);
            packT1(publicKey, pkOff, t1);
          }
          return publicKey;
        } finally {
          cleanBytes(sp.st, s1Hat, s2, tmp, t1);
          acc.fill(0);
        }
      },
      // NOTE: random is optional.
      sign: (msg, secretKey, opts2 = {}) => {
        opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
        opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
        const { extraEntropy: random, externalMu = false } = opts2;
        if (externalMu)
          abytesDoc(msg, CRH_BYTES, "mu");
        else
          abytesDoc(msg, void 0, "msg");
        const ownRnd = random === false || random === void 0;
        const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes2(signRandBytes) : random;
        abytesDoc(rnd, 32, "extraEntropy");
        const s1Hat = new Int32Array(L * N2);
        const s2Hat = new Int32Array(K * N2);
        const t0Hat = new Int32Array(K * N2);
        try {
          abytesDoc(secretKey, SK_LEN, "secretKey");
          let off = 64 + TR_BYTES;
          for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
            unpackEta(s1Hat, i * N2, secretKey, off);
            nttForward2(s1Hat, i * N2);
          }
          for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
            unpackEta(s2Hat, i * N2, secretKey, off);
            nttForward2(s2Hat, i * N2);
          }
          for (let i = 0; i < K; i++, off += 416) {
            unpackT0(t0Hat, i * N2, secretKey, off);
            nttForward2(t0Hat, i * N2);
          }
        } catch (error) {
          cleanBytes(s1Hat, s2Hat, t0Hat);
          if (ownRnd)
            cleanBytes(rnd);
          throw error;
        }
        const rho = secretKey.subarray(0, 32);
        const _K = secretKey.subarray(32, 64);
        const tr = secretKey.subarray(64, 64 + TR_BYTES);
        const sp = newSponge2();
        const A = new Int32Array(K * L * N2);
        const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
        const rhoprime = new Uint8Array(CRH_BYTES);
        const maskBuf = new Uint8Array(Z_POLY_BYTES);
        const y = new Int32Array(L * N2);
        const zNtt = new Int32Array(L * N2);
        const w = new Int32Array(K * N2);
        const w1 = new Uint8Array(K * N2);
        const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
        const cTilde = new Uint8Array(C_TILDE_BYTES);
        const cHat = new Int32Array(N2);
        const zOut = new Int32Array(L * N2);
        const tmp = new Int32Array(N2);
        const r0All = new Int32Array(K * N2);
        const hintBuf = new Uint8Array(OMEGA + K);
        try {
          for (let i = 0; i < K; i++) {
            for (let j = 0; j < L; j++)
              expandPolyA(sp, rho, j, i, A, (i * L + j) * N2);
          }
          if (!externalMu)
            shake256Fixed(sp, tr, msg, null, mu);
          shake256Fixed(sp, _K, rnd, mu, rhoprime);
          if (ownRnd)
            cleanBytes(rnd);
          cTildeIn.set(mu, 0);
          main_loop: for (let kappa = 0; ; ) {
            for (let i = 0; i < L; i++, kappa++) {
              expandMask(sp, rhoprime, kappa, maskBuf, y, i * N2);
            }
            zNtt.set(y);
            for (let i = 0; i < L; i++)
              nttForward2(zNtt, i * N2);
            for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
              const wOff = i * N2;
              matRowMul(w, wOff, A, i * L * N2, zNtt);
              nttInverse2(w, wOff);
              highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
            }
            shake256Fixed(sp, cTildeIn, null, null, cTilde);
            sampleInBall(sp, cTilde, TAU, cHat);
            nttForward2(cHat, 0);
            for (let i = 0; i < L; i++) {
              const zOff = i * N2;
              mulNTTInto(tmp, s1Hat, zOff, cHat);
              nttInverse2(tmp, 0);
              polyCenter(tmp);
              for (let c = 0; c < N2; c++)
                zOut[zOff + c] = tmp[c] + y[zOff + c] | 0;
              if (polyChknormCentered(zOut, zOff, GAMMA1 - BETA))
                continue main_loop;
            }
            for (let i = 0; i < K; i++) {
              const rOff = i * N2;
              mulNTTInto(tmp, s2Hat, rOff, cHat);
              nttInverse2(tmp, 0);
              lowBitsSub(r0All, rOff, w, tmp);
              if (polyChknormCentered(r0All, rOff, GAMMA2 - BETA))
                continue main_loop;
            }
            let cnt = 0;
            hintBuf.fill(0);
            for (let i = 0; i < K; i++) {
              const hOff = i * N2;
              mulNTTInto(tmp, t0Hat, hOff, cHat);
              nttInverse2(tmp, 0);
              polyCenter(tmp);
              if (polyChknormCentered(tmp, 0, GAMMA2))
                continue main_loop;
              for (let c = 0; c < N2; c++) {
                const zSigned = r0All[hOff + c] + tmp[c] | 0;
                if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                  if (cnt >= OMEGA)
                    continue main_loop;
                  hintBuf[cnt++] = c;
                }
              }
              hintBuf[OMEGA + i] = cnt;
            }
            const res = new Uint8Array(SIG_LEN);
            res.set(cTilde, 0);
            let sigOff = C_TILDE_BYTES;
            for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
              packZ(res, sigOff, zOut, i * N2);
            res.set(hintBuf, sigOff);
            return res;
          }
        } finally {
          cleanBytes(sp.st, A, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, y, zNtt, w, w1, cTildeIn, cTilde, cHat, zOut, tmp, r0All, hintBuf);
          if (ownRnd)
            cleanBytes(rnd);
          if (!externalMu)
            cleanBytes(mu);
        }
      },
      verify: (sig, msg, publicKey, opts2 = {}) => {
        opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
        const { externalMu = false } = opts2;
        if (externalMu)
          abytesDoc(msg, CRH_BYTES, "mu");
        else
          abytesDoc(msg, void 0, "msg");
        abytesDoc(publicKey, PK_LEN, "publicKey");
        abytesDoc(sig, SIG_LEN, "signature");
        const sigCopy = copyBytes(sig);
        const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
        const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
        let prevK = 0;
        for (let i = 0; i < K; i++) {
          const ki = sigCopy[hintOff + OMEGA + i];
          if (ki < prevK || ki > OMEGA)
            return false;
          for (let j = prevK + 1; j < ki; j++) {
            if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
              return false;
          }
          prevK = ki;
        }
        for (let j = prevK; j < OMEGA; j++)
          if (sigCopy[hintOff + j] !== 0)
            return false;
        const z = new Int32Array(L * N2);
        for (let i = 0; i < L; i++) {
          unpackZ(z, i * N2, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
          if (polyChknormCentered(z, i * N2, GAMMA1 - BETA))
            return false;
          nttForward2(z, i * N2);
        }
        const sp = newSponge2();
        const rho = publicKey.subarray(0, 32);
        const tr = new Uint8Array(TR_BYTES);
        shake256Fixed(sp, publicKey, null, null, tr);
        const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        const cHat = new Int32Array(N2);
        sampleInBall(sp, cTilde, TAU, cHat);
        nttForward2(cHat, 0);
        const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
        c2In.set(mu, 0);
        const acc = new Float64Array(N2);
        const wApprox = new Int32Array(N2);
        const t1Poly = new Int32Array(N2);
        const hRow = new Uint8Array(N2);
        for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
          unpackT1(t1Poly, publicKey, 32 + i * 320);
          for (let c = 0; c < N2; c++)
            t1Poly[c] <<= D;
          nttForward2(t1Poly, 0);
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, z, j * N2);
          for (let c = 0; c < N2; c++) {
            const ti = t1Poly[c];
            const ci = cHat[c];
            const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q2) | 0;
            const sum = acc[c] - ct;
            wApprox[c] = sum - (sum * INV_Q | 0) * Q2 | 0;
          }
          nttInverse2(wApprox, 0);
          const hEnd = sigCopy[hintOff + OMEGA + i];
          for (let j = hStart; j < hEnd; j++)
            hRow[sigCopy[hintOff + j]] = 1;
          useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
          for (let j = hStart; j < hEnd; j++)
            hRow[sigCopy[hintOff + j]] = 0;
          hStart = hEnd;
        }
        const c2 = new Uint8Array(C_TILDE_BYTES);
        shake256Fixed(sp, c2In, null, null, c2);
        return equalBytes(cTilde, c2);
      }
    });
    return Object.freeze({
      info: Object.freeze({ type: "ml-dsa" }),
      internal,
      securityLevel,
      keygen: internal.keygen,
      lengths: internal.lengths,
      getPublicKey: internal.getPublicKey,
      sign: (msg, secretKey, opts2 = {}) => {
        opts2 = validateSigOpts(opts2);
        const M = getMessage(msg, opts2.context);
        const res = internal.sign(M, secretKey, {
          extraEntropy: opts2.extraEntropy,
          externalMu: false
        });
        cleanBytes(M);
        return res;
      },
      verify: (sig, msg, publicKey, opts2 = {}) => {
        opts2 = validateVerOpts(opts2);
        abytesDoc(sig, void 0, "signature");
        return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
      },
      prehash: (hash2) => {
        checkHash(hash2, securityLevel);
        const rawHash = hash2;
        return Object.freeze({
          info: Object.freeze({ type: "hashml-dsa" }),
          securityLevel,
          lengths: internal.lengths,
          keygen: internal.keygen,
          getPublicKey: internal.getPublicKey,
          sign: (msg, secretKey, opts2 = {}) => {
            opts2 = validateSigOpts(opts2);
            const M = getMessagePrehash(rawHash, msg, opts2.context);
            const res = internal.sign(M, secretKey, {
              extraEntropy: opts2.extraEntropy,
              externalMu: false
            });
            cleanBytes(M);
            return res;
          },
          verify: (sig, msg, publicKey, opts2 = {}) => {
            opts2 = validateVerOpts(opts2);
            abytesDoc(sig, void 0, "signature");
            return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
              externalMu: false
            });
          }
        });
      }
    });
  }
  var ml_dsa65 = /* @__PURE__ */ (() => getDilithium({
    ...PARAMS2[3],
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 48,
    securityLevel: 192
  }))();

  // js/qgp.js
  var wc = globalThis.crypto;
  var api = wc?.subtle;
  var ascii = (text) => new TextEncoder().encode(text);
  var octets = (...v) => Uint8Array.of(...v);
  var hdr = (t) => octets(81, 71, 80, 49, t);
  var u32 = (n) => octets(n >>> 24, n >>> 16, n >>> 8, n);
  var hash = async (data, bits = 384) => new Uint8Array(await api.digest("SHA-" + bits, data));
  var equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  var wipe = (x) => {
    if (x instanceof Uint8Array) x.fill(0);
  };
  var ProtocolError = class extends Error {
    constructor() {
      super("QGP rejected");
    }
  };
  function check(v) {
    if (!v) throw new ProtocolError();
  }
  function bytes(x, lo, hi = lo) {
    check(x instanceof Uint8Array && x.length >= lo && x.length <= hi);
    return new Uint8Array(x);
  }
  function concat(...xs) {
    const out = new Uint8Array(xs.reduce((n, x) => n + x.length, 0));
    let offset = 0;
    for (const x of xs) {
      out.set(x, offset);
      offset += x.length;
    }
    return out;
  }
  function frame(input, len, t) {
    const x = bytes(input, len);
    check(equal(x.subarray(0, 5), hdr(t)));
    return x;
  }
  function nonce(index) {
    return concat(new Uint8Array(8), u32(index));
  }
  var signers = /* @__PURE__ */ new WeakMap();
  var Identity = class _Identity {
    #public;
    constructor(seed) {
      check(api && wc.getRandomValues);
      const pair = seed === void 0 ? ml_dsa65.keygen() : ml_dsa65.keygen(bytes(seed, 32));
      this.#public = new Uint8Array(pair.publicKey);
      signers.set(this, pair.secretKey);
    }
    static generate() {
      return new _Identity();
    }
    static fromSeed(seed) {
      return new _Identity(bytes(seed, 32));
    }
    get publicKey() {
      return this.#public.slice();
    }
    destroy() {
      wipe(signers.get(this));
      signers.delete(this);
    }
  };
  async function derive(secret, transcript, initiator) {
    const base = await api.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    const key = (label, algo, usage) => api.deriveKey({
      name: "HKDF",
      hash: "SHA-384",
      salt: transcript,
      info: ascii("QGP1/" + label)
    }, base, algo, false, [usage]);
    const mac = { name: "HMAC", hash: "SHA-384", length: 256 };
    const aes = { name: "AES-GCM", length: 256 };
    const [fi, fr, ki, kr] = await Promise.all([
      key("finish/I", mac, initiator ? "sign" : "verify"),
      key("finish/R", mac, initiator ? "verify" : "sign"),
      key("record/I", aes, initiator ? "encrypt" : "decrypt"),
      key("record/R", aes, initiator ? "decrypt" : "encrypt")
    ]);
    return { fi, fr, tx: initiator ? ki : kr, rx: initiator ? kr : ki };
  }
  var Session = class {
    #phase;
    #identity;
    #peer;
    #context;
    #dir;
    #one;
    #three;
    #ekSecret;
    #t;
    #keys;
    #busy = false;
    #sent = 0;
    #received = 0;
    #localFinal = false;
    #remoteFinal = false;
    constructor(role, identity, peerPublicKey, context) {
      check((role === "I" || role === "R") && signers.has(identity));
      this.#identity = identity;
      this.#peer = bytes(peerPublicKey, 1952);
      check(!equal(this.#peer, identity.publicKey));
      this.#context = bytes(context, 1, 255);
      this.#dir = role === "I" ? 16 : 17;
      this.#phase = role === "I" ? "init" : "listen";
    }
    get state() {
      return this.#phase;
    }
    #forget(phase) {
      wipe(this.#ekSecret);
      this.#keys = this.#ekSecret = this.#one = this.#three = this.#t = void 0;
      this.#phase = phase;
    }
    abort() {
      check(!this.#busy);
      this.#forget("failed");
    }
    async #run(phase, fn) {
      check(!this.#busy);
      this.#busy = true;
      try {
        check(this.#phase === phase);
        return await fn();
      } catch {
        this.#forget("failed");
        throw new ProtocolError();
      } finally {
        this.#busy = false;
      }
    }
    async #binding() {
      const my = this.#identity.publicKey, i = this.#dir === 16;
      return concat(
        await hash(this.#context, 256),
        await hash(i ? my : this.#peer, 256),
        await hash(i ? this.#peer : my, 256)
      );
    }
    async #setup(secret, two) {
      try {
        this.#t = await hash(concat(ascii("QGP1/transcript"), this.#one, two));
        this.#keys = await derive(secret, this.#t, this.#dir === 16);
        this.#one = void 0;
      } finally {
        wipe(secret);
      }
    }
    start() {
      return this.#run("init", async () => {
        const pair = ml_kem768.keygen();
        this.#ekSecret = pair.secretKey;
        const prefix = concat(hdr(1), await this.#binding(), wc.getRandomValues(new Uint8Array(32)), pair.publicKey);
        this.#one = concat(prefix, ml_dsa65.sign(prefix, signers.get(this.#identity)));
        this.#phase = "wait2";
        return this.#one.slice();
      });
    }
    reply(input) {
      return this.#run("listen", async () => {
        const one = frame(input, 4626, 1);
        check(equal(one.subarray(5, 101), await this.#binding()));
        check(ml_dsa65.verify(one.subarray(1317), one.subarray(0, 1317), this.#peer));
        const { sharedSecret, cipherText } = ml_kem768.encapsulate(one.subarray(133, 1317));
        try {
          const prefix = concat(hdr(2), await hash(one), wc.getRandomValues(new Uint8Array(32)), cipherText);
          const two = concat(prefix, ml_dsa65.sign(prefix, signers.get(this.#identity)));
          this.#one = one;
          await this.#setup(sharedSecret, two);
          this.#phase = "wait3";
          return two;
        } finally {
          wipe(sharedSecret);
        }
      });
    }
    confirm(input) {
      return this.#run("wait2", async () => {
        const two = frame(input, 4482, 2);
        check(equal(two.subarray(5, 53), await hash(this.#one)));
        check(ml_dsa65.verify(two.subarray(1173), two.subarray(0, 1173), this.#peer));
        const secret = ml_kem768.decapsulate(two.subarray(85, 1173), this.#ekSecret);
        wipe(this.#ekSecret);
        this.#ekSecret = void 0;
        await this.#setup(secret, two);
        const prefix = concat(hdr(3), this.#t);
        this.#three = concat(prefix, new Uint8Array(await api.sign("HMAC", this.#keys.fi, prefix)));
        this.#keys.fi = void 0;
        this.#phase = "wait4";
        return this.#three.slice();
      });
    }
    finish(input) {
      return this.#run("wait3", async () => {
        const three = frame(input, 101, 3);
        check(equal(three.subarray(5, 53), this.#t));
        check(await api.verify("HMAC", this.#keys.fi, three.subarray(53), three.subarray(0, 53)));
        const prefix = concat(hdr(4), this.#t);
        const tag = new Uint8Array(await api.sign("HMAC", this.#keys.fr, concat(prefix, three)));
        this.#keys.fi = this.#keys.fr = void 0;
        this.#phase = "open";
        return concat(prefix, tag);
      });
    }
    accept(input) {
      return this.#run("wait4", async () => {
        const four = frame(input, 101, 4);
        check(equal(four.subarray(5, 53), this.#t));
        check(await api.verify("HMAC", this.#keys.fr, four.subarray(53), concat(four.subarray(0, 53), this.#three)));
        this.#keys.fr = this.#three = void 0;
        this.#phase = "open";
      });
    }
    #advance(tx, final) {
      if (tx) {
        this.#sent++;
        this.#localFinal = final;
      } else {
        this.#received++;
        this.#remoteFinal = final;
      }
      if (this.#localFinal && this.#remoteFinal) this.#forget("closed");
    }
    seal(input, final = false) {
      return this.#run("open", async () => {
        const body = bytes(input, 0, 16384), n = this.#sent;
        check(!this.#localFinal && typeof final === "boolean" && (n < 65535 || n === 65535 && final));
        const prefix = concat(hdr(this.#dir), this.#t, octets(Number(final)), u32(n), u32(body.length));
        const data = await api.encrypt({ name: "AES-GCM", iv: nonce(n), additionalData: prefix, tagLength: 128 }, this.#keys.tx, body);
        this.#advance(true, final);
        return concat(prefix, new Uint8Array(data));
      });
    }
    open(input) {
      return this.#run("open", async () => {
        const packet = bytes(input, 78, 16462), n = this.#received;
        check(!this.#remoteFinal && equal(packet.subarray(0, 53), concat(hdr(this.#dir ^ 1), this.#t)));
        const final = packet[53] === 1;
        check(packet[53] <= 1 && (n < 65535 || n === 65535 && final));
        check(equal(packet.subarray(54, 62), concat(u32(n), u32(packet.length - 78))));
        const clear = await api.decrypt(
          { name: "AES-GCM", iv: nonce(n), additionalData: packet.subarray(0, 62), tagLength: 128 },
          this.#keys.rx,
          packet.subarray(62)
        );
        this.#advance(false, final);
        return { data: new Uint8Array(clear), final };
      });
    }
    eof() {
      return this.#run("closed", async () => true);
    }
  };
  return __toCommonJS(qgp_exports);
})();
