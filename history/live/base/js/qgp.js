/** Quantum Ghost Protocol 0.1.0. MIT. Experimental.
 * Francisco Angulo de Lafuente · https://orcid.org/0009-0001-1634-7063
 * Complete-frame transport API. Requires Web Crypto and authenticated peer pins.
 */
import {ml_kem768 as kem} from '@noble/post-quantum/ml-kem.js';
import {ml_dsa65 as sig} from '@noble/post-quantum/ml-dsa.js';

const wc = globalThis.crypto;
const api = wc?.subtle;
const ascii = text => new TextEncoder().encode(text);
const octets = (...v) => Uint8Array.of(...v);
const hdr = t => octets(81, 71, 80, 49, t);
const u32 = n => octets(n >>> 24, n >>> 16, n >>> 8, n);
const hash = async (data, bits=384) => new Uint8Array(await api.digest('SHA-'+bits, data));
const equal = (a,b) => a.length===b.length && a.every((x,i)=>x===b[i]); // public fields only
const wipe = x => { if (x instanceof Uint8Array) x.fill(0); };
export class ProtocolError extends Error {
  constructor() { super('QGP rejected'); }
}
function check(v) { if (!v) throw new ProtocolError(); }
function bytes(x, lo, hi=lo) {
  check(x instanceof Uint8Array && x.length>=lo && x.length<=hi);
  return new Uint8Array(x);
}
function concat(...xs) {
  const out = new Uint8Array(xs.reduce((n,x)=>n+x.length,0));
  let offset=0;
  for (const x of xs) { out.set(x,offset); offset+=x.length; }
  return out;
}
function frame(input,len,t) {
  const x = bytes(input,len);
  check(equal(x.subarray(0,5),hdr(t)));
  return x;
}
function nonce(index) { return concat(new Uint8Array(8),u32(index)); }
const signers = new WeakMap();
export class Identity {
  #public;
  constructor(seed) {
    check(api && wc.getRandomValues);
    const pair = seed===undefined ? sig.keygen() : sig.keygen(bytes(seed,32));
    this.#public = new Uint8Array(pair.publicKey);
    signers.set(this,pair.secretKey);
  }
  static generate() { return new Identity(); }
  static fromSeed(seed) { return new Identity(bytes(seed,32)); }
  get publicKey() { return this.#public.slice(); }
  destroy() { wipe(signers.get(this)); signers.delete(this); }
}
async function derive(secret, transcript, initiator) {
  const base = await api.importKey('raw',secret,'HKDF',false,['deriveKey']);
  const key = (label,algo,usage) => api.deriveKey({
    name:'HKDF',hash:'SHA-384',salt:transcript,info:ascii('QGP1/'+label)
  },base,algo,false,[usage]);
  const mac={name:'HMAC',hash:'SHA-384',length:256};
  const aes={name:'AES-GCM',length:256};
  const [fi,fr,ki,kr] = await Promise.all([
    key('finish/I',mac,initiator?'sign':'verify'),
    key('finish/R',mac,initiator?'verify':'sign'),
    key('record/I',aes,initiator?'encrypt':'decrypt'),
    key('record/R',aes,initiator?'decrypt':'encrypt')
  ]);
  return {fi,fr,tx:initiator?ki:kr,rx:initiator?kr:ki};
}

export class Session {
  #phase; #identity; #peer; #context; #dir; #one; #three; #ekSecret;
  #t; #keys; #busy=false; #sent=0; #received=0; #localFinal=false; #remoteFinal=false;
  constructor(role, identity, peerPublicKey, context) {
    check((role==='I'||role==='R') && signers.has(identity));
    this.#identity=identity;
    this.#peer=bytes(peerPublicKey,1952);
    check(!equal(this.#peer,identity.publicKey));
    this.#context=bytes(context,1,255);
    this.#dir=role==='I'?16:17;
    this.#phase=role==='I'?'init':'listen';
  }
  get state() { return this.#phase; }
  #forget(phase) {
    wipe(this.#ekSecret);
    this.#keys=this.#ekSecret=this.#one=this.#three=this.#t=undefined;
    this.#phase=phase;
  }
  abort() { check(!this.#busy); this.#forget('failed'); }
  async #run(phase, fn) {
    check(!this.#busy);
    this.#busy=true;
    try {
      check(this.#phase===phase);
      return await fn();
    } catch {
      this.#forget('failed');
      throw new ProtocolError();
    } finally { this.#busy=false; }
  }
  async #binding() {
    const my=this.#identity.publicKey, i=this.#dir===16;
    return concat(await hash(this.#context,256),await hash(i?my:this.#peer,256),
                  await hash(i?this.#peer:my,256));
  }
  async #setup(secret, two) {
    try {
      this.#t=await hash(concat(ascii('QGP1/transcript'),this.#one,two));
      this.#keys=await derive(secret,this.#t,this.#dir===16);
      this.#one=undefined;
    } finally { wipe(secret); }
  }
  start() {
    return this.#run('init',async()=>{
      const pair=kem.keygen();
      this.#ekSecret=pair.secretKey;
      const prefix=concat(hdr(1),await this.#binding(),wc.getRandomValues(new Uint8Array(32)),pair.publicKey);
      this.#one=concat(prefix,sig.sign(prefix,signers.get(this.#identity)));
      this.#phase='wait2';
      return this.#one.slice();
    });
  }
  reply(input) {
    return this.#run('listen',async()=>{
      const one=frame(input,4626,1);
      check(equal(one.subarray(5,101),await this.#binding()));
      check(sig.verify(one.subarray(1317),one.subarray(0,1317),this.#peer));
      const {sharedSecret,cipherText}=kem.encapsulate(one.subarray(133,1317));
      try {
        const prefix=concat(hdr(2),await hash(one),wc.getRandomValues(new Uint8Array(32)),cipherText);
        const two=concat(prefix,sig.sign(prefix,signers.get(this.#identity)));
        this.#one=one;
        await this.#setup(sharedSecret,two);
        this.#phase='wait3';
        return two;
      } finally { wipe(sharedSecret); }
    });
  }
  confirm(input) {
    return this.#run('wait2',async()=>{
      const two=frame(input,4482,2);
      check(equal(two.subarray(5,53),await hash(this.#one)));
      check(sig.verify(two.subarray(1173),two.subarray(0,1173),this.#peer));
      const secret=kem.decapsulate(two.subarray(85,1173),this.#ekSecret);
      wipe(this.#ekSecret); this.#ekSecret=undefined;
      await this.#setup(secret,two);
      const prefix=concat(hdr(3),this.#t);
      this.#three=concat(prefix,new Uint8Array(await api.sign('HMAC',this.#keys.fi,prefix)));
      this.#keys.fi=undefined;
      this.#phase='wait4';
      return this.#three.slice();
    });
  }
  finish(input) {
    return this.#run('wait3',async()=>{
      const three=frame(input,101,3);
      check(equal(three.subarray(5,53),this.#t));
      check(await api.verify('HMAC',this.#keys.fi,three.subarray(53),three.subarray(0,53)));
      const prefix=concat(hdr(4),this.#t);
      const tag=new Uint8Array(await api.sign('HMAC',this.#keys.fr,concat(prefix,three)));
      this.#keys.fi=this.#keys.fr=undefined;
      this.#phase='open';
      return concat(prefix,tag);
    });
  }
  accept(input) {
    return this.#run('wait4',async()=>{
      const four=frame(input,101,4);
      check(equal(four.subarray(5,53),this.#t));
      check(await api.verify('HMAC',this.#keys.fr,four.subarray(53),concat(four.subarray(0,53),this.#three)));
      this.#keys.fr=this.#three=undefined;
      this.#phase='open';
    });
  }
  #advance(tx,final) {
    if (tx) { this.#sent++; this.#localFinal=final; }
    else { this.#received++; this.#remoteFinal=final; }
    if (this.#localFinal && this.#remoteFinal) this.#forget('closed');
  }
  seal(input,final=false) {
    return this.#run('open',async()=>{
      const body=bytes(input,0,16384), n=this.#sent;
      check(!this.#localFinal && typeof final==='boolean' && (n<65535 || (n===65535 && final)));
      const prefix=concat(hdr(this.#dir),this.#t,octets(Number(final)),u32(n),u32(body.length));
      const data=await api.encrypt({name:'AES-GCM',iv:nonce(n),additionalData:prefix,tagLength:128},this.#keys.tx,body);
      this.#advance(true,final);
      return concat(prefix,new Uint8Array(data));
    });
  }
  open(input) {
    return this.#run('open',async()=>{
      const packet=bytes(input,78,16462), n=this.#received;
      check(!this.#remoteFinal && equal(packet.subarray(0,53),concat(hdr(this.#dir^1),this.#t)));
      const final=packet[53]===1;
      check(packet[53]<=1 && (n<65535 || (n===65535 && final)));
      check(equal(packet.subarray(54,62),concat(u32(n),u32(packet.length-78))));
      const clear=await api.decrypt({name:'AES-GCM',iv:nonce(n),additionalData:packet.subarray(0,62),tagLength:128},
                                    this.#keys.rx,packet.subarray(62));
      this.#advance(false,final);
      return {data:new Uint8Array(clear),final};
    });
  }
  eof() { return this.#run('closed',async()=>true); }
}

