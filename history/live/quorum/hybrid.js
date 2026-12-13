/** Quantum Ghost Protocol hybrid research profile v2. MIT. Experimental.
 * Francisco Angulo de Lafuente · https://orcid.org/0009-0001-1634-7063
 * Complete-frame transport API. Requires Web Crypto and authenticated peer pins.
 */
import {ml_kem768 as kem} from '@noble/post-quantum/ml-kem.js';
import {ml_dsa65 as sig} from '@noble/post-quantum/ml-dsa.js';

const wc = globalThis.crypto;
const api = wc?.subtle;
const ascii = text => new TextEncoder().encode(text);
const octets = (...v) => Uint8Array.of(...v);
const hdr = t => octets(81, 71, 80, 50, t);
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
    name:'HKDF',hash:'SHA-384',salt:transcript,info:ascii('QGP2/'+label)
  },base,algo,false,[usage]);
  const mac={name:'HMAC',hash:'SHA-384',length:256};
  const aes=mac;
  const [fi,fr,ki,kr] = await Promise.all([
    key('finish/I',mac,initiator?'sign':'verify'),
    key('finish/R',mac,initiator?'verify':'sign'),
    key('record/I',aes,'sign'),
    key('record/R',aes,'sign')
  ]);
  return {fi,fr,tx:initiator?ki:kr,rx:initiator?kr:ki};
}

async function advance(keys,dir,use){
  const chain=keys[dir];
  async function sub(label){
    const raw=new Uint8Array(await api.sign('HMAC',chain,ascii('QGP2/'+label)));
    try {
      return await api.importKey('raw',raw.subarray(0,32),label==='key'?'AES-GCM':{name:'HMAC',hash:'SHA-384'},false,[label==='key'?use:'sign']);
    } finally {wipe(raw);}
  }
  keys[dir]=await sub("next");
  return await sub("key");
}
async function agreement(privateKey,peer){
  const publicKey=await api.importKey('raw',peer,'X25519',false,[]);
  const x=new Uint8Array(await api.deriveBits({name:'X25519',public:publicKey},privateKey,256));
  check(x.some(v=>v!==0));
  return x;
}
export class Session {
  #dh; #handshake; #bindingId;
  get binding(){check(this.#phase==='open');return this.#bindingId.slice();}
  toJSON(){throw new ProtocolError();}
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
    this.#handshake=this.#dh=this.#bindingId=undefined;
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
      this.#t=await hash(concat(ascii('QGP2/transcript'),this.#one,two));
      this.#keys=await derive(secret,this.#t,this.#dir===16);
      this.#handshake=concat(this.#one,two);this.#one=undefined;
    } finally { wipe(secret); }
  }
  start() {
    return this.#run('init',async()=>{
      const pair=kem.keygen();
      this.#ekSecret=pair.secretKey;
      const dh=await api.generateKey('X25519',false,['deriveBits']);
      this.#dh=dh.privateKey;
      const pub=new Uint8Array(await api.exportKey('raw',dh.publicKey));
      const prefix=concat(hdr(1),await this.#binding(),wc.getRandomValues(new Uint8Array(32)),pair.publicKey,pub);
      this.#one=concat(prefix,sig.sign(prefix,signers.get(this.#identity)));
      this.#phase='wait2';
      return this.#one.slice();
    });
  }
  reply(input) {
    return this.#run('listen',async()=>{
      const one=frame(input,4658,1);
      check(equal(one.subarray(5,101),await this.#binding()));
      check(sig.verify(one.subarray(1349),one.subarray(0,1349),this.#peer));
      const {sharedSecret,cipherText}=kem.encapsulate(one.subarray(133,1317));
      try {
        const dh=await api.generateKey('X25519',false,['deriveBits']);
        const pub=new Uint8Array(await api.exportKey('raw',dh.publicKey));
        const prefix=concat(hdr(2),await hash(one),wc.getRandomValues(new Uint8Array(32)),cipherText,pub);
        const two=concat(prefix,sig.sign(prefix,signers.get(this.#identity)));
        this.#one=one;
        const x=await agreement(dh.privateKey,one.subarray(1317,1349));
        try {await this.#setup(concat(sharedSecret,x),two);} finally {wipe(x);}
        this.#phase='wait3';
        return two;
      } finally { wipe(sharedSecret); }
    });
  }
  confirm(input) {
    return this.#run('wait2',async()=>{
      const two=frame(input,4514,2);
      check(equal(two.subarray(5,53),await hash(this.#one)));
      check(sig.verify(two.subarray(1205),two.subarray(0,1205),this.#peer));
      const secret=kem.decapsulate(two.subarray(85,1173),this.#ekSecret);
      wipe(this.#ekSecret); this.#ekSecret=undefined;
      let x;
      try {
        x=await agreement(this.#dh,two.subarray(1173,1205));
        await this.#setup(concat(secret,x),two);
      } finally {wipe(x);wipe(secret);this.#dh=undefined;}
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
      this.#keys.fi=this.#bindingId=await hash(concat(ascii('QGP2/channel'),this.#handshake,three,prefix,tag),256);
      this.#handshake=undefined;
      this.#keys.fr=undefined;
      this.#phase='open';
      return concat(prefix,tag);
    });
  }
  accept(input) {
    return this.#run('wait4',async()=>{
      const four=frame(input,101,4);
      check(equal(four.subarray(5,53),this.#t));
      check(await api.verify('HMAC',this.#keys.fr,four.subarray(53),concat(four.subarray(0,53),this.#three)));
      this.#bindingId=await hash(concat(ascii('QGP2/channel'),this.#handshake,this.#three,four),256);
      this.#handshake=undefined;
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
      const value=bytes(input,0,8188), n=this.#sent;
      const body=concat(u32(value.length),value,new Uint8Array(8188-value.length));
      wipe(value);
      check(!this.#localFinal && typeof final==='boolean' && (n<63 || (n===63 && final)));
      const prefix=concat(hdr(this.#dir),this.#t,octets(Number(final)),u32(n),u32(body.length));
      const data=await api.encrypt({name:'AES-GCM',iv:nonce(n),additionalData:prefix,tagLength:128},await advance(this.#keys,'tx','encrypt'),body);
      wipe(body);
      this.#advance(true,final);
      return concat(prefix,new Uint8Array(data));
    });
  }
  open(input) {
    return this.#run('open',async()=>{
      const packet=bytes(input,8270), n=this.#received;
      check(!this.#remoteFinal && equal(packet.subarray(0,53),concat(hdr(this.#dir^1),this.#t)));
      const final=packet[53]===1;
      check(packet[53]<=1 && (n<63 || (n===63 && final)));
      check(equal(packet.subarray(54,62),concat(u32(n),u32(packet.length-78))));
      const clear=await api.decrypt({name:'AES-GCM',iv:nonce(n),additionalData:packet.subarray(0,62),tagLength:128},
                                    await advance(this.#keys,'rx','decrypt'),packet.subarray(62));
      const padded=new Uint8Array(clear),len=new DataView(clear).getUint32(0,false);
      try {
        check(len<=8188 && padded.subarray(4+len).every(x=>x===0));
        this.#advance(false,final);
        return {data:padded.slice(4,4+len),final};
      } finally {wipe(padded);}
    });
  }
  eof() { return this.#run('closed',async()=>true); }
}

// Approval keys MUST be separate from transport credentials.
export const signApproval=(key,statement)=>sig.sign(bytes(statement,42),signers.get(key));
export const checkApproval=(pub,statement,signature)=>sig.verify(bytes(signature,3309),bytes(statement,42),bytes(pub,1952));