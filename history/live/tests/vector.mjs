// Independent public application vector check. No real secrets.
import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {Identity, ROUTE} from "../js/live.mjs";
const v=JSON.parse(readFileSync(new URL("./vector.json",import.meta.url),"utf8"));
const b=h=>Buffer.from(h,"hex"),t=s=>Buffer.from(s),join=(...x)=>Buffer.concat(x);
const hash=async y=>Buffer.from(await crypto.subtle.digest("SHA-256",y));
const pins=[];
for(const r of "ABW"){
  const i=Identity.fromSeed(new Uint8Array(await hash(t("QGL1/public-vector/"+r))));
  assert.deepEqual(Buffer.from(i.publicKey),b(v.pins[r]));
  pins.push(b(v.pins[r]));i.destroy();
}
const {key,U,V,W,challenge:q,tx,nonce,body,roster,header,envelope,H}=Object.fromEntries(
   Object.entries(v.values).map(([k,x])=>[k,b(x)]));
assert.deepEqual(await hash(join(t("QGL1/pins"),...pins)),roster);
for(const p of ["AB","AW","BW"])assert.deepEqual(b(v.contexts[p]),join(t("QGL1"+p),roster,tx));
assert.deepEqual(key,Buffer.from(U.map((u,j)=>u^V[j]^W[j])));
const size=Buffer.alloc(4);size.writeUInt32BE(body.length);
assert.deepEqual(header,join(t("QGL1"),tx,roster,nonce,size));
assert.deepEqual(await hash(envelope),H);
const k=await crypto.subtle.importKey("raw",key,"AES-GCM",false,["decrypt"]);
const clear=await crypto.subtle.decrypt({name:"AES-GCM",additionalData:header,iv:nonce},k,envelope.subarray(84));
assert.deepEqual(Buffer.from(clear),body);
const payloads=[join(V,envelope),W,t(""),q,q,q,join(q,U),q,q,join(q,W),q];
assert.equal(v.messages.length,11);
for(let i=1;i<=11;i++){
  const m=v.messages[i-1];
  assert.equal(m.route,ROUTE[i]);assert.equal(m.step,i);assert.equal(m.final,i>=6);
  assert.deepEqual(b(m.data),join(t("QGL1"),Buffer.from([i]),H,payloads[i-1]));
}
console.log("PASS | 3 identities, 3 contexts, 11 plaintext records, envelope and recovered payload");

