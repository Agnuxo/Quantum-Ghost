// QGF4 host-context oracle. Node.js standard library only. MIT.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { deepStrictEqual, notDeepStrictEqual } from "node:assert";
const H = (...xs) => xs.reduce((ctx,x) => ctx.update(x),createHash("sha256")).digest();
const range = n => Buffer.from(Array.from({ length:n }, (_,i) => i%251));
const u32 = n => {const a=Buffer.alloc(4);a.writeUInt32BE(n);return a;};
const u64 = n => {const a=Buffer.alloc(8);a.writeBigUInt64BE(BigInt(n));return a;};
const show = x => x.toString("hex");
function generate({pair="1223", audience=range(64).subarray(32), expiry=2100000000, version="QG22", previous=Buffer.alloc(32)}={}) {
    const data=range(4117), digest=createHash("sha384").update(data).digest();
    const file=H("QGF4/file",version,range(32),audience,digest,u64(data.length),u64(expiry),Buffer.of(2),pair);
    const sid=H("QGF4/stream",file,range(96).subarray(64));
    const pages=[];
    for (let i=0;i<2;i++){
        const nonce=H("QG22/chunk",sid,u32(2),u32(i),previous);
        const token=H("QGF4/page",file,u32(i),nonce);
        const content=H(data.subarray(i*4092,(i+1)*4092));
        const page=H("QG22/request",token,audience,content,pair);
        const binding=H("QGF4/strict",H("QG22/stream",nonce),page,Buffer.alloc(32,0xa0+i));
        previous=H("QG22/chain",nonce,Buffer.alloc(32,0xb0+i));
        pages.push({nonce:show(nonce),token:show(token),content:show(content),page:show(page),binding:show(binding),after:show(previous)});
    }
    return {file:show(file),stream_id:show(sid),pages,final:show(previous)};
}
const expected=JSON.parse(readFileSync(new URL("./context.json", import.meta.url)));
deepStrictEqual(generate(),expected);
for (const input of [{pair:"1213"},{audience:Buffer.alloc(32)},{expiry:2099999999},{version:"QGF2"},{previous:Buffer.alloc(32,1)}]) {
    notDeepStrictEqual(generate(input).pages[1].binding, expected.pages[1].binding);
}
console.log("PASS Node QGF4 context and five changes");
