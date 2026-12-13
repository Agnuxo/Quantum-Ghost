// Francisco Angulo de Lafuente (Agnuxo), 2026. MIT.
// QGL1 research profile. Local policy calls must never be driven by network messages.
import {Identity, Session} from '../base/dist/qgp.mjs';
export {Identity};
const wc=globalThis.crypto, api=wc.subtle;
const text=s=>new TextEncoder().encode(s);
const M=text("QGL1"), PAIRS=["AB","AW","BW"], ROLES=["A","B","W"];
export const ROUTE=Object.freeze(["","AB","AW","BW","WA","WB","AW","AB","BW","WA","WB","BA"]);
const GATE={A:6,B:8,W:9};
export class Rejected extends Error {constructor(){super('Transaction rejected');}}
function need(t){if(!t) throw new Rejected();}
function bytes(b,lo,hi=lo){
  need(b instanceof Uint8Array && b.length>=lo && b.length<=hi);
  return new Uint8Array(b);
}
const random=n=>wc.getRandomValues(new Uint8Array(n));
const wipe=b=>{if(b instanceof Uint8Array)b.fill(0);};
const same=(a,b)=>a.length===b.length && a.every((v,i)=>v===b[i]);
const hash=async b=>new Uint8Array(await api.digest("SHA-256",b));
function join(...parts){
  const out=new Uint8Array(parts.reduce((v,p)=>v+p.length,0));
  let n=0;
  for(const p of parts){out.set(p,n);n+=p.length;}
  return out;
}
function combine(...parts){
  const value=new Uint8Array(32);
  for(const b of parts){
    need(b instanceof Uint8Array && b.length===32);
    for(let i=0;i<32;i++)value[i]^=b[i];
  }
  return value;
}
async function aes(op,key,header,input){
  try{
    const k=await api.importKey("raw",key,"AES-GCM",false,[op]);
    const options={name:"AES-GCM",iv:header.slice(68,80),additionalData:header,tagLength:128};
    return new Uint8Array(await api[op](options,k,input));
  }finally{wipe(key);}
}
const init=Symbol();
export class Endpoint {
  #role;#clock;#last;#deadline;#todo;#peers=new Map();#phase="pending";#approved=false;
  #busy=false;#tx;#roster;#prefix;#u;#v;#w;#env;#h;#q;#plain;
  constructor(token){need(token===init);}
  static async create(role,identity,pins,tx,payload=null,{ttl=60,clock=()=>performance.now()/1000}={}){
    const t=new Endpoint(init);
    try{
      need(ROLES.includes(role) && identity instanceof Identity && Object.keys(pins).length===3);
      need(Number.isFinite(ttl) && ttl>0 && ttl<=300);
      t.#clock=clock;t.#last=clock();t.#deadline=t.#last+ttl;
      const keys=Object.fromEntries(ROLES.map(r=>[r,bytes(pins[r],1952)]));
      need(same(keys[role],identity.publicKey) && PAIRS.every(([a,b])=>!same(keys[a],keys[b])));
      t.#role=role;t.#tx=bytes(tx,32);
      const body=role==="A"?bytes(payload,1,16000):null;
      need(role==="A" || payload===null);
      t.#todo=ROUTE.map((pair,i)=>pair.includes(role)?i:0).filter(Boolean);
      t.#roster=await hash(join(M,text("/pins"),keys.A,keys.B,keys.W));
      t.#prefix=join(M,t.#tx,t.#roster);
      for(const pair of PAIRS){
        if(!pair.includes(role))continue;
        const peer=pair.replace(role,"");
        const context=join(M,text(pair),t.#roster,t.#tx);
        t.#peers.set(peer,new Session(pair[0]===role?"I":"R",identity,keys[peer],context));
      }
      if(body){
        const key=random(32);
        t.#u=random(32);t.#v=random(32);t.#w=combine(key,t.#u,t.#v);
        const length=new Uint8Array(4);new DataView(length.buffer).setUint32(0,body.length);
        const head=join(t.#prefix,random(12),length);
        try{t.#env=join(head,await aes("encrypt",key,head,body));}
        finally{wipe(body);wipe(key);}
        t.#h=await hash(t.#env);
      }
      t.#time();
      return t;
    }catch{t.#forget("failed");throw new Rejected();}
  }
  get state(){return this.#phase;}
  #time(){
    const now=this.#clock();
    need(Number.isFinite(now)&&now>=this.#last&&now<this.#deadline);
    this.#last=now;
  }
  #forget(phase){
    for(const b of [this.#u,this.#v,this.#w,this.#q,this.#env,this.#plain])wipe(b);
    this.#u=this.#v=this.#w=this.#q=this.#h=this.#env=this.#plain=undefined;
    for(const p of this.#peers.values())p.abort();
    this.#peers.clear();this.#phase=phase;
  }
  abort(){
    need(!this.#busy);
    if(!["done","failed"].includes(this.#phase))this.#forget("failed");
  }
  async #run(fn){
    need(!this.#busy);
    this.#busy=true;
    try{
      need(!["done","failed"].includes(this.#phase));this.#time();
      const ret=await fn();this.#time();return ret;
    }catch{this.#forget("failed");throw new Rejected();}
    finally{this.#busy=false;}
  }
  handshake(peer,action,data=null){
    return this.#run(async()=>{
      need(this.#phase==="pending" && ["start","reply","confirm","finish","accept"].includes(action));
      const p=this.#peers.get(peer);
      if(action==="start"){need(data===null);return p.start();}
      return p[action](bytes(data,1,4626));
    });
  }
  #ticket(){
    need(this.#phase==="active" && !this.#approved && this.#todo[0]===GATE[this.#role]);
    return join(M,text("/approve"+this.#role),this.#roster,this.#tx,this.#h,this.#q);
  }
  review(){return this.#run(()=>this.#ticket());}
  approve(ticket){
    return this.#run(()=>{
      need(ticket instanceof Uint8Array && same(ticket,this.#ticket()));this.#approved=true;
    });
  }
  #begin(i,isSend){
    if(this.#phase==="pending"){
      for(const p of this.#peers.values())need(p.state==="open");
      this.#phase="active";
    }
    need(Number.isInteger(i) && this.#phase==="active" && this.#todo[0]===i);
    need(ROUTE[i][isSend?0:1]===this.#role);
    if(i>=GATE[this.#role])need(this.#approved);
    return this.#peers.get(ROUTE[i][isSend?1:0]);
  }
  async #next(){
    this.#todo.shift();
    if(!this.#todo.length){
      for(const channel of this.#peers.values())need(await channel.eof());
      if(this.#role==="B")this.#phase="ready";
      else this.#forget("done");
    }
  }
  send(i){
    return this.#run(async()=>{
      const p=this.#begin(i,true);
      const parts=[M,Uint8Array.of(i),this.#h];
      if(i>=4)parts.push(this.#q);
      if(i===1)parts.push(this.#v,this.#env);
      if(i===2||i===10)parts.push(this.#w);
      if(i===7)parts.push(this.#u);
      const data=join(...parts);
      if(i===1){wipe(this.#v);this.#v=this.#env=undefined;}
      if(i===2||i===10){wipe(this.#w);this.#w=undefined;}
      if(i===7){wipe(this.#u);this.#u=undefined;}
      try{
        const frame=await p.seal(data,i>=6);
        await this.#next();return frame;
      }finally{wipe(data);}
    });
  }
  receive(i,frame){
    return this.#run(async()=>{
      const p=this.#begin(i,false);
      const {data,final}=await p.open(bytes(frame,78,16462));
      try{
        need(final===(i>=6)&&data.length>=37&&same(data.subarray(0,5),join(M,Uint8Array.of(i))));
        const h=data.slice(5,37);
        if(i===1||i===2)this.#h=h;
        need(same(this.#h,h));
        let body=data.subarray(37);
        if(i>=4){
          if(i===4||i===5)this.#q=bytes(body,32);
          need(same(body.subarray(0,32),this.#q));body=body.subarray(32);
        }
        if(i===1){
          this.#v=bytes(body.subarray(0,32),32);
          const env=bytes(body.subarray(32),101,16100);
          need(same(env.subarray(0,68),this.#prefix));
          need(new DataView(env.buffer).getUint32(80)===env.length-100 && same(await hash(env),h));
          this.#env=env;
        }else if(i===2)this.#w=bytes(body,32);
        else if(i===7)this.#u=bytes(body,32);
        else if(i===10){
          const k=combine(this.#u,this.#v,body);
          wipe(this.#u);wipe(this.#v);this.#u=this.#v=undefined;
          this.#plain=await aes("decrypt",k,this.#env.slice(0,84),this.#env.subarray(84));
          this.#env=undefined;
        }else need(body.length===0);
        if(i===3)this.#q=random(32);
        await this.#next();
      }finally{wipe(data);}
    });
  }
  take(){
    return this.#run(()=>{
      need(this.#role==="B"&&this.#phase==="ready"&&this.#plain);
      const out=this.#plain.slice();this.#forget("done");return out;
    });
  }
}

