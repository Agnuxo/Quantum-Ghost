// Trusted local driver for synthetic fixtures only. Never expose driver commands to a peer.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import * as LIVE from '../js/live.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
const roles=['A','B','W'];
const digest=b=>createHash("sha256").update(b).digest("hex");
const flip=h=>h.slice(0,-2)+(parseInt(h.slice(-2),16)^1).toString(16).padStart(2,'0');
const out=process.env.QGL_OUT;
if(out)mkdirSync(out,{recursive:false});

function local(api){
  let identity,ep;
  const bytes=h=>Uint8Array.from((h||'').match(/../g)||[],s=>parseInt(s,16));
  const encode=data=>Array.from(data,x=>x.toString(16).padStart(2,'0')).join('');
  const hash=async b=>encode(new Uint8Array(await crypto.subtle.digest('SHA-256',b)));
  return async q=>{
    try{
      const data=q.hex?bytes(q.hex):null;
      switch(q.op){
      case "identity":
        ep?.abort();identity?.destroy();identity=api.Identity.generate();ep=undefined;
        return {pub:encode(identity.publicKey)};
      case "init":
        ep=await api.Endpoint.create(q.role,identity,
             Object.fromEntries(Object.entries(q.pins).map(([k,v])=>[k,bytes(v)])),bytes(q.id),data);
        break;
      case "handshake":{
        const frame=await ep.handshake(q.peer,q.action,data);
        return frame?{hex:encode(frame)}:{};
      }
      case "policy":{
        const ticket=await ep.review();
        if(q.alter)ticket[0]^=1;
        await ep.approve(ticket);return {approval:await hash(ticket)};
      }
      case "send":return {hex:encode(await ep.send(q.step))};
      case "receive":await ep.receive(q.step,data);break;
      case "take":{
        const clear=await ep.take();
        return {length:clear.length,sha256:await hash(clear),state:ep.state};
      }
      case "status":return {state:ep.state};
      default:throw Error("Unexpected local command");
      }
      return {};
    }catch(error){
      if(error instanceof api.Rejected)return {rejected:true,state:ep?.state||'failed'};
      throw error;
    }
  };
}
function python(){
  const cmd=process.env.QGL_PYTHON||"python";
  const args=process.env.QGL_ARGS?JSON.parse(process.env.QGL_ARGS):["-B",resolve(root,"tests/peer.py")];
  const proc=spawn(cmd,args,{cwd:root,windowsHide:true,stdio:['pipe','pipe','inherit']});
  const lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
  return {async request(row){
    proc.stdin.write(JSON.stringify(row)+'\n');
    const line=await lines.next();
    if(line.done)throw Error('Python fixture exited');
    return JSON.parse(line.value);
  },stop(){proc.stdin.end();}};
}
async function host(engine){
  if(engine==="node")return {version:process.version, make:()=>local(LIVE),stop(){}};
  const pw=createRequire(import.meta.url)(process.env.QGL_PLAYWRIGHT||'../base/node_modules/playwright');
  const options={headless:true};
  if(engine==="chromium"){
    options.args=['--disable-gpu','--disable-background-networking'];
    if(process.env.QGL_CHROMIUM)options.executablePath=process.env.QGL_CHROMIUM;
  }
  if(engine==='firefox')options.firefoxUserPrefs={'layers.acceleration.disabled':true};
  const browser=await pw[engine].launch(options);
  try{
    const page=await browser.newPage();
    await page.route('**/*',route=>{
      const path=route.request().url();
      if(path==='https://qgl.invalid/')return route.fulfill({contentType:"text/html",body:"<!doctype html><title>Local test</title>"});
      for(const file of ["js/live.mjs","base/dist/qgp.mjs"]){
        if(path==='https://qgl.invalid/'+file)return route.fulfill({contentType:'text/javascript',body:readFileSync(resolve(root,file))});
      }
      return route.abort();
    });
    await page.goto("https://qgl.invalid/");
    await page.evaluate(async()=>{globalThis.research=await import('/js/live.mjs');globalThis.actors={};});
    await page.addScriptTag({content:'globalThis.buildActor='+local.toString()});
    return {version:browser.version(),make:key=>q=>page.evaluate(async([k,q])=>{
      globalThis.actors[k]??=globalThis.buildActor(globalThis.research);
      return globalThis.actors[k](q);
    },[key,q]),stop:()=>browser.close()};
  }catch(e){await browser.close();throw e;}
}
async function transaction(call,size,mode,seen){
  const payload=Uint8Array.from({length:size},(_,i)=>(i*31+size)%256);
  const id=randomBytes(32).toString("hex");
  const pins={};
  let hostInfo;
  for(const name of roles){
    const {pub,...rest}=await call[name]({op:"identity"});
    pins[name]=pub;
    if(rest.python)hostInfo=rest;
  }
  assert.equal(new Set(Object.values(pins)).size,3);
  for(const role of roles){
    const input=role==="A"?{hex:Buffer.from(payload).toString("hex")}:{};
    assert.deepEqual(await call[role]({op:"init",role,pins,id,...input}),{});
  }
  let wireBytes=0, step=0;
  let lastCompleted=0;
  const events=[];
  call=Object.fromEntries(roles.map(r=>{
    const invoke=call[r];
    return [r,async args=>{
      const result=await invoke(args);
      if(step>0)events.push({at:step,op:args.op,role:r,ok:!result.rejected});
      if(args.op==="receive" && !result.rejected)lastCompleted=args.step;
      return result;
    }];
  }));
  const tickets=[];
  for(const [a,b] of ["AB","AW","BW"]){
    let hex;
    for(const [j,action] of ["start","reply","confirm","finish","accept"].entries()){
      const [side,peer]=j%2?[b,a]:[a,b];
      const result=await call[side]({op:"handshake",peer,action,...(hex?{hex}:{})});
      assert.ok(!result.rejected);
      hex=result.hex;
      if(j<4){
        assert.equal(hex.length/2,[4626,4482,101,101][j]);
        wireBytes+=hex.length/2;
      }else assert.equal(hex,undefined);
    }
  }
  const rejected=async (reply,role)=>{
    assert.equal(reply.rejected,true);
    assert.equal(reply.state,'failed');
    assert.equal((await call[role]({op:'take'})).rejected,true);
    const expected={denyA:[6,"send","A",5],denyB:[8,"send","B",7],denyW:[9,"send","W",8],
      staleW:[9,"policy","W",8],tamper:[10,"receive","B",9],replay:[5,"receive","B",5]}[mode];
    const fail=events.find(o=>!o.ok);
    const observed=[fail.at,fail.op,fail.role,lastCompleted];
    assert.deepEqual(expected,observed);
    return {mode,blocked:true,role,expected,observed,events};
  };
  for(let i=1;i<=11;i++){
    step=i;
    const [a,b]=LIVE.ROUTE[i];
    if([6,8,9].includes(i)){
      if(mode==='deny'+a)return rejected(await call[a]({op:'send',step:i}),a);
      const response=await call[a]({op:'policy',alter:mode==='stale'+a});
      if(mode==='stale'+a)return rejected(response,a);
      assert.match(response.approval,/^[a-f0-9]{64}$/);
      assert.ok(!seen.has(response.approval));seen.add(response.approval);tickets.push(response.approval);
    }
    const sent=await call[a]({op:'send',step:i});
    assert.ok(sent.hex);
    const hex=mode==='tamper'&&i===10?flip(sent.hex):sent.hex;
    wireBytes+=hex.length/2;
    const received=await call[b]({op:'receive',step:i,hex});
    if(mode==='tamper'&&i===10)return rejected(received,b);
    assert.deepEqual(received,{});
    if(mode==='replay'&&i===5)return rejected(await call[b]({op:'receive',step:i,hex}),b);
  }
  assert.equal(mode,"clean");
  for(const role of roles)
    assert.equal((await call[role]({op:"status"})).state,role==="B"?"ready":"done");
  const recovery=await call.B({op:"take"});
  assert.deepEqual(recovery,{length:size,sha256:digest(payload),state:"done"});
  assert.equal((await call.B({op:"take"})).rejected,true);
  return {mode,size,wireBytes,hostInfo,recovery,tickets,events};
}
const engines=(process.env.QGL_ENGINES||"node").split(',');
const modes=(process.env.QGL_NEGATIVE||"denyA,denyB,denyW,staleW,tamper,replay").split(',').filter(Boolean);
const manifest={};
for(const name of engines){
  const js=await host(name);
  const workers=Array.from({length:2},python);
  const seen=new Set();
  try{
    for(const jsRole of (process.env.QGL_ROLES||"A,B,W,ALL").split(',')){
      const call={};let k=0;
      for(const r of roles)call[r]=(jsRole===r||jsRole==="ALL")?js.make(r):workers[k++].request;
      const runs=[];
      for(const n of [1,1063,16000])runs.push(await transaction(call,n,'clean',seen));
      for(const mode of modes)runs.push(await transaction(call,17,mode,seen));
      const row={engine:name,version:js.version,jsRole,runs};
      const file=name+"-"+jsRole+".json";
      const data=JSON.stringify(row,null,2)+"\n";
      if(out)writeFileSync(resolve(out,file),data,{flag:'wx'});
      manifest[file]=digest(data);
      console.log(name,js.version,jsRole,"PASS",runs.length,"transactions");
    }
  }finally{workers.forEach(w=>w.stop());await js.stop();}
}
if(out)writeFileSync(resolve(out,"index.json"),JSON.stringify(manifest,null,2)+"\n",{flag:'wx'});

