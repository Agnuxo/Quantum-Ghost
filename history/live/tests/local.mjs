// Trusted negative controls for the JavaScript profile, using fresh synthetic keys.
import test from 'node:test';
import assert from 'node:assert/strict';
import {Identity, Endpoint, ROUTE, Rejected} from '../js/live.mjs';
const bytes=n=>crypto.getRandomValues(new Uint8Array(n));
async function build(stop,clock=()=>1){
  const id={A:Identity.generate(),B:Identity.generate(),W:Identity.generate()};
  const pins=Object.fromEntries(Object.entries(id).map(([k,v])=>[k,v.publicKey]));
  const tx=bytes(32),body=bytes(196);
  const nodes={};
  for(const name of "ABW"){
    nodes[name]=await Endpoint.create(name,id[name],pins,tx,name==="A"?body:null,{clock});
  }
  for(const [a,b] of ["AB","AW","BW"]){
    let frame=null;
    for(const [i,t] of ["start","reply","confirm","finish","accept"].entries()){
      const [r,p]=i%2?[b,a]:[a,b];
      frame=await nodes[r].handshake(p,t,frame);
    }
  }
  for(let i=1;i<stop;i++){
    const [a,b]=ROUTE[i];
    if([6,8,9].includes(i))await nodes[a].approve(await nodes[a].review());
    await nodes[b].receive(i,await nodes[a].send(i));
  }
  return {...nodes,body};
}
test('duplicate calls cannot deliver a second grant',async()=>{
  const {W,B,A,body}=await build(10);
  const pending=W.send(10);
  await assert.rejects(W.send(10),Rejected);
  await B.receive(10,await pending);
  await A.receive(11,await B.send(11));
  assert.deepEqual(await B.take(),body);
  await assert.rejects(B.take(),Rejected);
});
test('grant blocked when time reaches deadline',async()=>{
  let t=10;
  const {W}=await build(10,()=>t);t=70;
  await assert.rejects(W.send(10),Rejected);
  assert.equal(W.state,'failed');
});
test('changed local time and early release reject',async()=>{
  let t=5;
  const {B,A}=await build(6,()=>t);
  await assert.rejects(B.take(),Rejected);t=4;
  await assert.rejects(A.review(),Rejected);
});
test('stale approvals fail for all roles',async()=>{
  for(const [name,n] of [["A",6],["B",8],["W",9]]){
    const group=await build(n), p=group[name], v=await p.review();
    v[v.length-1]^=1;
    await assert.rejects(p.approve(v),Rejected);
  }
});
test('denial destroys the pending grant',async()=>{
  const {W}=await build(9);
  W.abort();
  await assert.rejects(W.send(9),Rejected);
});
test('mutating a received buffer after the call cannot alter an in-flight packet',async()=>{
  const {A,B}=await build(1);
  const frame=await A.send(1),task=B.receive(1,frame);
  frame.fill(0);
  await task;
  assert.equal(B.state,'active');
});
test('incoming grant with the wrong tag terminates delivery',async()=>{
  const {B,W}=await build(10);
  const frame=await W.send(10);frame[frame.length-1]^=1;
  await assert.rejects(B.receive(10,frame),Rejected);
  await assert.rejects(B.take(),Rejected);
});

