// QGO1 record encoding and authenticated recovery. MIT. Francisco Angulo de Lafuente.
import {hkdfSync,createHash, createCipheriv, createDecipheriv, randomBytes} from "node:crypto";
import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
const S=Buffer.from("QGO1/ML-KEM-768+HQC-192-pqcrypto1+X25519/ML-DSA-65+SLH-DSA-SHA2-192f/HKDF-SHA384/AES256GCM");
const cat=(...xs)=>Buffer.concat(xs.map(x=>Buffer.from(x)));
const h=(...xs)=>createHash("sha384").update(cat(...xs)).digest();
function need(t){if(!t) throw new Error("Object refused");}
function word(n){const x=Buffer.alloc(4); x.writeUInt32BE(n);return x;}
function key(master,header,i){
  const k=Buffer.from(hkdfSync("sha384",master,h(S,"/payload",header),cat(S,"/chunk/",word(i)),32));
  return k;
}
function crypt(direction,k,head,i,body){
  const nonce=Buffer.alloc(12), aad=cat(head,word(i));
  if(direction==="seal"){
    const c=createCipheriv("aes-256-gcm",k,nonce);
    c.setAAD(aad);
    return cat(c.update(body),c.final(),c.getAuthTag());
  }
  const d=createDecipheriv("aes-256-gcm",k,nonce);
  d.setAAD(aad);
  d.setAuthTag(body.subarray(-16));
  return cat(d.update(body.subarray(0,-16)),d.final());
}
export function seal(data,randomness=randomBytes){
  const n=Math.ceil(data.length/4092);
  need(n>0&&n<2**32);
  const master=randomness(32),head=cat("QGO1",randomness(32),word(n));
  need(head.length===40&&master.length===32);
  const pieces=[head];
  for(let i=0;i<n;i++){
    const block=data.subarray(i*4092,(i+1)*4092);
    const padded=cat(word(block.length),block,Buffer.alloc(4092-block.length));
    pieces.push(crypt("seal",key(master,head,i),head,i,padded));
  }
  const wire=Buffer.concat(pieces);
  return [cat(master,head,h(S,"/ciphertext",wire)),wire];
}
export function recover(capsule,wire){
  need(capsule.length===120 && wire.length>=40);
  const head=wire.subarray(0,40),n=head.readUInt32BE(36);
  need(head.subarray(0,4).equals(Buffer.from("QGO1"))&&n>0&&wire.length===40+n*4112);
  need(capsule.subarray(32).equals(cat(head,h(S,"/ciphertext",wire))));
  const chunks=[];
  for(let i=0;i<n;i++){
    const frame=wire.subarray(40+4112*i,40+4112*(i+1));
    const b=crypt("open",key(capsule.subarray(0,32),head,i),head,i,frame);
    const m=b.readUInt32BE(0);
    need(m>0 && m<=4092 && (i===n-1||m===4092) && b.subarray(m+4).every(x=>x===0));
    chunks.push(b.subarray(4,m+4));
  }
  return Buffer.concat(chunks);
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  const [cmd,...args]=JSON.parse(readFileSync(0,'utf8'));
  const [a,b]=args.map(x=>Buffer.from(x,'hex'));
  if(cmd==='open')process.stdout.write(h(recover(a,b)).toString("hex"));
  else{
    need(cmd==='seal'||cmd==='vector');
    const [cap,wire]=seal(a,cmd==='vector'?(()=>{let offset=0;return ()=>b.subarray(offset,offset+=32);})():randomBytes);
    process.stdout.write(JSON.stringify([cap.toString('hex'),wire.toString('hex')]));
  }
}
