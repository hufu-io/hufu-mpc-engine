import {Worker,isMainThread,parentPort,workerData} from 'node:worker_threads';
import {readFile} from 'node:fs/promises';
import {pathToFileURL,fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
import path from 'node:path';
if(!isMainThread){
 const ordinaryFetch=globalThis.fetch;
 globalThis.fetch=async(input,init)=>{
  const url=input instanceof URL?input:typeof input==='string'?new URL(input):null;
  if(url?.protocol==='file:')return new Response(await readFile(url),{headers:{'Content-Type':'application/wasm'}});
  return ordinaryFetch(input,init);
 };
 globalThis.self={postMessage:msg=>parentPort.postMessage(msg)};
 await import(pathToFileURL(path.join(workerData.root,'engine.worker.mjs')));
 parentPort.on('message',data=>self.onmessage({data}));parentPort.postMessage({ready:true});
}else{
 const root=path.resolve(process.env.HUFU_MPC_ASSETS ?? 'assets/mpc');
 const worker=new Worker(fileURLToPath(import.meta.url),{workerData:{root}});
 const pending=new Map();let sequence=0;
 const ready=new Promise((resolve,reject)=>{worker.on('error',reject);worker.on('message',msg=>{if(msg.ready){resolve();return;}const p=pending.get(msg.id);pending.delete(msg.id);msg.ok?p?.resolve(msg.result):p?.reject(Error(msg.code));});});
 const call=(method,args=[])=>new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});worker.postMessage({id,method,args});});
 try{
  await ready;const cap=await call('capabilities');assert.equal(typeof cap,'object');assert.equal(cap.genericThreshold,true);assert.equal(cap.maxParticipants,16);
  const golden=JSON.parse(await readFile(new URL('./fixtures/group-v2.json', import.meta.url),'utf8'));assert.equal(await call('group_fingerprint',[golden.config]),golden.fingerprint);
  const keys=await Promise.all([call('transport_new'),call('transport_new'),call('transport_new')]);
  const config={version:2,id:'a'.repeat(64),chain:'eip155:11155111',epoch:1,policy:{version:2,threshold:2,participants:3},members:keys.map((key,index)=>({index,publicKey:key.publicKey}))};
  const hash=await call('group_fingerprint',[config]);assert.match(hash,/^[a-f0-9]{64}$/);
  await call('group_open',[config,2,keys[2],hash]);
  const packet=await call('group_seal',[0,'b'.repeat(64),1,{type:'test',body:'private'}]);assert.equal(packet.sender,2);assert.equal(packet.recipient,0);
  await assert.rejects(call('unapproved_operation'));console.log('PASS real packaged worker capability object and group API dispatch');
 }finally{await worker.terminate();}
}
