import {resolve} from 'node:path';
// Throwaway participant. Local wallet shares and ECDH private keys never leave
// this worker; the parent models an opaque, retrying mailbox.
import {parentPort,workerData} from 'node:worker_threads';
import {readFile} from 'node:fs/promises';
import {newTransportKey,pairingFingerprint,PrivateTransport} from '../web/transport.mjs';
const code=await readFile(resolve(process.env.HUFU_MPC_ASSETS ?? 'assets/mpc','hufu_mpc_engine.js'),'utf8');
const {default:init,MpcEngine}=await import('data:text/javascript;base64,'+Buffer.from(code).toString('base64'));
await init({module_or_path:await readFile(resolve(process.env.HUFU_MPC_ASSETS ?? 'assets/mpc','hufu_mpc_engine_bg.wasm'))});
const engine=new MpcEngine(),own=await newTransportKey();let core,aux,share,transport,session,send=0,receive=0,tail=Promise.resolve();
parentPort.on('message',message=>{tail=tail.then(async()=>{const {id,method,args=[]}=message;try{let result;
if(method==='pair'){const [pair,peerPublic]=args;const fingerprint=await pairingFingerprint(pair,workerData.party===0?own.publicKey:peerPublic,workerData.party===1?own.publicKey:peerPublic);transport=await PrivateTransport.open(pair,workerData.party,own,peerPublic,fingerprint);result={fingerprint};}
else if(method==='begin'){const [stage,eid,preimage,hash]=args;session=eid;send=0;receive=0;result=engine.begin(stage,workerData.party,eid,JSON.stringify(stage==='sign'?{share:JSON.parse(share),preimage,hash}:{}));}
else if(method==='step'){const [handle,packet,stage]=args;let incoming='';if(packet)incoming=JSON.stringify(await transport.unseal(session,++receive,packet));result=JSON.parse(engine.step(handle,incoming));
 if(result.status==='send'){const packet=await transport.seal(session,++send,{sender:workerData.party,id:send,type:result.type,body:result.body});result={status:'send',packet};}
 if(result.status==='complete'&&stage!=='sign'){if(stage==='keygen')core=result.value;if(stage==='aux')aux=result.value;result={status:'complete'};}
}
else if(method==='finalize'){share=engine.complete_local_share(JSON.stringify(core),JSON.stringify(aux));core=undefined;aux=undefined;result=JSON.parse(engine.local_key_info(share));}
else throw Error('method');parentPort.postMessage({id,ok:true,result});}catch(_){parentPort.postMessage({id,ok:false,error:'Participant failed: '+method});}});});
parentPort.postMessage({ready:true,publicKey:own.publicKey});
