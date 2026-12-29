import {parentPort,workerData} from 'node:worker_threads';
import {readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {newTransportKey} from '../web/transport.mjs';
import {GroupTransport,groupFingerprint} from '../web/group_transport.mjs';
const root=pathToFileURL(workerData.assets+'/');
const code=await readFile(new URL('hufu_mpc_engine.js',root),'utf8');
const {default:init,MpcEngine}=await import('data:text/javascript;base64,'+Buffer.from(code).toString('base64'));
await init({module_or_path:await readFile(new URL('hufu_mpc_engine_bg.wasm',root))});
const engine=new MpcEngine(),own=await newTransportKey();let group,policy,core,aux,share,session,active,send,receive,tail=Promise.resolve();
parentPort.on('message',m=>{tail=tail.then(async()=>{const {id,method,args=[]}=m;try{let result;
 if(method==='group'){const config=args[0];const fingerprint=await groupFingerprint(config);group=await GroupTransport.open(config,workerData.party,own,fingerprint);policy=config.policy;result={fingerprint,capabilities:JSON.parse(engine.capabilities())};}
 else if(method==='begin'){const [stage,eid,selected,preimage,hash]=args;session=eid;active=selected;send=new Map();receive=new Map();const index=selected.indexOf(workerData.party);if(index<0)throw Error('not selected');const input={policy,...(stage==='sign'?{share:JSON.parse(share),signers:selected,preimage,hash}:{})};result=engine.begin(stage,index,eid,JSON.stringify(input));}
 else if(method==='step'){const [handle,frame,stage]=args;let incoming='';if(frame){const seq=(receive.get(frame.sender)??0)+1;const value=await group.unseal(session,seq,frame);receive.set(frame.sender,seq);const sender=active.indexOf(frame.sender);if(sender<0)throw Error('wrong sender');incoming=JSON.stringify({sender,id:frame.sender*100000+seq,type:value.type,body:value.body});}
 result=JSON.parse(engine.step(handle,incoming));
 if(result.status==='send'){const targets=result.recipient===null?active.filter(p=>p!==workerData.party):[active[result.recipient]];if(targets.some(p=>p===undefined||p===workerData.party))throw Error('invalid native recipient');const frames=[];for(const to of targets){const seq=(send.get(to)??0)+1;send.set(to,seq);frames.push(await group.seal(to,session,seq,{type:result.type,body:result.body}));}result={status:'send',frames};}
 if(result.status==='complete'&&stage!=='sign'){if(stage==='keygen')core=result.value;if(stage==='aux')aux=result.value;result={status:'complete'};}
 }
 else if(method==='finish'){share=engine.complete_local_share(JSON.stringify(core),JSON.stringify(aux));core=aux=undefined;result=JSON.parse(engine.local_key_info(share));}
 else if(method==='rejectShortSelection'){let rejected=false;try{engine.begin('sign',0,args[0],JSON.stringify({policy,share:JSON.parse(share),signers:[workerData.party],preimage:'01',hash:'sha256'}));}catch(_){rejected=true;}result=rejected;}
 else throw Error('method');parentPort.postMessage({id,ok:true,result});
 }catch(_){parentPort.postMessage({id,ok:false,error:'Threshold participant failed: '+method});}});});
parentPort.postMessage({ready:true,publicKey:own.publicKey});
