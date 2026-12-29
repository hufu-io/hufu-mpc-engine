import {GroupTransport,groupFingerprint} from './group_transport.mjs';
import {newTransportKey,pairingFingerprint,PrivateTransport} from './transport.mjs';
import init, { MpcEngine } from './hufu_mpc_engine.js';
const ready=init().then(()=>new MpcEngine());
let tail=Promise.resolve(),transport,group;
self.onmessage=({data})=>{
  tail=tail.then(async()=>{
    const {id,method,args=[]}=data;
    try {
      if(method==='transport_new'){self.postMessage({id,ok:true,result:await newTransportKey()});return;}
      if(method==='transport_fingerprint'){self.postMessage({id,ok:true,result:await pairingFingerprint(...args)});return;}
      if(method==='transport_open'){transport?.close();transport=await PrivateTransport.open(...args);self.postMessage({id,ok:true,result:true});return;}
      if(method==='transport_seal'||method==='transport_unseal'){if(!transport)throw Error('pair unavailable');const result=await transport[method==='transport_seal'?'seal':'unseal'](...args);self.postMessage({id,ok:true,result});return;}
      if(method==='group_fingerprint'){self.postMessage({id,ok:true,result:await groupFingerprint(...args)});return;}
      if(method==='group_open'){group?.close();group=await GroupTransport.open(...args);self.postMessage({id,ok:true,result:true});return;}
      if(method==='group_seal'||method==='group_unseal'){if(!group)throw Error('group unavailable');const result=await group[method==='group_seal'?'seal':'unseal'](...args);self.postMessage({id,ok:true,result});return;}
      const engine=await ready;
      if(!['capabilities','begin','step','complete_local_share','local_key_info','abort','close'].includes(method))throw Error('unsupported');
      if(method==='close'){group?.close();group=undefined;transport?.close();transport=undefined;}
      const result=method==='capabilities'?JSON.parse(engine.capabilities()):engine[method](...args);
      self.postMessage({id,ok:true,result});
    } catch (_) {self.postMessage({id,ok:false,code:'MPC_ENGINE_FAILED'});}
  });
};
