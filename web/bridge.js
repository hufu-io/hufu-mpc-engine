(() => {
  const worker=new Worker('./engine.worker.mjs',{type:'module'});
  const pending=new Map();let next=0;
  worker.onmessage=({data})=>{const item=pending.get(data.id);if(!item)return;pending.delete(data.id);clearTimeout(item.timeout);data.ok?item.resolve(data.result):item.reject(Error(data.code||'MPC_ENGINE_FAILED'));};
  worker.onerror=()=>{for(const p of pending.values()){clearTimeout(p.timeout);p.reject(Error('MPC_ENGINE_INTERRUPTED'));}pending.clear();};
  window.HuFuMpc=Object.freeze({
    call(method,args=[]){return new Promise((resolve,reject)=>{const id=++next;const timeout=setTimeout(()=>{pending.delete(id);reject(Error('MPC_ENGINE_TIMEOUT'));},900000);pending.set(id,{resolve,reject,timeout});worker.postMessage({id,method,args});});},
    close(){worker.terminate();for(const p of pending.values()){clearTimeout(p.timeout);p.reject(Error('MPC_ENGINE_CLOSED'));}pending.clear();}
  });
})();
