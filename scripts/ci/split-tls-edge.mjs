// Separate event loop for the disposable TLS edge. No HTTP data over the control channel.
import assert from "node:assert/strict";
import {Worker} from "node:worker_threads";
export async function startSplitEdge(options){
  const worker=new Worker(new URL("./split-tls-edge-worker.mjs",import.meta.url),{
    workerData:options,execArgv:[]
  });
  let pending,seq=0,closed=false;
  function unavailable(){
    if(!pending)return;
    const {reject,timer}=pending;pending=undefined;clearTimeout(timer);
    reject(new Error("Split TLS edge unavailable"));
  }
  worker.on("error",unavailable);
  worker.on("exit",()=>{closed=true;unavailable();});
  worker.on("message",message=>{
    if(!pending||message?.id!==pending.id)return;
    const {resolve,reject,timer}=pending;pending=undefined;clearTimeout(timer);
    if(message.ok===true)resolve(message.result);
    else reject(new Error("Split TLS edge command failed"));
  });
  function call(action,args={}){
    assert.ok(!pending&&!closed,"Split TLS edge command unavailable");
    return new Promise((resolve,reject)=>{
      const id=++seq;
      const timer=setTimeout(unavailable,10000);
      pending={id,resolve,reject,timer};
      worker.postMessage({id,action,args});
    });
  }
  let port;
  try{
    ({port}=await call("start"));
    assert.ok(Number.isInteger(port)&&port>0&&port<=65535);
  }catch(error){await worker.terminate();throw error;}
  return {port,setPort:oppPort=>call("setPort",{oppPort}),
    begin:requests=>call("begin",{requests}),finish:requests=>call("finish",{requests}),
    async close(){
      if(closed)return;
      try{await call("close");}finally{await worker.terminate();}
    }};
}
