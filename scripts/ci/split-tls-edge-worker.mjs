import assert from "node:assert/strict";
import fs from "node:fs";
import {parentPort,workerData} from "node:worker_threads";
import {createTlsEdge} from "./e2e-tls-edge.mjs";
import {createConnectionAccounting} from "./mixed-read-connections.mjs";
import {createEdgePhaseMetrics} from "./edge-phase-metrics.mjs";
import {pinCurrentThread,assertThreadAffinity} from "./benchmark-cpu-partition.mjs";
import {fixtureSnapshot,fixtureDelta} from "./fixture-cpu-accounting.mjs";
let server,oppPort,collector,before,expected,busy=false;
const connections=createConnectionAccounting();
const validPort=p=>Number.isInteger(p)&&p>0&&p<=65535;
parentPort.on("message",async ({id,action,args})=>{
  try{
    assert.ok(!busy);busy=true;
    let result;
    switch(action){
      case "start":{
        const {tlsKey,tlsCertificate,frontPort,oppPort:target,edgeCpus}=workerData;
        if(edgeCpus)pinCurrentThread(edgeCpus);
        assert.ok(!server&&validPort(target)&&(frontPort===0||validPort(frontPort)));
        assert.equal(typeof process.threadCpuUsage,"function");
        oppPort=target;
        server=createTlsEdge({privateTlsKey:fs.readFileSync(tlsKey),certificate:fs.readFileSync(tlsCertificate),
          getPort:()=>oppPort,getCollector:()=>collector,connections,persistentClient:workerData.persistentClient===true});
        await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(frontPort,"127.0.0.1",resolve);});
        result={port:server.address().port};break;
      }
      case "setPort":
        assert.ok(server&&!before&&validPort(args.oppPort));oppPort=args.oppPort;break;
      case "begin":
        assert.ok(server&&!before&&Number.isSafeInteger(args.requests)&&args.requests>0&&args.requests<=10000);
        if(workerData.edgeCpus)assertThreadAffinity(workerData.edgeCpus);
        expected=args.requests;collector=createEdgePhaseMetrics(expected);connections.begin();before=fixtureSnapshot(true);break;
      case "finish":
        assert.ok(before&&args.requests===expected);
        if(workerData.edgeCpus)assertThreadAffinity(workerData.edgeCpus);
        result={cpu:fixtureDelta(before,fixtureSnapshot(true),expected),connectionMetrics:connections.finish(expected),
          edgePhaseMetrics:collector.report()};
        assert.ok(result.edgePhaseMetrics,"Incomplete TLS edge measurement");
        before=undefined;collector=undefined;expected=undefined;break;
      case "close":
        assert.ok(server);server.closeAllConnections();await new Promise(resolve=>server.close(resolve));break;
      default:throw new Error("Unsupported edge command");
    }
    busy=false;parentPort.postMessage({id,ok:true,result});
  }catch{busy=false;parentPort.postMessage({id,ok:false});}
});
