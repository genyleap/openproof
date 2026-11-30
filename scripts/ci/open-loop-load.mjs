// Fixed arrival deadlines; response completion never advances the arrival clock.
// The finite workload bounds the pending queue; the in-flight cap bounds sockets.
// Delayed dispatch contributes to scheduled latency, not just service latency.
import assert from "node:assert/strict";
import {performance} from "node:perf_hooks";
import {setTimeout as sleep} from "node:timers/promises";
export const offeredRates=Object.freeze([300,600,900]);
export const directSaturationRates=Object.freeze([1200,1800,2400]);
export function allowedOfferedRate(rate,direct,saturation){
  return saturation?direct&&directSaturationRates.includes(rate):offeredRates.includes(rate);
}
const transportCodes=new Set(["ECONNRESET","ECONNREFUSED","EPIPE","ETIMEDOUT","EHOSTUNREACH","ENETUNREACH","ERR_STREAM_PREMATURE_CLOSE","ABORT_ERR"]);
const stages=new Set(["connect","send","response"]);
const routeNames=new Set(["readiness","discovery","jwks","userinfo","protected-proxy","introspection"]);
function failure(kind,route,detail){
  const name=routeNames.has(route)?route:"other";
  return new Error("Open-loop "+kind+" failure: "+name+" "+detail);
}
function transportFailure(route,error){
  return failure("transport",route,transportCodes.has(error?.code)?error.code:"OTHER");
}
function statusFailure(route,response){
  const status=Number.isInteger(response?.status)&&response.status>=100&&response.status<=599?response.status:"invalid";
  const code=response?.headers?.["x-openproof-e2e-upstream-failure"];
  const stage=response?.headers?.["x-openproof-e2e-upstream-stage"];
  const listenerBusy=status===503&&response?.headers?.["retry-after"]==="1"&&
    response?.body==='{"error":{"code":"UNAVAILABLE","message":"The server is busy."}}';
  return failure("HTTP",route,String(status)+(listenerBusy?" listener-admission":status===502?" "+(transportCodes.has(code)?code:"OTHER")+"/"+(stages.has(stage)?stage:"unknown"):""));
}

const quantiles=values=>{
  const sorted=[...values].sort((a,b)=>a-b);
  assert.ok(sorted.length>0);
  return Object.fromEntries([50,95,99].map(p=>["p"+p+"Ms",sorted[Math.ceil(sorted.length*p/100)-1]]));
};
export async function openLoopLoad(operations,{requests,rate,concurrency,validate}){
  assert.ok(Number.isSafeInteger(requests)&&requests>0&&requests<=6144);
  assert.ok(Number.isSafeInteger(rate)&&rate>0&&rate<=2400);
  assert.ok(Number.isSafeInteger(concurrency)&&concurrency>0&&concurrency<=128);
  assert.ok(operations.length>0&&requests%operations.length===0&&typeof validate==="function");
  const pending=new Set(),scheduled=[],service=[],lag=[];
  const byRoute=operations.map(({name})=>({name,latencies:[]}));
  let maxInFlight=0,error;
  const start=performance.now();
  for(let index=0;index<requests&&!error;index++){
    const due=start+index*1000/rate;
    while(performance.now()<due&&!error)
      await sleep(Math.max(1,due-performance.now()));
    if(error)break;
    while(pending.size>=concurrency&&!error)await Promise.race(pending);
    if(error)break;
    const dispatched=performance.now();
    if(dispatched-start>60000){error=new Error("Open-loop dispatch deadline exceeded");break;}
    const route=index%operations.length;
    lag.push(dispatched-due);
    let job;
    const name=operations[route].name;
    job=Promise.resolve().then(()=>operations[route].run(index)).then(response=>{
      const end=performance.now();
      if(response?.status!==200){error??=statusFailure(name,response);return;}
      try{validate(name,response,index);}
      catch{error??=failure("semantic",name,"response mismatch");return;}
      scheduled.push(end-due);service.push(end-dispatched);
      byRoute[route].latencies.push(end-due);
    },cause=>{error??=transportFailure(name,cause);})
      .finally(()=>pending.delete(job));
    pending.add(job);maxInFlight=Math.max(maxInFlight,pending.size);
  }
  await Promise.all(pending);
  if(error)throw error;
  assert.equal(scheduled.length,requests);
  const elapsedMs=performance.now()-start;
  const report={requests,concurrency,normalizedResponseChecks:requests,
    requestsPerSecond:requests*1000/elapsedMs,...quantiles(scheduled),
    routes:byRoute.map(({name,latencies})=>({name,requests:latencies.length,...quantiles(latencies)})),
    openLoop:{offeredRate:rate,elapsedMs,maxInFlight,dispatchLag:quantiles(lag),service:quantiles(service)}};
  validateOpenLoop(report,rate,requests,concurrency);
  return report;
}
export function validateOpenLoop(record,rate,requests,concurrency){
  const m=record.openLoop;
  assert.equal(m?.offeredRate,rate);
  assert.ok(Number.isFinite(m.elapsedMs)&&m.elapsedMs>=(requests-1)*1000/rate);
  assert.ok(Number.isSafeInteger(m.maxInFlight)&&m.maxInFlight>=1&&m.maxInFlight<=concurrency);
  assert.ok(Math.abs(record.requestsPerSecond-requests*1000/m.elapsedMs)<1e-9);
  for(const [q,minimum] of [[m.dispatchLag,0],[m.service,Number.MIN_VALUE]]){
    assert.ok([q.p50Ms,q.p95Ms,q.p99Ms].every(n=>Number.isFinite(n)&&n>=minimum));
    assert.ok(q.p50Ms<=q.p95Ms&&q.p95Ms<=q.p99Ms);
    for(const key of ["p50Ms","p95Ms","p99Ms"])assert.ok(q[key]<=record[key]+1e-9);
  }
  return m;
}
