// Fixed arrival deadlines; response completion never advances the arrival clock.
// The finite workload bounds the pending queue; the in-flight cap bounds sockets.
// Delayed dispatch contributes to scheduled latency, not just service latency.
import assert from "node:assert/strict";
import {performance} from "node:perf_hooks";
import {setTimeout as sleep} from "node:timers/promises";
export const offeredRates=[300,600,900];
const quantiles=values=>{
  const sorted=[...values].sort((a,b)=>a-b);
  assert.ok(sorted.length>0);
  return Object.fromEntries([50,95,99].map(p=>["p"+p+"Ms",sorted[Math.ceil(sorted.length*p/100)-1]]));
};
export async function openLoopLoad(operations,{requests,rate,concurrency,validate}){
  assert.ok(Number.isSafeInteger(requests)&&requests>0&&requests<=6144);
  assert.ok(Number.isSafeInteger(rate)&&rate>0&&rate<=900);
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
    job=Promise.resolve().then(()=>operations[route].run(index)).then(response=>{
      const end=performance.now();
      assert.equal(response.status,200,"Open-loop HTTP status mismatch");
      validate(operations[route].name,response,index);
      scheduled.push(end-due);service.push(end-dispatched);
      byRoute[route].latencies.push(end-due);
    }).catch(()=>{error??=new Error("Open-loop response validation or transport failed");})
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
