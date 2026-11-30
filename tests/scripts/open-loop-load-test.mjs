import assert from "node:assert/strict";
import {test} from "node:test";
import {setTimeout as sleep} from "node:timers/promises";
import {openLoopLoad,validateOpenLoop} from "../../scripts/ci/open-loop-load.mjs";
test("fixed deadlines count queued work and retain every response under bounded concurrency",async()=>{
  const seen=[];
  const operations=["first","second"].map(name=>({name,run:async index=>{await sleep(8);return {status:200,index};}}));
  const r=await openLoopLoad(operations,{requests:24,rate:900,concurrency:1,
    validate:(name,response,index)=>{assert.equal(response.index,index);seen.push(index);}});
  assert.deepEqual(seen,Array.from({length:24},(_,i)=>i));
  assert.equal(r.normalizedResponseChecks,24);
  assert.equal(r.openLoop.maxInFlight,1);
  assert.ok(r.openLoop.dispatchLag.p99Ms>10);
  assert.ok(r.p99Ms>r.openLoop.service.p99Ms);
  assert.equal(r.routes[0].requests,12);
  validateOpenLoop(r,900,24,1);
  assert.throws(()=>validateOpenLoop(r,600,24,1));
  assert.throws(()=>validateOpenLoop({...r,openLoop:{...r.openLoop,maxInFlight:2}},900,24,1));
});
test("transport, response validation and malformed evidence fail closed",async()=>{
  await assert.rejects(openLoopLoad([{name:"bad",run:async()=>({status:500})}],
    {requests:4,rate:300,concurrency:2,validate:()=>{}}),/validation or transport failed/);
  await assert.rejects(openLoopLoad([{name:"bad",run:async()=>({status:200})}],
    {requests:4,rate:300,concurrency:2,validate:()=>{throw new Error("private");}}),/validation or transport failed/);
  const r=await openLoopLoad([{name:"ok",run:async()=>({status:200})}],
    {requests:12,rate:300,concurrency:2,validate:()=>{}});
  assert.throws(()=>validateOpenLoop({...r,requestsPerSecond:r.requestsPerSecond+1},300,12,2));
  assert.throws(()=>validateOpenLoop({...r,openLoop:{...r.openLoop,dispatchLag:{p50Ms:1,p95Ms:0,p99Ms:2}}},300,12,2));
});
