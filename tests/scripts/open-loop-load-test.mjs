import assert from "node:assert/strict";
import {test} from "node:test";
import {setTimeout as sleep} from "node:timers/promises";
import {openLoopLoad,validateOpenLoop,allowedOfferedRate,directSaturationRates} from "../../scripts/ci/open-loop-load.mjs";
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
    {requests:4,rate:300,concurrency:2,validate:()=>{}}),/HTTP failure: other 500/);
  await assert.rejects(openLoopLoad([{name:"bad",run:async()=>({status:200})}],
    {requests:4,rate:300,concurrency:2,validate:()=>{throw new Error("private");}}),/semantic failure: other response mismatch/);
  const r=await openLoopLoad([{name:"ok",run:async()=>({status:200})}],
    {requests:12,rate:300,concurrency:2,validate:()=>{}});
  assert.throws(()=>validateOpenLoop({...r,requestsPerSecond:r.requestsPerSecond+1},300,12,2));
  assert.throws(()=>validateOpenLoop({...r,openLoop:{...r.openLoop,dispatchLag:{p50Ms:1,p95Ms:0,p99Ms:2}}},300,12,2));
});

test("failure reports only allowlisted transport, route and status categories",async()=>{
  const config={requests:4,rate:300,concurrency:2,validate:()=>{}};
  const reject=async operation=>assert.rejects(openLoopLoad([operation],config),error=>{
    assert.doesNotMatch(error.message,/private|token|secret/);
    assert.match(error.message,/Open-loop/);return true;
  });
  await reject({name:"userinfo",run:async()=>{throw Object.assign(new Error("private"),{code:"ECONNRESET"});}});
  await reject({name:"private",run:async()=>({status:502,headers:{
    "x-openproof-e2e-upstream-failure":"secret","x-openproof-e2e-upstream-stage":"token"}})});
  await assert.rejects(openLoopLoad([{name:"protected-proxy",run:async()=>({status:502,headers:{
    "x-openproof-e2e-upstream-failure":"ECONNRESET","x-openproof-e2e-upstream-stage":"response"}})}],config),
    /HTTP failure: protected-proxy 502 ECONNRESET\/response/);
});

test("listener admission rejection has a distinct fixed signature",async()=>{
  const config={requests:4,rate:300,concurrency:2,validate:()=>{}};
  await assert.rejects(openLoopLoad([{name:"jwks",run:async()=>({status:503,headers:{"retry-after":"1"},
    body:'{"error":{"code":"UNAVAILABLE","message":"The server is busy."}}'})}],config),
    /HTTP failure: jwks 503 listener-admission/);
  await assert.rejects(openLoopLoad([{name:"jwks",run:async()=>({status:503,headers:{"retry-after":"1"},body:"private"})}],config),
    error=>error.message==="Open-loop HTTP failure: jwks 503");
});

test("extended rates are confined to explicitly selected direct saturation",async()=>{
  for(const rate of directSaturationRates){
    assert.equal(allowedOfferedRate(rate,true,true),true);
    assert.equal(allowedOfferedRate(rate,false,true),false);
    assert.equal(allowedOfferedRate(rate,true,false),false);
  }
  assert.equal(allowedOfferedRate(900,true,true),false);
  assert.equal(allowedOfferedRate(900,false,false),true);
  assert.equal(allowedOfferedRate(2401,true,true),false);
  const r=await openLoopLoad([{name:"jwks",run:async()=>({status:200})}],
    {requests:24,rate:2400,concurrency:2,validate:()=>{}});
  validateOpenLoop(r,2400,24,2);
  assert.equal(r.normalizedResponseChecks,24);
  await assert.rejects(openLoopLoad([{name:"jwks",run:async()=>({status:200})}],
    {requests:24,rate:2401,concurrency:2,validate:()=>{}}));
});
