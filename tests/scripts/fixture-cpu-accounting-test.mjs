import assert from "node:assert/strict";
import {test} from "node:test";
import {fixtureDelta,validateFixtureMetrics} from "../../scripts/ci/fixture-cpu-accounting.mjs";
const before={wallMs:100,cpu:{user:100,system:50},loop:{active:10,idle:10}};
const after={wallMs:200,cpu:{user:90100,system:20050},loop:{active:90,idle:30}};
test("fixture CPU can exceed wall time, but is not OPP CPU",()=>{
  const m=fixtureDelta(before,after,6144);
  assert.deepEqual(m,{requests:6144,wallMs:100,userCpuUsec:90000,systemCpuUsec:20000,
    cpuUsec:110000,loopActiveMs:80,loopIdleMs:20,loopUtilization:.8});
  assert.equal(validateFixtureMetrics(m,6144),m);
});
test("reject malformed, partial or inconsistent fixture counters",()=>{
  const m=fixtureDelta(before,after,6144);
  for(const patch of [{requests:1},{cpuUsec:0},{systemCpuUsec:-1},{loopUtilization:.9},{loopIdleMs:NaN},{wallMs:0}]){
    assert.throws(()=>validateFixtureMetrics({...m,...patch},6144));
  }
  assert.throws(()=>fixtureDelta(after,before,6144));
});
