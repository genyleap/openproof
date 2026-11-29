import assert from "node:assert/strict";
import {test} from "node:test";
import fs from "node:fs";
import {profiles} from "../../scripts/ci/executor-profiles.mjs";
import {summarizePairs,loads,pairCount,requests,delayMs} from "../../scripts/ci/qualify-single-handler-gateway.mjs";
const sha="a".repeat(40);
const row=(name,c)=>({benchmark:"openproof-gateway-actual-tcp-delayed-upstream",
  commit:sha,requests,concurrency:c,upstreamDelayMs:delayMs,metricsEnabled:true,errors:0,
  executionProfile:{name,requestedOverrides:{...profiles[name]}},
  requestsPerSecond:100,p50Ms:50,p95Ms:55,p99Ms:60,serverCpuTicksDelta:20});
const fixture=c=>Array.from({length:pairCount},()=>[row("minimal",c),row("single-handler",c)]);
test("delayed TCP guard validates both loads and rejects worst-pair regression",()=>{
  for(const c of loads) {
    const records=fixture(c);
    assert.equal(summarizePairs(records,sha,c).delayedIoGuard,true);
    records[3][1].requestsPerSecond=94;
    assert.equal(summarizePairs(records,sha,c).delayedIoGuard,false);
    records[3][1].requestsPerSecond=100;
    records[1][1].p99Ms=64;
    assert.equal(summarizePairs(records,sha,c).delayedIoGuard,false);
  }
});
test("rejects incomplete data, incorrect overrides and errors",()=>{
  for(const mutate of [r=>r.pop(),r=>r[1][1].errors=1,r=>r[2][1].executionProfile.requestedOverrides.OPENPROOF_EXPERIMENTAL_HANDLER_THREADS="2",
    r=>r[0][0].commit="b".repeat(40),r=>r[0][0].serverCpuTicksDelta=undefined,
    r=>r[0][1].metricsEnabled=false,r=>r[0][1].upstreamDelayMs=1,r=>r[0][1].requests=599]) {
    const records=fixture(24);mutate(records);
    assert.throws(()=>summarizePairs(records,sha,24));
  }
});
test("dev probe executes exactly the declared profile catalog",()=>{
  const script=fs.readFileSync(new URL("../../scripts/ci/run-handler-pool-probe.sh",import.meta.url),"utf8");
  const match=script.match(/^profiles=\(([^)]+)\)$/m);
  assert.ok(match);
  assert.deepEqual(match[1].split(/\s+/),Object.keys(profiles));
  assert.match(script,/single-handler\) override=\(OPENPROOF_EXPERIMENTAL_REACTOR_THREADS=1 OPENPROOF_EXPERIMENTAL_HANDLER_THREADS=1 OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS=1\)/);
});
