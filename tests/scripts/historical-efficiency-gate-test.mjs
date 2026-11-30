import assert from "node:assert/strict";
import {baselineCommit,loads,evaluateEfficiency} from "../../scripts/ci/evaluate-historical-efficiency.mjs";
const sha="a".repeat(40);
const metric=(median,worst,best)=>({baselineMedian:100,candidateMedian:100+median,pairedChangePct:median,pairedRangePct:[worst,best]});
const fixture=()=>loads.map(concurrency=>({baselineCommit,candidateCommit:sha,comparison:"historical-native",pairCount:4,requestsPerRun:1536,concurrency,warmupRequests:Math.max(24,Math.ceil(2*concurrency/6)*6),metrics:{requestsPerSecond:metric(15,10,18),serverCpuTicksDelta:metric(-14,-18,-10),p99Ms:metric(-4,-8,5)}}));
assert.equal(evaluateEfficiency(fixture(),sha).pass,true);
for(const [key,change] of [["requestsPerSecond",metric(15,9,20)],["serverCpuTicksDelta",metric(-14,-20,-9)],["p99Ms",metric(-4,-8,6)]]){
  const rows=fixture();rows[2].metrics[key]=change;
  const report=evaluateEfficiency(rows,sha);
  assert.equal(report.pass,false);assert.equal(report.results[2].pass,false);
}
for(const mutate of [r=>r.pop(),r=>r[1].concurrency=1,r=>r[1].candidateCommit="b".repeat(40),r=>r[1].comparison="native-native",r=>r[1].metrics.serverCpuTicksDelta.pairedRangePct=null,r=>r[1].warmupRequests=0,r=>r[1].metrics.requestsPerSecond.pairedChangePct=NaN]){
  const rows=fixture();mutate(rows);assert.throws(()=>evaluateEfficiency(rows,sha));
}
console.log("Historical efficiency gate contract: PASSED");

const precision=()=>fixture().map(r=>({...r,comparison:"scheduler-precision",requestsPerRun:6144,
  diagnosticMetrics:Object.fromEntries(["serverSchedulerCpuNsDelta","pgCpuUsec","oppAndPostgresCpuUsec","stableThreadsAndPostgresCpuUsec"].map(k=>[k,metric(-14,-18,-10)]))}));
const result=evaluateEfficiency(precision(),sha,"scheduler-precision");
assert.equal(result.pass,true);
assert.equal(result.results[3].diagnostic.stableThreadsAndPostgresCpuUsec.pairedChangePct,-14);
for(const mutate of [r=>r[0].requestsPerRun=1536,r=>delete r[1].diagnosticMetrics.pgCpuUsec,r=>r[2].diagnosticMetrics.serverSchedulerCpuNsDelta.pairedRangePct=null,r=>r[3].metrics.requestsPerSecond.pairedRangePct=[9,18]]) {
  const rows=precision();mutate(rows);
  if (rows[3].metrics.requestsPerSecond.pairedRangePct[0]===9) assert.equal(evaluateEfficiency(rows,sha,"scheduler-precision").pass,false);
  else assert.throws(()=>evaluateEfficiency(rows,sha,"scheduler-precision"));
}
assert.throws(()=>evaluateEfficiency(precision(),sha));
console.log("Long historical precision gate contract: PASSED");

const single=()=>precision().map(r=>({...r,comparison:"single-handler-historical-precision"}));
assert.equal(evaluateEfficiency(single(),sha,"single-handler-historical-precision").pass,true);
assert.throws(()=>evaluateEfficiency(single(),sha,"scheduler-precision"));
for(const [key,change] of [["requestsPerSecond",metric(15,9,20)],["serverCpuTicksDelta",metric(-14,-20,-9)],["p99Ms",metric(-4,-8,6)]]){
  const rows=single();rows[2].metrics[key]=change;
  assert.equal(evaluateEfficiency(rows,sha,"single-handler-historical-precision").pass,false);
}
console.log("Single-handler historical gate retains original thresholds: PASSED");

assert.throws(()=>evaluateEfficiency(single().map(r=>({...r,fixtureTopology:"split-tls-edge-worker"})),sha,"single-handler-historical-precision"));
