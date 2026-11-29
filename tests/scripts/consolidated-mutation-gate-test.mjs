import assert from "node:assert/strict";
import {test} from "node:test";
import {baseline,evaluateMutation} from "../../scripts/ci/evaluate-consolidated-mutation.mjs";
const sha="c".repeat(40);
const metric=(n)=>({baselineMedian:100,candidateMedian:100+n,pairedChangePct:n,pairedRangePct:[n,n]});
const records=()=>[1,32].map(c=>({baselineCommit:baseline,candidateCommit:sha,
  concurrency:c,benchmark:"openproof-isolated-e2e-mixed-mutation",comparison:"single-handler-native-mutation",
  pairCount:4,requestsPerRun:6144,warmupRequests:c===1?24:66,
  metrics:{requestsPerSecond:metric(c===1?100:1),p99Ms:metric(-1)},
  diagnosticMetrics:{oppCpuUsec:metric(-10),pgCpuUsec:metric(-10),oppAndPostgresCpuUsec:metric(-10)}}));
test("mixed mutation requires improvement at C1 and bounded regression in every pair",()=>{
  assert.equal(evaluateMutation(records(),sha).pass,true);
  for(const change of [r=>r[1].metrics.requestsPerSecond=metric(-6),r=>r[1].metrics.p99Ms=metric(6),
    r=>r[1].diagnosticMetrics.oppCpuUsec=metric(6),r=>r[1].diagnosticMetrics.pgCpuUsec=metric(6),
    r=>r[0].metrics.requestsPerSecond=metric(9),r=>r[0].diagnosticMetrics.oppAndPostgresCpuUsec=metric(-9)]){
    const r=records();change(r);assert.equal(evaluateMutation(r,sha).pass,false);
  }
});
test("rejects incomplete or mislabeled mutation evidence",()=>{
  for(const change of [r=>r.pop(),r=>r[0].baselineCommit=sha,r=>r[0].comparison="native-precision",
    r=>r[0].benchmark="openproof-isolated-e2e-mixed-read",r=>r[1].pairCount=3,
    r=>delete r[1].diagnosticMetrics.pgCpuUsec]){
    const r=records();change(r);assert.throws(()=>evaluateMutation(r,sha));
  }
});
