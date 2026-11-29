// Separate native/native guard; never substitutes for the historical gate.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {pathToFileURL} from "node:url";
export const baseline="ad6a8f0affd91749f6f5336f3079cd98f42924f2";
export function evaluateMutation(records,sha) {
  assert.match(sha,/^[a-f0-9]{40}$/);
  assert.notEqual(sha,baseline);
  assert.equal(records.length,2);
  const results=[1,32].map(c=>{
    const rows=records.filter(r=>r.concurrency===c);
    assert.equal(rows.length,1);
    const r=rows[0];
    assert.equal(r.baselineCommit,baseline);
    assert.equal(r.candidateCommit,sha);
    assert.equal(r.benchmark,"openproof-isolated-e2e-mixed-mutation");
    assert.equal(r.comparison,"single-handler-native-mutation");
    assert.equal(r.pairCount,4);
    assert.equal(r.requestsPerRun,6144);
    assert.equal(r.warmupRequests,Math.max(24,Math.ceil(2*c/6)*6));
    const check=m=>{
      assert.ok(m && Number.isFinite(m.baselineMedian) && m.baselineMedian>0 &&
        Number.isFinite(m.candidateMedian) && m.candidateMedian>0 &&
        Number.isFinite(m.pairedChangePct) && m.pairedRangePct?.length===2 &&
        m.pairedRangePct.every(Number.isFinite) &&
        m.pairedRangePct[0]<=m.pairedChangePct && m.pairedChangePct<=m.pairedRangePct[1]);
      return m;
    };
    const throughput=check(r.metrics.requestsPerSecond);
    const p99=check(r.metrics.p99Ms);
    const opp=check(r.diagnosticMetrics.oppCpuUsec);
    const pg=check(r.diagnosticMetrics.pgCpuUsec);
    const combined=check(r.diagnosticMetrics.oppAndPostgresCpuUsec);
    return {concurrency:c,throughput,p99,opp,pg,combined,
      pass:throughput.pairedRangePct[0]>=-5 && p99.pairedRangePct[1]<=5 &&
        opp.pairedRangePct[1]<=5 && pg.pairedRangePct[1]<=5 &&
        combined.pairedRangePct[1]<=5};
  });
  return {baseline,sha,results,pass:results.every(r=>r.pass)&&
    results[0].throughput.pairedRangePct[0]>=10&&results[0].combined.pairedRangePct[1]<=-10,
    scope:"Native mixed mutation selection only; historical release gate unchanged."};
}
if(process.argv[1] && import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
  const [dir,sha]=process.argv.slice(2);
  const report=evaluateMutation([1,32].map(c=>JSON.parse(fs.readFileSync(path.join(dir,"c"+c,"summary.json"),"utf8"))),sha);
  fs.writeFileSync(path.join(dir,"mutation-gate.json"),JSON.stringify(report,null,2)+"\n",{mode:0o600,flag:"wx"});
  console.log(JSON.stringify(report,null,2));
  if(!report.pass) process.exitCode=1;
}
