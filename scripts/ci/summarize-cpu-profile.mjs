// Compare normalized flat sample counts, not percentage shares alone.
// Reports are truncated symbol lists: absence is not a measured zero.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {pathToFileURL} from "node:url";
import {parseProfileReport} from "./gperftools-profile.mjs";
import {profiles} from "./executor-profiles.mjs";
const routes=["readiness","discovery","jwks","userinfo","protected-proxy","introspection"];
export function profileTrial(record,report,commit,concurrency,side) {
  assert.match(commit,/^[a-f0-9]{40}$/);
  assert.equal(record.commit,commit);
  assert.equal(record.benchmark,"openproof-isolated-e2e-gperftools-diagnostic");
  assert.equal(record.requests,6144);
  assert.equal(record.normalizedResponseChecks,record.requests);
  assert.equal(record.concurrency,concurrency);
  assert.equal(record.warmupRequests,66);
  assert.ok(side==="baseline"||side==="candidate");
  const expected=side==="baseline"?"auto":"minimal";
  assert.deepEqual(record.executionProfile,{name:expected,requestedOverrides:{...profiles[expected]}});
  assert.equal(record.routes.length,routes.length);
  for (const route of routes) {
    const matching=record.routes.filter(r=>r.name===route);
    assert.equal(matching.length,1);
    assert.equal(matching[0].requests,record.requests/routes.length);
  }
  const parsed=parseProfileReport(report);
  const symbols=new Map();
  for (const row of parsed.report.trim().split("\n").slice(1)) {
    const match=row.match(/^\s*(\d+)\s+[\d.]+%\s+[\d.]+%\s+(\d+)\s+[\d.]+%\s+(.+?)\s*$/);
    assert.ok(match,"invalid profile histogram");
    const flat=Number(match[1]),cumulative=Number(match[2]),name=match[3];
    assert.ok(Number.isSafeInteger(flat)&&Number.isSafeInteger(cumulative)&&flat<=cumulative&&cumulative<=parsed.count);
    assert.ok(!symbols.has(name),"duplicate symbol");
    symbols.set(name,{flat,cumulative});
  }
  assert.ok([...symbols.values()].reduce((s,v)=>s+v.flat,0)<=parsed.count,"flat counts exceed total samples");
  return {requests:record.requests,samples:parsed.count,symbols};
}
export function compareProfiles(baseline,candidate) {
  const scale=(count,trial)=>1000*count/trial.requests;
  const common=[];
  for (const [symbol,b] of baseline.symbols) {
    const c=candidate.symbols.get(symbol);
    if(!c) continue;
    const baselineFlat=scale(b.flat,baseline),candidateFlat=scale(c.flat,candidate);
    common.push({symbol,baselineFlat,candidateFlat,flatDelta:candidateFlat-baselineFlat,
      baselineCumulative:scale(b.cumulative,baseline),candidateCumulative:scale(c.cumulative,candidate)});
  }
  common.sort((a,b)=>Math.abs(b.flatDelta)-Math.abs(a.flatDelta));
  const unique=(a,b)=>[...a.symbols].filter(([symbol])=>!b.symbols.has(symbol))
    .map(([symbol,v])=>({symbol,flatSamplesPer1000:scale(v.flat,a)}))
    .sort((x,y)=>y.flatSamplesPer1000-x.flatSamplesPer1000);
  return {baselineSamples:baseline.samples,candidateSamples:candidate.samples,
    baselineSamplesPer1000:scale(baseline.samples,baseline),
    candidateSamplesPer1000:scale(candidate.samples,candidate),
    common,baselineOnlyReported:unique(baseline,candidate),candidateOnlyReported:unique(candidate,baseline)};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href) {
  const [dir,baselineCommit,candidateCommit]=process.argv.slice(2);
  assert.ok(dir&&baselineCommit&&candidateCommit);
  assert.notEqual(baselineCommit,candidateCommit);
  const loads=[1,8,32].map(concurrency=>{
    const load=(side,commit)=>{
      const prefix=path.join(dir,"c"+concurrency+"-"+side);
      return profileTrial(JSON.parse(fs.readFileSync(prefix+".json","utf8")),fs.readFileSync(prefix+".txt","utf8"),commit,concurrency,side);
    };
    return {concurrency,...compareProfiles(load("baseline",baselineCommit),load("candidate",candidateCommit))};
  });
  const result={baselineCommit,candidateCommit,loads,requests:36864,
    caveat:"Instrumented CPU sampling, not acceptance evidence. Flat counts are normalized per 1000 validated responses. Samples are not exact call counts; unreported symbols are not zero. Cumulative counts overlap."};
  fs.writeFileSync(path.join(dir,"profile-summary.json"),JSON.stringify(result,null,2)+"\n",{mode:0o600,flag:"wx"});
  for (const l of loads) {
    console.log("C"+l.concurrency+": samples "+l.baselineSamples+" -> "+l.candidateSamples);
    console.log("| Symbol | Baseline flat / 1000 | Candidate flat / 1000 | Delta |");
    console.log("|---|---:|---:|---:|");
    for(const s of l.common.slice(0,15)) console.log("| "+s.symbol.replaceAll("|","\\|")+" | "+[s.baselineFlat,s.candidateFlat,s.flatDelta].map(x=>x.toFixed(2)).join(" | ")+" |");
  }
  console.log(result.caveat);
}
