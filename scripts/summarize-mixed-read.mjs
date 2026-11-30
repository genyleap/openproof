#!/usr/bin/env node
// Repeated real-HTTP E2E measurements. Never combine different commits,
// request mixes, or unmatched trials. No simulated values are accepted.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {validateConnectionMetrics,connectionLegs} from "./ci/mixed-read-connections.mjs";
import {profiles,admissionProfile} from "./ci/executor-profiles.mjs";
import {validateFixtureMetrics} from "./ci/fixture-cpu-accounting.mjs";
import {validatePartition} from "./ci/benchmark-cpu-partition.mjs";
import {validateOpenLoop,allowedOfferedRate} from "./ci/open-loop-load.mjs";

const [dir, baselineCommit, candidateCommit, load, comparison] = process.argv.slice(2);
assert.ok(process.argv.length >= 5 && process.argv.length <= 7);
const matrix = load !== undefined;
assert.ok(comparison === undefined || (matrix && ["native-native","scheduler-precision","native-precision","single-handler-historical-precision","single-handler-native-mutation","single-handler-historical-open-loop"].includes(comparison)), "Unsupported comparison");
const openLoop=comparison==="single-handler-historical-open-loop";
const directEngine=process.env.OPENPROOF_E2E_DIRECT_ENGINE==="1";
const directSaturation=process.env.OPENPROOF_E2E_DIRECT_SATURATION==="1";
const persistentTls=process.env.OPENPROOF_E2E_PERSISTENT_TLS==="1";
const legs=directEngine?["clientToOpp"]:connectionLegs;
if(directEngine)assert.ok(openLoop);
const openRate=process.env.OPENPROOF_E2E_OPEN_LOOP_RATE===undefined?null:Number(process.env.OPENPROOF_E2E_OPEN_LOOP_RATE);
assert.equal(openLoop,openRate!==null);
if(openLoop)assert.ok(allowedOfferedRate(openRate,directEngine,directSaturation)&&load==="128");
const singleHistorical=comparison==="single-handler-historical-precision"||openLoop;
const admission128=process.env.OPENPROOF_E2E_ADMISSION_128==="1";
if(directSaturation)assert.ok(directEngine&&admission128&&openLoop);
if(persistentTls)assert.ok(!directEngine&&admission128&&openLoop);
if(admission128)assert.ok(openLoop,"Alternate admission profile requires open-loop diagnostic");
const singleMutation=comparison==="single-handler-native-mutation";
const mixedMutation=process.env.OPENPROOF_E2E_MIXED_MUTATION==="1";
assert.equal(mixedMutation,singleMutation,"Mutation workload requires its distinct comparison");
if(singleMutation) assert.ok(["1","32"].includes(load));
const benchmark=persistentTls?"openproof-isolated-persistent-tls-open-loop":directSaturation?"openproof-isolated-direct-engine-saturation":directEngine?"openproof-isolated-direct-engine-open-loop":openLoop?"openproof-isolated-e2e-open-loop":mixedMutation?"openproof-isolated-e2e-mixed-mutation":"openproof-isolated-e2e-mixed-read";
const precision = comparison === "scheduler-precision" || comparison === "native-precision" || singleHistorical || singleMutation;
const nativePair = comparison === "native-native" || comparison === "native-precision";
if (matrix) assert.ok(["1","8","32","128"].includes(load), "Unsupported matrix load");
const concurrency = matrix ? Number(load) : 24;
const requests = precision ? 6144 : matrix ? 1536 : 600;
const pairCount = matrix ? 4 : 5;
const warmupRequests = matrix ? 6 * Math.ceil(Math.max(24,2*concurrency)/6) : 0;
assert.ok(dir, "Usage: summarize-mixed-read.mjs <directory> <baseline-sha> <candidate-sha>");
for (const sha of [baselineCommit,candidateCommit]) assert.match(sha,/^[a-f0-9]{40}$/);
assert.notEqual(baselineCommit,candidateCommit);
const routes = ["readiness",mixedMutation?"profile-mutation":"discovery","jwks","userinfo","protected-proxy","introspection"];
const fields = ["requestsPerSecond","p50Ms","p95Ms","p99Ms","serverCpuTicksDelta","serverRssKiBEnd"];
const files = fs.readdirSync(dir);
for (const side of ["baseline","candidate"]) {
  assert.equal(files.filter(f => new RegExp("^"+side+"-[1-9][0-9]*\\.json$").test(f)).length,
    pairCount, "Exact matched trial count required on each side");
}
function validate(record, commit) {
  assert.equal(record.benchmark,benchmark);
  assert.equal(record.commit,commit,"Commit mismatch");
  assert.equal(record.requests,requests);
  assert.equal(record.concurrency,concurrency);
  assert.equal(record.warmupRequests ?? 0,warmupRequests,"Warmup mismatch");
  if (matrix) {
    assert.equal(record.normalizedResponseChecks,requests,"Missing normalized response evidence");
    validateConnectionMetrics(record.connectionMetrics,requests,legs);
    const expectedProfile=admission128&&commit===candidateCommit?"single-handler-admission-128":singleMutation || (singleHistorical && commit===candidateCommit)?"single-handler":nativePair || commit===candidateCommit?"minimal":"auto";
    assert.equal(record.executionProfile?.name,expectedProfile,"Execution profile mismatch");
    if(singleHistorical || singleMutation) assert.deepEqual(record.executionProfile,{name:expectedProfile,requestedOverrides:{...(expectedProfile==="single-handler-admission-128"?admissionProfile:profiles[expectedProfile])}},"Execution profile override mismatch");
  }
  for (const key of fields) {
    assert.ok(Number.isFinite(record[key]) && (key==="serverCpuTicksDelta" ? record[key]>=0 : record[key]>0),
      "Invalid measurement: "+key);
  }
  function latency(item) {
    assert.ok([item.p50Ms,item.p95Ms,item.p99Ms].every(v=>Number.isFinite(v)&&v>0));
    assert.ok(item.p50Ms<=item.p95Ms && item.p95Ms<=item.p99Ms);
  }
  latency(record);
  assert.ok(Array.isArray(record.routes));
  assert.equal(record.routes.length,routes.length);
  for (const name of routes) {
    const matching=record.routes.filter(r=>r.name===name);
    assert.equal(matching.length,1,"Missing or repeated route: "+name);
    assert.equal(matching[0].requests,requests/routes.length);
    latency(matching[0]);
  }
  if(openLoop)validateOpenLoop(record,openRate,requests,concurrency);
  else assert.equal(record.openLoop,undefined);
  return record;
}
const pairs=Array.from({length:pairCount},(_,i)=>{
  const read=(side,sha)=>validate(JSON.parse(fs.readFileSync(path.join(dir,side+"-"+(i+1)+".json"),"utf8")),sha);
  return {baseline:read("baseline",baselineCommit),candidate:read("candidate",candidateCommit)};
});
function median(values) {
  const sorted=[...values].sort((a,b)=>a-b);
  const mid=Math.floor(sorted.length/2);
  return sorted.length%2 ? sorted[mid] : (sorted[mid-1]+sorted[mid])/2;
}
function summarize(key, selector=r=>r) {
  const a=pairs.map(p=>selector(p.baseline)[key]);
  const b=pairs.map(p=>selector(p.candidate)[key]);
  const changes=a.every(v=>v>0)?a.map((v,i)=>100*(b[i]/v-1)):null;
  return {baselineMedian:median(a),candidateMedian:median(b),
    pairedChangePct:changes?median(changes):null,
    pairedRangePct:changes?[Math.min(...changes),Math.max(...changes)]:null};
}
// Optional scheduling diagnostics are comparable only if both sides of
// every trial provide valid measurements. Missing is never treated as zero.
const cpuKeys = ["serverUserCpuTicksDelta","serverSystemCpuTicksDelta"];
const schedulingKeys = ["serverVoluntaryContextSwitchesDelta",
  "serverInvoluntaryContextSwitchesDelta","serverStableThreadCount"];
const diagnosticMetrics = {};
const records = pairs.flatMap(p => [p.baseline,p.candidate]);
const validCounter = n => Number.isSafeInteger(n) && n >= 0;
if (records.every(r => cpuKeys.every(k => validCounter(r[k])) &&
    r[cpuKeys[0]] + r[cpuKeys[1]] === r.serverCpuTicksDelta)) {
  for (const key of cpuKeys) diagnosticMetrics[key] = summarize(key);
}
if (records.every(r => schedulingKeys.every(k => validCounter(r[k])) &&
    r.serverStableThreadCount > 0)) {
  for (const key of schedulingKeys) diagnosticMetrics[key] = summarize(key);
}
// PostgreSQL CPU diagnostics are all-or-nothing; never treat absent
// database CPU as zero or silently accept a partial measurement.
const pgKeys = ["pgCpuUsec","pgUserCpuUsec","pgSystemCpuUsec","oppCpuUsec","oppAndPostgresCpuUsec"];
if (process.env.OPENPROOF_E2E_PG_CPU_DIAGNOSTIC==="1" || records.some(r=>pgKeys.some(k=>k in r))) {
  assert.ok(records.every(r=>pgKeys.every(k=>Number.isFinite(r[k])&&r[k]>=0) &&
    ["pgCpuUsec","pgUserCpuUsec","pgSystemCpuUsec"].every(k=>validCounter(r[k])) &&
    r.pgCpuUsec>0 && Number.isSafeInteger(r.oppCpuClockTicksPerSecond) &&
    r.oppCpuClockTicksPerSecond>0 && r.oppCpuClockTicksPerSecond===records[0].oppCpuClockTicksPerSecond &&
    r.oppCpuUsec===r.serverCpuTicksDelta*1_000_000/r.oppCpuClockTicksPerSecond &&
    r.oppAndPostgresCpuUsec===r.oppCpuUsec+r.pgCpuUsec),
    "Missing or inconsistent PostgreSQL CPU diagnostic");
  for (const key of pgKeys) diagnosticMetrics[key]=summarize(key);
}
// Edge diagnostics have their own completeness contract. A zero duration
// is valid at clock resolution, but a zero baseline has no percentage ratio.
if (precision) {
  assert.ok(records.every(r=>validCounter(r.serverSchedulerCpuNsDelta) && r.serverSchedulerCpuNsDelta>0 &&
      validCounter(r.serverStableThreadCount) && r.serverStableThreadCount>0 &&
      Number.isFinite(r.pgCpuUsec) && r.pgCpuUsec>0), "Missing complete scheduler or PostgreSQL measurement");
  diagnosticMetrics.serverSchedulerCpuNsDelta=summarize("serverSchedulerCpuNsDelta");
  diagnosticMetrics.stableThreadsAndPostgresCpuUsec=summarize("combined",r=>({combined:r.serverSchedulerCpuNsDelta/1000+r.pgCpuUsec}));
}
const edgePhases = ["edgeForwardSend", "edgeUpstreamResponseHeaders",
  "edgeResponseFinish", "edgeTotal"];
const latencyKeys = ["p50Ms","p95Ms","p99Ms"];
const validEdge = r => {
  const edge = r.edgePhaseMetrics;
  if (!edge || edge.samples !== r.requests ||
      !edge.phases || Object.keys(edge.phases).length !== edgePhases.length)
    return false;
  return edgePhases.every(name => {
    const phase = edge.phases[name];
    return phase && latencyKeys.every(k => Number.isFinite(phase[k]) && phase[k] >= 0) &&
      phase.p50Ms <= phase.p95Ms && phase.p95Ms <= phase.p99Ms &&
      latencyKeys.every(k => Number.isFinite(edge.phases.edgeTotal?.[k]) &&
        phase[k] <= edge.phases.edgeTotal[k]);
  });
};
const edgePhaseComparison = records.every(validEdge)
  ? Object.fromEntries(edgePhases.map(name => [name,Object.fromEntries(
      latencyKeys.map(k => [k,summarize(k,r=>r.edgePhaseMetrics.phases[name])]))]))
  : null;
const fixtureDiagnostic=process.env.OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC==="1";
let fixtureCpuComparison;
if(fixtureDiagnostic || records.some(r=>r.fixtureCpuMetrics!==undefined)){
  assert.ok(singleHistorical && (openLoop?load==="128":["8","32"].includes(load)),"Fixture CPU data is diagnostic only");
  for(const r of records) validateFixtureMetrics(r.fixtureCpuMetrics,requests);
  fixtureCpuComparison=Object.fromEntries(["wallMs","userCpuUsec","systemCpuUsec","cpuUsec","loopActiveMs","loopIdleMs","loopUtilization"].map(k=>[k,summarize(k,r=>r.fixtureCpuMetrics)]));
}
const splitEdge=process.env.OPENPROOF_E2E_SPLIT_TLS_EDGE==="1";
let splitEdgeCpuComparison;
const partition=process.env.OPENPROOF_E2E_CPU_PARTITION?validatePartition(JSON.parse(process.env.OPENPROOF_E2E_CPU_PARTITION)):null;
const fixtureTopology=persistentTls?"cpu-partitioned-persistent-tls":directEngine?"cpu-partitioned-direct-engine":partition?"cpu-partitioned-split-edge":"split-tls-edge-worker";
if(openLoop)assert.ok(partition&&splitEdge&&fixtureDiagnostic,"Open-loop requires verified partition topology");
if(splitEdge || records.some(r=>r.splitEdgeCpuMetrics!==undefined||r.fixtureTopology!==undefined)){
  assert.ok(splitEdge&&fixtureDiagnostic&&singleHistorical&&(openLoop?load==="128":["8","32"].includes(load)));
  for(const r of records){
    assert.equal(r.fixtureTopology,fixtureTopology);
    if(persistentTls){
      assert.ok(r.connectionMetrics.clientToEdge.reusedAssignments>0,"TLS reuse not observed");
      assert.equal(r.connectionMetrics.edgeToOpp.reusedAssignments,0,"Unexpected upstream reuse");
    }
    if(partition)assert.deepEqual(validatePartition(r.cpuPartition),partition);
    else assert.equal(r.cpuPartition,undefined);
    if(directEngine){assert.equal(r.splitEdgeCpuMetrics,undefined);assert.equal(r.edgePhaseMetrics,undefined);}
    else validateFixtureMetrics(r.splitEdgeCpuMetrics,requests);
  }
  if(!directEngine)splitEdgeCpuComparison=Object.fromEntries(["wallMs","cpuUsec","loopActiveMs","loopIdleMs","loopUtilization"].map(k=>[k,summarize(k,r=>r.splitEdgeCpuMetrics)]));
}
const openLoopComparison=openLoop?{
  offeredRate:openRate,
  inFlightLimit:concurrency,
  maxInFlight:summarize("maxInFlight",r=>r.openLoop),
  dispatchLag:Object.fromEntries(["p50Ms","p95Ms","p99Ms"].map(k=>[k,summarize(k,r=>r.openLoop.dispatchLag)])),
  service:Object.fromEntries(["p50Ms","p95Ms","p99Ms"].map(k=>[k,summarize(k,r=>r.openLoop.service)])),
  // Diagnostic delivery criterion, NOT a release or application latency SLO.
  delivery:Object.fromEntries(["baseline","candidate"].map(side=>[side,{
    achievedRateMin:Math.min(...pairs.map(p=>p[side].requestsPerSecond)),
    dispatchP99MaxMs:Math.max(...pairs.map(p=>p[side].openLoop.dispatchLag.p99Ms)),
    meetsOfferedRate:pairs.every(p=>p[side].requestsPerSecond>=.98*openRate&&p[side].openLoop.dispatchLag.p99Ms<=5)
  }]))
}:null;
const report={benchmark,baselineCommit,candidateCommit,
  pairCount,requestsPerRun:requests,concurrency,
  ...(matrix ? {warmupRequests,comparison:openLoop?"single-handler-historical-open-loop":singleMutation?"single-handler-native-mutation":singleHistorical?"single-handler-historical-precision":precision?(nativePair?"native-precision":"scheduler-precision"):nativePair?"native-native":"historical-native"} : {}),
  metrics:Object.fromEntries(fields.map(k=>[k,summarize(k)])),
  diagnosticMetrics,
  ...(fixtureCpuComparison?{fixtureCpuComparison}:{}),
  ...(splitEdgeCpuComparison?{splitEdgeCpuComparison,fixtureTopology}:{}),
  ...(partition?{cpuPartition:partition}:{}),
  ...(directEngine?{fixtureTopology}:{}),
  ...(openLoopComparison?{openLoopComparison}:{}),
  ...(admission128?{admissionProfile:"single-handler-admission-128"}:{}),
  ...(matrix ? {connectionMetrics:Object.fromEntries(legs.map(leg=>[leg,Object.fromEntries(["assignments","distinctSockets","firstSeenSockets","reusedAssignments"].map(key=>[key,summarize(key,r=>r.connectionMetrics[leg])]))]))} : {}),
  ...(edgePhaseComparison ? {edgePhaseComparison} : {}),
  routes:Object.fromEntries(routes.map(name=>[name,Object.fromEntries(
    ["p50Ms","p95Ms","p99Ms"].map(k=>[k,summarize(k,r=>r.routes.find(x=>x.name===name))]))])),
  caveat:"Exploratory paired medians; not full coroutine acceptance or production qualification."};
fs.writeFileSync(path.join(dir,"summary.json"),JSON.stringify(report,null,2)+"\n",{mode:0o600});
console.log(`# Matched mixed-read: ${pairCount} alternating pairs, ${requests} requests / concurrency ${concurrency}; warmup ${warmupRequests}`);
console.log("| Metric | Baseline median | Candidate median | Median paired change | Range |");
console.log("|---|---:|---:|---:|---:|");
for (const [k,v] of Object.entries({...report.metrics,...report.diagnosticMetrics})) {
  const fmt=x=>x===null?"n/a":x.toFixed(2)+"%";
  console.log("| "+k+" | "+v.baselineMedian.toFixed(2)+" | "+v.candidateMedian.toFixed(2)+" | "+
    fmt(v.pairedChangePct)+" | "+(v.pairedRangePct?v.pairedRangePct.map(fmt).join(" to "):"n/a")+" |");
}
console.log("| Route | Paired p50 change | Paired p95 change | Paired p99 change |");
console.log("|---|---:|---:|---:|");
for (const [name, metrics] of Object.entries(report.routes)) {
  console.log("| " + name + " | " + ["p50Ms","p95Ms","p99Ms"].map(
    key => metrics[key].pairedChangePct.toFixed(2) + "%").join(" | ") + " |");
}
if (edgePhaseComparison) {
  console.log("| Edge phase (ms) | Percentile | Baseline median | Candidate median | Median paired change |");
  console.log("|---|---|---:|---:|---:|");
  for (const [name, metrics] of Object.entries(edgePhaseComparison)) {
    for (const [key,v] of Object.entries(metrics))
      console.log("| "+name+" | "+key+" | "+v.baselineMedian.toFixed(2)+" | "+
        v.candidateMedian.toFixed(2)+" | "+(v.pairedChangePct===null?"n/a":v.pairedChangePct.toFixed(2)+"%")+" |");
  }
  console.log("Edge timings include transport and fixture scheduling; they are not isolated OPP service time. Percentiles are not additive.");
}
console.log("Positive change means an increase; lower latency/CPU/RSS is favorable.");
console.log(report.caveat);
