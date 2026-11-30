#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
const script=fileURLToPath(new URL("../../scripts/summarize-mixed-read.mjs",import.meta.url));
const dir=fs.mkdtempSync(path.join(os.tmpdir(),"openproof-mixed-summary-test-"));
const a="a".repeat(40), b="b".repeat(40);
const source={benchmark:"openproof-isolated-e2e-mixed-read",commit:a,requests:600,concurrency:24,
  requestsPerSecond:100,p50Ms:20,p95Ms:30,p99Ms:40,serverCpuTicksDelta:10,serverRssKiBEnd:20000,
  routes:["readiness","discovery","jwks","userinfo","protected-proxy","introspection"].map(name=>({
    name,requests:100,p50Ms:20,p95Ms:30,p99Ms:40}))};
const candidate={...source,commit:b,requestsPerSecond:125,p99Ms:35};
const write=(side,n,x)=>fs.writeFileSync(path.join(dir,side+"-"+n+".json"),JSON.stringify(x),{mode:0o600});
const run=()=>spawnSync(process.execPath,[script,dir,a,b],{encoding:"utf8",timeout:10000});
try {
  for(let i=1;i<=5;i++){write("baseline",i,source);write("candidate",i,candidate);}
  let r=run();assert.equal(r.status,0,r.stderr);
  let report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.pairCount,5);
  assert.equal(report.metrics.requestsPerSecond.pairedChangePct,25);
  assert.equal(report.metrics.p99Ms.pairedChangePct,-12.5);
  assert.deepEqual(report.diagnosticMetrics, {});
  assert.match(r.stdout, /\| readiness \| 0\.00% \| 0\.00% \| 0\.00% \|/);
  const diagnostic = {serverUserCpuTicksDelta:7,serverSystemCpuTicksDelta:3,
    serverVoluntaryContextSwitchesDelta:20,serverInvoluntaryContextSwitchesDelta:0,
    serverStableThreadCount:4};
  const measuredBaseline = {...source,...diagnostic};
  const measuredCandidate = {...candidate,...diagnostic,serverVoluntaryContextSwitchesDelta:10};
  for(let i=1;i<=5;i++){write("baseline",i,measuredBaseline);write("candidate",i,measuredCandidate);}
  r=run();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.diagnosticMetrics.serverVoluntaryContextSwitchesDelta.pairedChangePct,-50);
  assert.equal(report.diagnosticMetrics.serverInvoluntaryContextSwitchesDelta.pairedChangePct,null);
  assert.equal(report.diagnosticMetrics.serverUserCpuTicksDelta.pairedChangePct,0);
  const pgBaseline={...measuredBaseline,pgCpuUsec:100000,pgUserCpuUsec:80000,pgSystemCpuUsec:20000,
    oppCpuClockTicksPerSecond:100,oppCpuUsec:100000,oppAndPostgresCpuUsec:200000};
  const pgCandidate={...measuredCandidate,pgCpuUsec:80000,pgUserCpuUsec:60000,pgSystemCpuUsec:20000,
    oppCpuClockTicksPerSecond:100,oppCpuUsec:100000,oppAndPostgresCpuUsec:180000};
  for(let i=1;i<=5;i++){write("baseline",i,pgBaseline);write("candidate",i,pgCandidate);}
  r=run();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.ok(Math.abs(report.diagnosticMetrics.pgCpuUsec.pairedChangePct+20)<1e-9);
  assert.ok(Math.abs(report.diagnosticMetrics.oppAndPostgresCpuUsec.pairedChangePct+10)<1e-9);
  for(const invalid of [measuredCandidate,{...pgCandidate,oppCpuClockTicksPerSecond:200},
    {...pgCandidate,oppAndPostgresCpuUsec:179999},{...pgCandidate,pgCpuUsec:-1}]) {
    write("candidate",3,invalid);
    assert.notEqual(run().status,0,"Incomplete or inconsistent PG CPU must fail");
  }
  for(let i=1;i<=5;i++){write("baseline",i,measuredBaseline);write("candidate",i,measuredCandidate);}
  write("candidate",3,{...measuredCandidate,serverSystemCpuTicksDelta:4,serverStableThreadCount:0});
  r=run();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.deepEqual(report.diagnosticMetrics,{},"Inconsistent diagnostic groups must be omitted");
  const phase = (n) => ({p50Ms:n,p95Ms:n+1,p99Ms:n+2});
  const edgePhaseMetrics = {samples:600,phases:{
    edgeForwardSend:phase(0),edgeUpstreamResponseHeaders:phase(10),
    edgeResponseFinish:phase(2),edgeTotal:phase(20)}};
  const candidateEdge = {...edgePhaseMetrics,phases:{...edgePhaseMetrics.phases,
    edgeUpstreamResponseHeaders:phase(8)}};
  for(let i=1;i<=5;i++){
    write("baseline",i,{...source,edgePhaseMetrics});
    write("candidate",i,{...candidate,edgePhaseMetrics:candidateEdge});
  }
  r=run();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.edgePhaseComparison.edgeForwardSend.p50Ms.pairedChangePct,null);
  assert.ok(Math.abs(report.edgePhaseComparison.edgeUpstreamResponseHeaders.p50Ms.pairedChangePct+20)<1e-9);
  assert.match(r.stdout,/Percentiles are not additive/);
  for(const invalid of [
    {...candidateEdge,samples:599},
    {...candidateEdge,phases:{...candidateEdge.phases,edgeTotal:phase(1)}},
    {...candidateEdge,phases:{...candidateEdge.phases,edgeForwardSend:phase(-1)}},
    undefined
  ]) {
    write("candidate",3,{...candidate,edgePhaseMetrics:invalid});
    r=run();assert.equal(r.status,0,r.stderr);
    report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
    assert.equal(report.edgePhaseComparison,undefined);
  }
  for(let i=1;i<=5;i++){write("baseline",i,source);write("candidate",i,candidate);}
  for(const invalid of [
    {...candidate,commit:a},
    {...candidate,requests:599},
    {...candidate,concurrency:8},
    {...candidate,p95Ms:50},
    {...candidate,routes:candidate.routes.map((route,i)=>({...route,requests:i===0?99:100}))},
    {...candidate,routes:candidate.routes.map((route,i)=>({...route,name:i===0?"jwks":route.name}))},
    {...candidate,serverCpuTicksDelta:-1},
  ]) {
    write("candidate",3,invalid);
    assert.notEqual(run().status,0,"Invalid pair must be rejected");
  }
  write("candidate",3,candidate);
  fs.unlinkSync(path.join(dir,"candidate-5.json"));
  assert.notEqual(run().status,0,"Missing pair must be rejected");
  // Native/native pairs require the same runtime profile on BOTH sides.
  for(const side of ["baseline","candidate"]) {
    for(const name of fs.readdirSync(dir).filter(n=>n.startsWith(side+"-"))) fs.unlinkSync(path.join(dir,name));
  }
  const connectionMetrics=Object.fromEntries(["clientToEdge","edgeToOpp"].map(leg=>[
    leg,{assignments:1536,distinctSockets:128,firstSeenSockets:128,reusedAssignments:1408}]));
  const matrixRecord={...source,requests:1536,concurrency:128,warmupRequests:258,
    normalizedResponseChecks:1536,connectionMetrics,executionProfile:{name:"minimal"},
    routes:source.routes.map(route=>({...route,requests:256}))};
  for(let i=1;i<=4;i++){
    write("baseline",i,matrixRecord);
    write("candidate",i,{...matrixRecord,commit:b});
  }
  const nativeRun=()=>spawnSync(process.execPath,[script,dir,a,b,"128","native-native"],{encoding:"utf8",timeout:10000});
  r=nativeRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.comparison,"native-native");
  write("baseline",2,{...matrixRecord,executionProfile:{name:"auto"}});
  assert.notEqual(nativeRun().status,0,"Native pair must reject mismatched runtime profiles");
  write("baseline",2,matrixRecord);
  assert.notEqual(spawnSync(process.execPath,[script,dir,a,b,"128"],{encoding:"utf8",timeout:10000}).status,0,
    "Historical pair must still require the historical auto profile");
  const precisionRecord={...matrixRecord,requests:6144,normalizedResponseChecks:6144,concurrency:32,warmupRequests:66,
    routes:source.routes.map(route=>({...route,requests:1024})),
    connectionMetrics:Object.fromEntries(["clientToEdge","edgeToOpp"].map(leg=>[
      leg,{assignments:6144,distinctSockets:32,firstSeenSockets:32,reusedAssignments:6112}])),
    serverStableThreadCount:4,serverSchedulerCpuNsDelta:100000000,pgCpuUsec:100000,
    pgUserCpuUsec:80000,pgSystemCpuUsec:20000,oppCpuClockTicksPerSecond:100,
    oppCpuUsec:100000,oppAndPostgresCpuUsec:200000};
  const precisionBaseline={...precisionRecord,executionProfile:{name:"auto"}};
  const precisionCandidate={...precisionRecord,commit:b,serverSchedulerCpuNsDelta:90000000};
  for(let i=1;i<=4;i++){write("baseline",i,precisionBaseline);write("candidate",i,precisionCandidate);}
  const precisionRun=()=>spawnSync(process.execPath,[script,dir,a,b,"32","scheduler-precision"],{encoding:"utf8",timeout:10000});
  r=precisionRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.comparison,"scheduler-precision");
  assert.equal(report.requestsPerRun,6144);
  assert.ok(Math.abs(report.diagnosticMetrics.serverSchedulerCpuNsDelta.pairedChangePct+10)<1e-9);
  assert.ok(Math.abs(report.diagnosticMetrics.stableThreadsAndPostgresCpuUsec.pairedChangePct+5)<1e-9);
  for(const patch of [{serverSchedulerCpuNsDelta:undefined},{serverSchedulerCpuNsDelta:0},{serverStableThreadCount:0},{pgCpuUsec:undefined}]){
    write("candidate",3,{...precisionCandidate,...patch});
    assert.notEqual(precisionRun().status,0,"Incomplete scheduler precision pair must fail");
  }
  for(let i=1;i<=4;i++){write("baseline",i,precisionRecord);write("candidate",i,precisionCandidate);}
  const nativePrecisionRun=()=>spawnSync(process.execPath,[script,dir,a,b,"32","native-precision"],{encoding:"utf8",timeout:10000});
  r=nativePrecisionRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.comparison,"native-precision");
  write("baseline",2,precisionBaseline);
  assert.notEqual(nativePrecisionRun().status,0,"Native precision must reject historical profile");
  const singleBaseline={...precisionBaseline,executionProfile:{name:"auto",requestedOverrides:{}}};
  const singleCandidate={...precisionCandidate,executionProfile:{name:"single-handler",requestedOverrides:{
    OPENPROOF_EXPERIMENTAL_REACTOR_THREADS:"1",OPENPROOF_EXPERIMENTAL_HANDLER_THREADS:"1",OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS:"1"}}};
  for(let i=1;i<=4;i++){write("baseline",i,singleBaseline);write("candidate",i,singleCandidate);}
  const singleRun=()=>spawnSync(process.execPath,[script,dir,a,b,"32","single-handler-historical-precision"],{encoding:"utf8",timeout:10000});
  r=singleRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.comparison,"single-handler-historical-precision");
  assert.notEqual(precisionRun().status,0,"Cannot mislabel single-handler as minimal");
  write("candidate",3,{...singleCandidate,executionProfile:{...singleCandidate.executionProfile,requestedOverrides:{...singleCandidate.executionProfile.requestedOverrides,OPENPROOF_EXPERIMENTAL_HANDLER_THREADS:"2"}}});
  assert.notEqual(singleRun().status,0,"Incorrect override must fail");
  write("candidate",3,singleCandidate);
  write("baseline",2,{...singleBaseline,executionProfile:{name:"auto",requestedOverrides:{OPENPROOF_EXPERIMENTAL_HANDLER_THREADS:"1"}}});
  assert.notEqual(singleRun().status,0,"Historical control must remain auto");
  const fixtureCpuMetrics={requests:6144,wallMs:1000,userCpuUsec:900000,systemCpuUsec:100000,
    cpuUsec:1000000,loopActiveMs:900,loopIdleMs:100,loopUtilization:.9};
  for(let i=1;i<=4;i++){
    write("baseline",i,{...singleBaseline,fixtureCpuMetrics});
    write("candidate",i,{...singleCandidate,fixtureCpuMetrics});
  }
  const fixtureRun=()=>spawnSync(process.execPath,[script,dir,a,b,"32","single-handler-historical-precision"],{
    encoding:"utf8",timeout:10000,env:{...process.env,OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC:"1"}});
  r=fixtureRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.fixtureCpuComparison.cpuUsec.pairedChangePct,0);
  write("candidate",3,singleCandidate);
  assert.notEqual(fixtureRun().status,0,"Partial fixture measurement must fail");
  assert.notEqual(singleRun().status,0,"Unexpected partial fixture evidence must fail");
  const splitRecord={fixtureCpuMetrics,splitEdgeCpuMetrics:fixtureCpuMetrics,fixtureTopology:"split-tls-edge-worker"};
  for(let i=1;i<=4;i++){
    write("baseline",i,{...singleBaseline,...splitRecord});
    write("candidate",i,{...singleCandidate,...splitRecord});
  }
  const splitRun=()=>spawnSync(process.execPath,[script,dir,a,b,"32","single-handler-historical-precision"],{
    encoding:"utf8",timeout:10000,env:{...process.env,OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC:"1",OPENPROOF_E2E_SPLIT_TLS_EDGE:"1"}});
  r=splitRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.fixtureTopology,"split-tls-edge-worker");
  assert.equal(report.splitEdgeCpuComparison.cpuUsec.pairedChangePct,0);
  assert.notEqual(fixtureRun().status,0,"Alternate topology must not be mixed");
  write("candidate",3,{...singleCandidate,fixtureCpuMetrics});
  assert.notEqual(splitRun().status,0,"Partial split evidence must fail");
  const cpuPartition={client:[0],edge:[1],opp:[2],pg:[3]};
  const partitionRecord={...splitRecord,fixtureTopology:"cpu-partitioned-split-edge",cpuPartition};
  for(let i=1;i<=4;i++){
    write("baseline",i,{...singleBaseline,...partitionRecord});
    write("candidate",i,{...singleCandidate,...partitionRecord});
  }
  const partitionRun=()=>spawnSync(process.execPath,[script,dir,a,b,"32","single-handler-historical-precision"],{
    encoding:"utf8",timeout:10000,env:{...process.env,OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC:"1",
      OPENPROOF_E2E_SPLIT_TLS_EDGE:"1",OPENPROOF_E2E_CPU_PARTITION:JSON.stringify(cpuPartition)}});
  r=partitionRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.fixtureTopology,"cpu-partitioned-split-edge");
  assert.deepEqual(report.cpuPartition,cpuPartition);
  assert.notEqual(splitRun().status,0,"Partitioned results are not unpinned results");
  write("candidate",3,{...singleCandidate,...partitionRecord,cpuPartition:{...cpuPartition,pg:[4]}});
  assert.notEqual(partitionRun().status,0,"CPU budgets must agree on both sides");
  const openRecord={...partitionRecord,benchmark:"openproof-isolated-e2e-open-loop",concurrency:128,warmupRequests:258,
    requestsPerSecond:600,openLoop:{offeredRate:600,elapsedMs:10240,maxInFlight:32,
      dispatchLag:{p50Ms:1,p95Ms:2,p99Ms:3},service:{p50Ms:1,p95Ms:2,p99Ms:3}}};
  // These are synthetic schema tests, never benchmark evidence.
  for(let i=1;i<=4;i++){
    write("baseline",i,{...singleBaseline,...openRecord,commit:a,executionProfile:singleBaseline.executionProfile});
    write("candidate",i,{...singleCandidate,...openRecord});
  }
  const openRun=()=>spawnSync(process.execPath,[script,dir,a,b,"128","single-handler-historical-open-loop"],{
    encoding:"utf8",timeout:10000,env:{...process.env,OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC:"1",
      OPENPROOF_E2E_SPLIT_TLS_EDGE:"1",OPENPROOF_E2E_CPU_PARTITION:JSON.stringify(cpuPartition),OPENPROOF_E2E_OPEN_LOOP_RATE:"600"}});
  r=openRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.openLoopComparison.offeredRate,600);
  assert.equal(report.openLoopComparison.delivery.candidate.meetsOfferedRate,true);
  assert.notEqual(partitionRun().status,0,"Open-loop evidence cannot be relabeled");
  write("candidate",3,{...singleCandidate,...openRecord,openLoop:{...openRecord.openLoop,offeredRate:900}});
  assert.notEqual(openRun().status,0,"Offered rates must match");
  const admissionProfile={name:"single-handler-admission-128",requestedOverrides:{
    ...singleCandidate.executionProfile.requestedOverrides,OPENPROOF_EXPERIMENTAL_PENDING_HANDLERS:"128"}};
  for(let i=1;i<=4;i++)write("candidate",i,{...singleCandidate,...openRecord,executionProfile:admissionProfile});
  const admissionRun=()=>spawnSync(process.execPath,[script,dir,a,b,"128","single-handler-historical-open-loop"],{
    encoding:"utf8",timeout:10000,env:{...process.env,OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC:"1",
      OPENPROOF_E2E_SPLIT_TLS_EDGE:"1",OPENPROOF_E2E_CPU_PARTITION:JSON.stringify(cpuPartition),OPENPROOF_E2E_OPEN_LOOP_RATE:"600",OPENPROOF_E2E_ADMISSION_128:"1"}});
  r=admissionRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.admissionProfile,"single-handler-admission-128");
  assert.notEqual(openRun().status,0,"Different admission budgets require explicit profile");
  write("candidate",3,{...singleCandidate,...openRecord});
  assert.notEqual(admissionRun().status,0,"Admission profile must match every pair");
  const persistentRecord={...openRecord,benchmark:"openproof-isolated-persistent-tls-open-loop",
    fixtureTopology:"cpu-partitioned-persistent-tls",connectionMetrics:{
      clientToEdge:{assignments:6144,distinctSockets:24,firstSeenSockets:24,reusedAssignments:6120},
      edgeToOpp:{assignments:6144,distinctSockets:6144,firstSeenSockets:6144,reusedAssignments:0}}};
  for(let i=1;i<=4;i++){
    write("baseline",i,{...singleBaseline,...persistentRecord,commit:a,executionProfile:singleBaseline.executionProfile});
    write("candidate",i,{...singleCandidate,...persistentRecord,executionProfile:admissionProfile});
  }
  const persistentRun=()=>spawnSync(process.execPath,[script,dir,a,b,"128","single-handler-historical-open-loop"],{
    encoding:"utf8",timeout:10000,env:{...process.env,OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC:"1",
      OPENPROOF_E2E_SPLIT_TLS_EDGE:"1",OPENPROOF_E2E_CPU_PARTITION:JSON.stringify(cpuPartition),
      OPENPROOF_E2E_OPEN_LOOP_RATE:"600",OPENPROOF_E2E_ADMISSION_128:"1",OPENPROOF_E2E_PERSISTENT_TLS:"1"}});
  r=persistentRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.fixtureTopology,"cpu-partitioned-persistent-tls");
  assert.notEqual(admissionRun().status,0,"Persistent TLS cannot be relabeled as original fixture");
  write("candidate",3,{...singleCandidate,...persistentRecord,executionProfile:admissionProfile,
    connectionMetrics:{...persistentRecord.connectionMetrics,clientToEdge:persistentRecord.connectionMetrics.edgeToOpp}});
  assert.notEqual(persistentRun().status,0,"Require actual TLS socket reuse");
  const directRecord={...openRecord,benchmark:"openproof-isolated-direct-engine-open-loop",
    fixtureTopology:"cpu-partitioned-direct-engine",
    connectionMetrics:{clientToOpp:singleCandidate.connectionMetrics.edgeToOpp}};
  delete directRecord.splitEdgeCpuMetrics;
  delete directRecord.edgePhaseMetrics;
  for(let i=1;i<=4;i++){
    const baseline={...singleBaseline,...directRecord,commit:a,executionProfile:singleBaseline.executionProfile};
    const candidate={...singleCandidate,...directRecord,executionProfile:admissionProfile};
    for(const r of [baseline,candidate]){delete r.splitEdgeCpuMetrics;delete r.edgePhaseMetrics;}
    write("baseline",i,baseline);write("candidate",i,candidate);
  }
  const directRun=()=>spawnSync(process.execPath,[script,dir,a,b,"128","single-handler-historical-open-loop"],{
    encoding:"utf8",timeout:10000,env:{...process.env,OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC:"1",
      OPENPROOF_E2E_SPLIT_TLS_EDGE:"1",OPENPROOF_E2E_CPU_PARTITION:JSON.stringify(cpuPartition),
      OPENPROOF_E2E_OPEN_LOOP_RATE:"600",OPENPROOF_E2E_ADMISSION_128:"1",OPENPROOF_E2E_DIRECT_ENGINE:"1"}});
  r=directRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.fixtureTopology,"cpu-partitioned-direct-engine");
  assert.ok(report.connectionMetrics.clientToOpp);
  assert.equal(report.splitEdgeCpuComparison,undefined);
  assert.notEqual(admissionRun().status,0,"Direct measurements cannot be relabeled as TLS evidence");
  write("candidate",3,{...singleCandidate,...directRecord,executionProfile:admissionProfile,splitEdgeCpuMetrics:fixtureCpuMetrics});
  assert.notEqual(directRun().status,0,"Direct measurement must not report nonexistent TLS phases");
  const mutationRecord={...singleCandidate,benchmark:"openproof-isolated-e2e-mixed-mutation",
    routes:singleCandidate.routes.map(r=>r.name==="discovery"?{...r,name:"profile-mutation"}:r)};
  for(let i=1;i<=4;i++){write("baseline",i,{...mutationRecord,commit:a});write("candidate",i,mutationRecord);}
  const mutationRun=()=>spawnSync(process.execPath,[script,dir,a,b,"32","single-handler-native-mutation"],{
    encoding:"utf8",timeout:10000,env:{...process.env,OPENPROOF_E2E_MIXED_MUTATION:"1"}});
  r=mutationRun();assert.equal(r.status,0,r.stderr);
  report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
  assert.equal(report.benchmark,"openproof-isolated-e2e-mixed-mutation");
  assert.equal(report.comparison,"single-handler-native-mutation");
  assert.ok(report.routes["profile-mutation"]);
  assert.notEqual(singleRun().status,0,"Mutation cannot qualify historical read gate");
  write("candidate",3,{...mutationRecord,executionProfile:{name:"single-handler",requestedOverrides:{}}});
  assert.notEqual(mutationRun().status,0,"Exact profile required on both sides");
  console.log("Mixed-read paired-report regression: PASSED");
} finally {fs.rmSync(dir,{recursive:true,force:true});}
