import assert from "node:assert/strict";
import { test } from "node:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { profiles,admissionProfile,requestedExecutionProfile } from "./ci/executor-profiles.mjs";

const commit="a".repeat(40);
const routes=["readiness","discovery","jwks","userinfo","protected-proxy","introspection"];
const script=path.resolve(import.meta.dirname,"summarize-executor-profiles.mjs");
const integratedMatrix=fs.readFileSync(path.resolve(import.meta.dirname,"ci/run-integrated-native-matrix.sh"),"utf8");
test("requested profile verifies exact overrides and default remains absent",()=>{
  assert.equal(requestedExecutionProfile({}),undefined);
  for(const [name,overrides] of Object.entries(profiles))
    assert.deepEqual(requestedExecutionProfile({OPENPROOF_E2E_EXECUTION_PROFILE:name,...overrides}),
      {name,requestedOverrides:overrides});
  assert.throws(()=>requestedExecutionProfile({OPENPROOF_E2E_EXECUTION_PROFILE:"two"}));
  assert.throws(()=>requestedExecutionProfile({OPENPROOF_E2E_EXECUTION_PROFILE:"compact",
    ...profiles.compact, OPENPROOF_EXPERIMENTAL_REACTOR_THREADS:"1"}));
  assert.throws(()=>requestedExecutionProfile({OPENPROOF_E2E_EXECUTION_PROFILE:"minimal",
    ...profiles.minimal, OPENPROOF_EXPERIMENTAL_CPU_BUDGET:"1"}));
  assert.throws(()=>requestedExecutionProfile({OPENPROOF_E2E_EXECUTION_PROFILE:"auto",
    OPENPROOF_EXPERIMENTAL_REACTOR_THREADS:"2"}));
  assert.throws(()=>requestedExecutionProfile({OPENPROOF_E2E_EXECUTION_PROFILE:"constructor"}));
  assert.deepEqual(requestedExecutionProfile({OPENPROOF_E2E_EXECUTION_PROFILE:"single-handler-admission-128",...admissionProfile}),
    {name:"single-handler-admission-128",requestedOverrides:admissionProfile});
  for(const name of Object.keys(profiles)) assert.throws(()=>requestedExecutionProfile({
    OPENPROOF_E2E_EXECUTION_PROFILE:name,...profiles[name],OPENPROOF_EXPERIMENTAL_PENDING_HANDLERS:"128"}));
  assert.throws(()=>requestedExecutionProfile({OPENPROOF_E2E_EXECUTION_PROFILE:"single-handler-admission-128",
    ...admissionProfile,OPENPROOF_EXPERIMENTAL_PENDING_HANDLERS:"64"}));
});
test("128-way historical prepared candidate uses matching bounded admission",()=>{
  assert.match(integratedMatrix,/if \[\[ "\$mode" == postgres-cpu && "\$concurrency" == 128 \]\]; then[\s\S]*?OPENPROOF_E2E_EXECUTION_PROFILE=single-handler-admission-128[\s\S]*?OPENPROOF_EXPERIMENTAL_PENDING_HANDLERS=128/);
});

test("paired profile summary rejects stale/mislabeled records and preserves percent semantics",()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"opp-executor-profile-test-"));
  try{
    const row=(name,trial)=>({
      benchmark:"openproof-isolated-e2e-mixed-read",commit,requests:600,concurrency:24,
      executionProfile:{name,requestedOverrides:profiles[name]},
      requestsPerSecond:name==="auto"?100:trial===1?110:120,
      p50Ms:10,p95Ms:20,p99Ms:30,serverCpuTicksDelta:0,serverRssKiBEnd:1000,
      serverStableThreadCount:name==="auto"?26:12,
      serverVoluntaryContextSwitchesDelta:100,serverInvoluntaryContextSwitchesDelta:5,
      routes:routes.map(name=>({name,requests:100,p50Ms:10,p95Ms:20,p99Ms:30})),
    });
    const write=(name,trial,r)=>fs.writeFileSync(path.join(dir,name+"-"+trial+".json"),JSON.stringify(r));
    for(const name of Object.keys(profiles)) for(const trial of [1,2])write(name,trial,row(name,trial));
    const run=()=>spawnSync(process.execPath,[script,dir,commit],{encoding:"utf8"});
    const good=run();
    assert.equal(good.status,0,good.stderr);
    const report=JSON.parse(fs.readFileSync(path.join(dir,"summary.json"),"utf8"));
    assert.ok(Math.abs(report.comparisons.two.metrics.requestsPerSecond.pairedChangePct-15)<1e-9);
    assert.equal(report.comparisons.two.metrics.serverCpuTicksDelta.pairedChangePct,null);
    assert.equal(report.comparisons.two.diagnostics.serverStableThreadCount.profileMedian,12);
    assert.deepEqual(report.comparisons.compact.requestedOverrides,profiles.compact);
    assert.deepEqual(report.comparisons.minimal.requestedOverrides,profiles.minimal);
    assert.equal(report.comparisons.minimal.diagnostics.serverStableThreadCount.profileMedian,12);
    assert.equal(report.qualified,false);
    const original=row("two",1);
    for(const invalid of [{...original,commit:"b".repeat(40)},
      {...original,executionProfile:{name:"auto",requestedOverrides:{}}},
      {...original,routes:original.routes.slice(1)}]){
      write("two",1,invalid);
      assert.notEqual(run().status,0);
    }
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
