import assert from "node:assert/strict";
import test from "node:test";
import {profileTrial,compareProfiles} from "../../scripts/ci/summarize-cpu-profile.mjs";
import {profiles} from "../../scripts/ci/executor-profiles.mjs";
const sha="a".repeat(40);
const record={commit:sha,benchmark:"openproof-isolated-e2e-gperftools-diagnostic",requests:6144,
 normalizedResponseChecks:6144,concurrency:1,warmupRequests:66,executionProfile:{name:"auto",requestedOverrides:{}},
 routes:["readiness","discovery","jwks","userinfo","protected-proxy","introspection"].map(name=>({name,requests:1024}))};
const a="Total: 1000 samples\n  600 60.0% 60.0%  700 70.0% epoll_ctl\n  300 30.0% 90.0%  300 30.0% symbol_a\n";
const b="Total: 2000 samples\n  600 30.0% 30.0%  800 40.0% epoll_ctl\n  700 35.0% 65.0%  900 45.0% symbol_b\n";
test("compare normalized absolute samples, not percentage shares or missing symbols",()=>{
 const first=profileTrial(record,a,sha,1,"baseline");
 const second=profileTrial({...record,executionProfile:{name:"minimal",requestedOverrides:{...profiles.minimal}}},b,sha,1,"candidate");
 const summary=compareProfiles(first,second);
 assert.equal(summary.common.length,1);
 assert.equal(summary.common[0].symbol,"epoll_ctl");
 assert.equal(summary.common[0].flatDelta,0);
 assert.equal(summary.baselineOnlyReported[0].symbol,"symbol_a");
 assert.equal(summary.candidateOnlyReported[0].symbol,"symbol_b");
 assert.equal(summary.candidateSamplesPer1000,2*summary.baselineSamplesPer1000);
});
test("reject wrong commit, load, response count, route or profile",()=>{
 for (const invalid of [{commit:"b".repeat(40)},{requests:6143},{normalizedResponseChecks:6143},
  {warmupRequests:0},{concurrency:32},{executionProfile:{name:"minimal",requestedOverrides:{...profiles.minimal}}},{routes:record.routes.slice(1)}])
  assert.throws(()=>profileTrial({...record,...invalid},a,sha,1,"baseline"));
});
test("reject inconsistent or ambiguous histogram",()=>{
 for (const invalid of [a.replace("700 70.0%","500 50.0%"),
  a.replace("300 30.0%","500 50.0%").replace("300 30.0% symbol_a","500 50.0% symbol_a"),
  a.replace("symbol_a","epoll_ctl")])
  assert.throws(()=>profileTrial(record,invalid,sha,1,"baseline"));
});

test("C8 profile validates exact executor overrides",()=>{
 const candidate={...record,concurrency:8,executionProfile:{name:"minimal",requestedOverrides:{...profiles.minimal}}};
 assert.equal(profileTrial(candidate,b,sha,8,"candidate").requests,6144);
 assert.throws(()=>profileTrial({...candidate,executionProfile:{name:"minimal",requestedOverrides:{...profiles.minimal,OPENPROOF_EXPERIMENTAL_HANDLER_THREADS:"1"}}},b,sha,8,"candidate"));
});
