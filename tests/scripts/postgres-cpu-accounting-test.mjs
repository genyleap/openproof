import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {parseCpuStat,pgCpuConfig,readPgCpu,pgCpuDelta} from "../../scripts/ci/postgres-cpu-accounting.mjs";
const group="/system.slice/system-postgresql.slice/postgresql@16-main.service";
const databaseName="opp_e2e_int_123_1_32_1_baseline";
const env={GITHUB_ACTIONS:"true",RUNNER_ENVIRONMENT:"github-hosted",
  OPENPROOF_E2E_PG_CPU_DIAGNOSTIC:"1",OPENPROOF_E2E_PG_CPU_PID:"123",
  OPENPROOF_E2E_CPU_CLK_TCK:"100",OPENPROOF_E2E_PG_CPU_CGROUP:group,
  OPENPROOF_E2E_POSTGRES:"postgresql://127.0.0.1:5432/"+databaseName,
  OPENPROOF_E2E_METRICS_FILE:"fixture.json"};
test("opt-in accounting rejects unsafe environments or wrong service",()=>{
  assert.equal(pgCpuConfig({},databaseName),null);
  assert.deepEqual(pgCpuConfig(env,databaseName),{pid:123,clockTicks:100,group});
  for(const changes of [{GITHUB_ACTIONS:"false"},{RUNNER_ENVIRONMENT:"self-hosted"},
    {OPENPROOF_E2E_PG_CPU_CGROUP:"/"},{OPENPROOF_E2E_CPU_CLK_TCK:"0"},
    {OPENPROOF_E2E_PG_CPU_PID:"1"},{OPENPROOF_E2E_HOLD_OPEN:"1"},
    {OPENPROOF_E2E_POSTGRES:"postgresql://example.test:5432/"+databaseName}])
    assert.throws(()=>pgCpuConfig({...env,...changes},databaseName));
  assert.throws(()=>pgCpuConfig(env,"openproof_e2e"));
  const routeName="opp_e2e_route_123_1_1_2_candidate";
  const routeEnv={...env,OPENPROOF_E2E_ISOLATED_ROUTE:"discovery",
    OPENPROOF_E2E_POSTGRES:"postgresql://127.0.0.1:5432/"+routeName};
  assert.equal(pgCpuConfig(routeEnv,routeName).allowIdle,true);
  assert.throws(()=>pgCpuConfig({...routeEnv,OPENPROOF_E2E_ISOLATED_ROUTE:"jwks"},routeName));
  assert.throws(()=>pgCpuConfig({...routeEnv,OPENPROOF_E2E_ISOLATED_ROUTE:undefined},routeName));
});
test("required counters are unique nonnegative safe integers",()=>{
  assert.deepEqual(parseCpuStat("usage_usec 30\nuser_usec 20\nsystem_usec 10\nnr_periods 2\n"),
    {usage_usec:30,user_usec:20,system_usec:10});
  for(const raw of ["usage_usec 30\nuser_usec 20","usage_usec 30\nusage_usec 31\nuser_usec 20\nsystem_usec 10",
    "usage_usec -30\nuser_usec 20\nsystem_usec 10","usage_usec 9007199254740993\nuser_usec 20\nsystem_usec 10"])
    assert.throws(()=>parseCpuStat(raw));
});
test("snapshot verifies service identity and rejects restart/counter reset",()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),"openproof-pg-cpu-test-"));
  const proc=path.join(root,"proc"),cg=path.join(root,"cg");
  const procDir=path.join(proc,"123"),groupDir=path.join(cg,group);
  try {
    fs.mkdirSync(procDir,{recursive:true});fs.mkdirSync(groupDir,{recursive:true});
    const setStart=n=>fs.writeFileSync(path.join(procDir,"stat"),"123 (postgres) S "+"0 ".repeat(18)+n+" 0\n");
    const setCpu=(u,a,b)=>fs.writeFileSync(path.join(groupDir,"cpu.stat"),"usage_usec "+u+"\nuser_usec "+a+"\nsystem_usec "+b+"\n");
    setStart(10);setCpu(100,60,40);
    fs.writeFileSync(path.join(procDir,"cgroup"),"0::"+group+"\n");
    const config=pgCpuConfig(env,databaseName),before=readPgCpu(config,proc,cg);
    setCpu(300,210,90);
    const after=readPgCpu(config,proc,cg);
    assert.deepEqual(pgCpuDelta(config,before,after,2),
      {pgCpuUsec:200,pgUserCpuUsec:150,pgSystemCpuUsec:50,oppCpuClockTicksPerSecond:100,
       oppCpuUsec:20000,oppAndPostgresCpuUsec:20200});
    assert.throws(()=>pgCpuDelta(config,after,before,2));
    assert.throws(()=>pgCpuDelta(config,before,before,2));
    assert.equal(pgCpuDelta({...config,allowIdle:true},before,before,2).pgCpuUsec,0);
    assert.throws(()=>pgCpuDelta(config,before,after,undefined));
    setStart(11);
    assert.throws(()=>pgCpuDelta(config,before,readPgCpu(config,proc,cg),2));
    fs.writeFileSync(path.join(procDir,"cgroup"),"0::/other\n");
    assert.throws(()=>readPgCpu(config,proc,cg));
  } finally {fs.rmSync(root,{recursive:true,force:true});}
});
