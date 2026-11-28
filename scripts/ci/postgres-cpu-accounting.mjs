// Diagnostic only. Linux cgroup v2 includes PostgreSQL worker/background
// CPU even when an individual backend exits between snapshots.
// Never export service paths, process identifiers or raw procfs data.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

function integer(s) {
  assert.match(s ?? "", /^\d+$/);
  const n=Number(s);
  assert.ok(Number.isSafeInteger(n), "counter outside safe integer range");
  return n;
}

export function parseCpuStat(raw) {
  const values=new Map();
  for (const line of raw.trim().split("\n")) {
    const fields=line.trim().split(/\s+/);
    assert.equal(fields.length,2,"invalid CPU accounting field");
    assert.ok(!values.has(fields[0]),"duplicate CPU accounting field");
    values.set(fields[0],integer(fields[1]));
  }
  return Object.fromEntries(["usage_usec","user_usec","system_usec"].map(k=>{
    assert.ok(values.has(k),"missing CPU accounting field");
    return [k,values.get(k)];
  }));
}

export function pgCpuConfig(env, databaseName) {
  if (env.OPENPROOF_E2E_PG_CPU_DIAGNOSTIC===undefined) return null;
  assert.equal(env.OPENPROOF_E2E_PG_CPU_DIAGNOSTIC,"1");
  assert.equal(env.GITHUB_ACTIONS,"true");
  assert.equal(env.RUNNER_ENVIRONMENT,"github-hosted");
  const route=env.OPENPROOF_E2E_ISOLATED_ROUTE;
  const routes=["readiness","discovery","jwks","userinfo","protected-proxy","introspection"];
  if (route===undefined) {
    assert.match(databaseName,/^opp_e2e_int_\d+_\d+_(?:1|32)_[1-4]_(?:baseline|candidate)$/);
  } else {
    const ordinal=routes.indexOf(route);
    assert.ok(ordinal>=0,"unknown isolated route");
    assert.match(databaseName,new RegExp("^opp_e2e_route_\\d+_\\d+_"+ordinal+"_[12]_(?:baseline|candidate)$"));
  }
  const pid=integer(env.OPENPROOF_E2E_PG_CPU_PID);
  const clockTicks=integer(env.OPENPROOF_E2E_CPU_CLK_TCK);
  const group=env.OPENPROOF_E2E_PG_CPU_CGROUP;
  assert.ok(pid>1 && clockTicks>0 && clockTicks<=1000000);
  assert.match(group??"",/^\/system\.slice\/(?:system-postgresql\.slice\/)?postgresql@16-main\.service$/);
  const database=new URL(env.OPENPROOF_E2E_POSTGRES);
  assert.equal(database.protocol,"postgresql:");
  assert.equal(database.hostname,"127.0.0.1");
  assert.equal(database.port,"5432");
  assert.equal(database.pathname,"/"+databaseName);
  assert.equal(database.search,"");
  assert.ok(env.OPENPROOF_E2E_METRICS_FILE);
  assert.notEqual(env.OPENPROOF_E2E_HOLD_OPEN,"1");
  return {pid,clockTicks,group,
    ...(route===undefined?{}:{allowIdle:route==="discovery"||route==="jwks"})};
}

export function readPgCpu(config, procRoot="/proc", cgroupRoot="/sys/fs/cgroup") {
  const base=path.join(procRoot,String(config.pid));
  const groupDir=path.join(cgroupRoot,config.group);
  const identity=()=>{
    const raw=fs.readFileSync(path.join(base,"stat"),"utf8");
    const end=raw.lastIndexOf(")");
    assert.ok(end>0);
    const start=integer(raw.slice(end+1).trim().split(/\s+/)[19]);
    assert.ok(start>0);
    assert.equal(fs.readFileSync(path.join(base,"cgroup"),"utf8").trim(),"0::"+config.group);
    const stat=fs.statSync(groupDir,{bigint:true});
    assert.ok(stat.isDirectory());
    return [String(start),String(stat.dev),String(stat.ino)].join(":");
  };
  const before=identity();
  const counters=parseCpuStat(fs.readFileSync(path.join(groupDir,"cpu.stat"),"utf8"));
  assert.equal(identity(),before,"PostgreSQL accounting identity changed during snapshot");
  return {identity:before,counters};
}

export function pgCpuDelta(config,before,after,oppTicks) {
  assert.equal(before.identity,after.identity,"PostgreSQL accounting identity changed");
  assert.ok(Number.isSafeInteger(oppTicks)&&oppTicks>=0,"missing OPP CPU accounting");
  const delta=key=>{
    const n=after.counters[key]-before.counters[key];
    assert.ok(Number.isSafeInteger(n)&&n>=0,"CPU accounting counter regressed");
    return n;
  };
  const pgCpuUsec=delta("usage_usec");
  const pgUserCpuUsec=delta("user_usec");
  const pgSystemCpuUsec=delta("system_usec");
  assert.ok(pgCpuUsec>0 || (config.allowIdle && pgUserCpuUsec===0 && pgSystemCpuUsec===0),"empty PostgreSQL CPU measurement");
  // Kernel counters are independently quantized; do not force exact equality.
  const oppCpuUsec=oppTicks*1_000_000/config.clockTicks;
  return {pgCpuUsec,pgUserCpuUsec,pgSystemCpuUsec,
    oppCpuClockTicksPerSecond:config.clockTicks,oppCpuUsec,
    oppAndPostgresCpuUsec:oppCpuUsec+pgCpuUsec};
}
