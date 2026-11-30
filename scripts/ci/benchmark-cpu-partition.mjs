// Hosted diagnostic only. Logical CPU affinity is not exclusive host ownership.
import assert from "node:assert/strict";
import fs from "node:fs";
import {execFileSync} from "node:child_process";
export function parseCpuList(value){
  assert.match(value??"",/^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$/);
  const cpus=[];
  for(const part of value.split(",")){
    const [a,b=a]=part.split("-").map(Number);
    assert.ok(Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&a>=0&&b>=a&&b<=65535);
    for(let n=a;n<=b;n++)cpus.push(n);
  }
  assert.equal(new Set(cpus).size,cpus.length);
  return cpus.sort((a,b)=>a-b);
}
export function planPartition(allowed){
  const cpus=parseCpuList(allowed);
  assert.ok(cpus.length>=4,"Need at least four available logical CPUs");
  // Use remaining CPUs for OPP; reserve one each for client, TLS edge and PG.
  return {client:[cpus[0]],edge:[cpus[1]],opp:cpus.slice(2,-1),pg:[cpus.at(-1)]};
}
export function validatePartition(plan){
  assert.deepEqual(Object.keys(plan??{}).sort(),["client","edge","opp","pg"]);
  const all=[];
  for(const role of ["client","edge","opp","pg"]){
    const cpus=plan[role];
    assert.ok(Array.isArray(cpus)&&cpus.length>0);
    assert.deepEqual(cpus,parseCpuList(cpus.join(",")));
    if(role!=="opp")assert.equal(cpus.length,1);
    all.push(...cpus);
  }
  assert.equal(new Set(all).size,all.length,"CPU partitions overlap");
  return plan;
}
export function cpuMask(status){
  const line=status.match(/^Cpus_allowed_list:\s*(\S+)$/m);
  assert.ok(line,"Missing CPU affinity");
  return parseCpuList(line[1]);
}
export function assertTaskAffinity(pid,cpus,procRoot="/proc"){
  assert.ok(Number.isSafeInteger(pid)&&pid>0);
  const dir=procRoot+"/"+pid+"/task";
  const ids=fs.readdirSync(dir);
  assert.ok(ids.length>0);
  for(const tid of ids)assert.deepEqual(cpuMask(fs.readFileSync(dir+"/"+tid+"/status","utf8")),cpus);
}
export function assertFixtureAffinity(cpus){
  const allowed=new Set(cpus);
  const dir="/proc/self/task";
  for(const tid of fs.readdirSync(dir)){
    const mask=cpuMask(fs.readFileSync(dir+"/"+tid+"/status","utf8"));
    assert.ok(mask.every(cpu=>allowed.has(cpu)),"Fixture thread escaped its CPU mask");
  }
}
export function assertThreadAffinity(cpus){
  assert.deepEqual(cpuMask(fs.readFileSync("/proc/thread-self/status","utf8")),cpus);
}
export function pinCurrentThread(cpus){
  const tid=Number(fs.readlinkSync("/proc/thread-self").split("/").at(-1));
  assert.ok(Number.isSafeInteger(tid)&&tid>0);
  execFileSync("taskset",["-pc",cpus.join(","),String(tid)],{stdio:"ignore"});
  assertThreadAffinity(cpus);
}
export function assertPgPartition(group,cpus,cgroupRoot="/sys/fs/cgroup"){
  assert.match(group,/^\/system\.slice\/(?:system-postgresql\.slice\/)?postgresql@16-main\.service$/);
  assert.deepEqual(parseCpuList(fs.readFileSync(cgroupRoot+group+"/cpuset.cpus.effective","utf8").trim()),cpus);
}
