// The disposable Node process hosts the TLS edge, clients and mock upstreams.
// Do not confuse its CPU or event-loop occupancy with OPP process CPU.
import assert from "node:assert/strict";
import process from "node:process";
import {performance} from "node:perf_hooks";
export function fixtureSnapshot(threadOnly=false) {
  return {wallMs:performance.now(),cpu:threadOnly?process.threadCpuUsage():process.cpuUsage(),loop:performance.eventLoopUtilization()};
}
export function fixtureDelta(before,after,expectedRequests) {
  assert.ok(Number.isSafeInteger(expectedRequests)&&expectedRequests>0);
  const elapsedMs=after.wallMs-before.wallMs;
  const user=after.cpu.user-before.cpu.user,system=after.cpu.system-before.cpu.system;
  const active=after.loop.active-before.loop.active,idle=after.loop.idle-before.loop.idle;
  assert.ok(Number.isFinite(elapsedMs)&&elapsedMs>0);
  assert.ok([user,system,user+system].every(v=>Number.isSafeInteger(v)&&v>=0)&&user+system>0);
  assert.ok([active,idle].every(v=>Number.isFinite(v)&&v>=0)&&active+idle>0);
  return {requests:expectedRequests,wallMs:elapsedMs,userCpuUsec:user,systemCpuUsec:system,
    cpuUsec:user+system,loopActiveMs:active,loopIdleMs:idle,loopUtilization:active/(active+idle)};
}
export function validateFixtureMetrics(m,requests) {
  assert.equal(m?.requests,requests);
  assert.ok(Number.isFinite(m.wallMs)&&m.wallMs>0);
  assert.ok([m.userCpuUsec,m.systemCpuUsec,m.cpuUsec].every(v=>Number.isSafeInteger(v)&&v>=0));
  assert.ok(m.cpuUsec>0&&m.cpuUsec===m.userCpuUsec+m.systemCpuUsec);
  assert.ok([m.loopActiveMs,m.loopIdleMs].every(v=>Number.isFinite(v)&&v>=0));
  assert.ok(m.loopActiveMs+m.loopIdleMs>0);
  assert.equal(m.loopUtilization,m.loopActiveMs/(m.loopActiveMs+m.loopIdleMs));
  return m;
}
