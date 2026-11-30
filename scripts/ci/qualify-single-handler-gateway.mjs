// Explicit isolated real TCP test. Same binary and delayed upstream workload
// under both profiles; never against a deployed service or database.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {spawnSync} from "node:child_process";
import {pathToFileURL} from "node:url";
import {profiles} from "./executor-profiles.mjs";

export const loads=[24,48];
export const pairCount=5;
export const requests=600;
export const delayMs=50;
const median=values=>[...values].sort((a,b)=>a-b)[Math.floor(values.length/2)];
export function summarizePairs(pairs,commit,concurrency) {
  assert.match(commit,/^[a-f0-9]{40}$/);
  assert.ok(loads.includes(concurrency));
  assert.equal(pairs.length,pairCount);
  const metrics=["requestsPerSecond","p50Ms","p95Ms","p99Ms","serverCpuTicksDelta"];
  const changes=Object.fromEntries(metrics.map(k=>[k,[]]));
  for(const [baseline,candidate] of pairs) {
    for(const [row,name] of [[baseline,"minimal"],[candidate,"single-handler"]]) {
      assert.equal(row.benchmark,"openproof-gateway-actual-tcp-delayed-upstream");
      assert.equal(row.commit,commit);
      assert.equal(row.requests,requests);
      assert.equal(row.concurrency,concurrency);
      assert.equal(row.upstreamDelayMs,delayMs);
      assert.equal(row.metricsEnabled,true);
      assert.equal(row.errors,0);
      assert.deepEqual(row.executionProfile,{name,requestedOverrides:profiles[name]});
      for(const k of metrics) assert.ok(Number.isFinite(row[k]) && row[k]>0,k);
      assert.ok(Number.isSafeInteger(row.serverCpuTicksDelta));
      assert.ok(row.p50Ms<=row.p95Ms && row.p95Ms<=row.p99Ms);
    }
    for(const k of metrics) changes[k].push(100*(candidate[k]/baseline[k]-1));
  }
  return {commit,concurrency,requestsPerRun:requests,pairCount,upstreamDelayMs:delayMs,
    results:Object.fromEntries(metrics.map(k=>[k,{medianPct:median(changes[k]),
      rangePct:[Math.min(...changes[k]),Math.max(...changes[k])]}])),
    // Do not trade away delayed-I/O throughput or tail latency for CPU.
    delayedIoGuard:Math.min(...changes.requestsPerSecond)>=-5 &&
      Math.max(...changes.p99Ms)<=5,
    caveat:"Controlled public TCP proxy only; not protected-route or production qualification."};
}

function main(binary,output) {
  assert.equal(process.env.GITHUB_ACTIONS,"true");
  assert.equal(process.env.RUNNER_ENVIRONMENT,"github-hosted");
  const commit=process.env.GITHUB_SHA;
  assert.match(commit,/^[a-f0-9]{40}$/);
  binary=path.resolve(binary);
  output=path.resolve(output);
  fs.mkdirSync(output);
  const digest=()=>crypto.createHash("sha256").update(fs.readFileSync(binary)).digest("hex");
  const binarySha256=digest();
  const env={...process.env};
  for(const key of ["OPENPROOF_E2E_EXECUTION_PROFILE","OPENPROOF_EXPERIMENTAL_PENDING_HANDLERS",...new Set(Object.values(profiles).flatMap(Object.keys))]) delete env[key];
  const summaries=[];
  for(const concurrency of loads) {
    const directory=path.join(output,"c"+concurrency);
    fs.mkdirSync(directory);
    const pairs=[];
    for(let i=1;i<=pairCount;i++) {
      const pair={};
      for(const name of (i%2?["minimal","single-handler"]:["single-handler","minimal"])) {
        assert.equal(digest(),binarySha256,"Benchmark binary changed");
        const target=path.join(directory,name+"-"+i+".json");
        const result=spawnSync(process.execPath,[path.resolve("scripts/benchmark-gateway-upstream.mjs"),binary,target],
          {env:{...env,...profiles[name],OPENPROOF_E2E_EXECUTION_PROFILE:name,
            OPENPROOF_GATEWAY_BENCH_COMMIT:commit,OPENPROOF_GATEWAY_BENCH_REQUESTS:String(requests),
            OPENPROOF_GATEWAY_BENCH_CONCURRENCY:String(concurrency),
            OPENPROOF_GATEWAY_BENCH_DELAY_MS:String(delayMs),OPENPROOF_GATEWAY_BENCH_METRICS:"1"},
            stdio:"inherit",timeout:60000});
        assert.equal(result.status,0,"TCP benchmark failed");
        pair[name]=JSON.parse(fs.readFileSync(target,"utf8"));
      }
      pairs.push([pair.minimal,pair["single-handler"]]);
    }
    const summary=summarizePairs(pairs,commit,concurrency);
    fs.writeFileSync(path.join(directory,"summary.json"),JSON.stringify(summary,null,2)+"\n",{mode:0o600,flag:"wx"});
    summaries.push(summary);
  }
  assert.equal(digest(),binarySha256);
  const report={binarySha256,commit,validatedResponses:loads.length*pairCount*2*requests,
    delayedIoGuard:summaries.every(x=>x.delayedIoGuard),summaries};
  fs.writeFileSync(path.join(output,"qualification.json"),JSON.stringify(report,null,2)+"\n",{mode:0o600,flag:"wx"});
  console.log(JSON.stringify(report,null,2));
  if(!report.delayedIoGuard) process.exitCode=1;
}
if(process.argv[1] && import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href)
  main(...process.argv.slice(2));
