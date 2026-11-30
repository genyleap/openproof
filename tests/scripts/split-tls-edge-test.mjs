import assert from "node:assert/strict";
import {test} from "node:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import https from "node:https";
import {execFileSync} from "node:child_process";
import {startSplitEdge} from "../../scripts/ci/split-tls-edge.mjs";
import {cpuMask} from "../../scripts/ci/benchmark-cpu-partition.mjs";
import {validateFixtureMetrics} from "../../scripts/ci/fixture-cpu-accounting.mjs";
import {validateConnectionMetrics} from "../../scripts/ci/mixed-read-connections.mjs";
test("split event loop retains real TLS, forwarding and bounded measurement", {timeout:20000}, async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"opp-edge-test-"));
  const tlsKey=path.join(dir,"key.pem"),tlsCertificate=path.join(dir,"cert.pem");
  const upstream=http.createServer((req,res)=>{
    res.writeHead(200,{"content-type":"application/json","connection":"close"});
    res.end(JSON.stringify({host:req.headers.host,forwarded:req.headers["x-forwarded-for"],path:req.url}));
  });
  let edge;
  try{
    execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-keyout",tlsKey,"-out",tlsCertificate,
      "-days","1","-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1"],{stdio:"ignore"});
    await new Promise(resolve=>upstream.listen(0,"127.0.0.1",resolve));
    const oppPort=upstream.address().port;
    // Pin only the disposable worker (never the test runner or database).
    const edgeCpus=process.platform==="linux"?[cpuMask(fs.readFileSync("/proc/self/status","utf8"))[0]]:undefined;
    edge=await startSplitEdge({tlsKey,tlsCertificate,oppPort,frontPort:0,edgeCpus});
    const ca=fs.readFileSync(tlsCertificate);
    const request=()=>new Promise((resolve,reject)=>{
      const req=https.get({hostname:"127.0.0.1",port:edge.port,path:"/probe",ca,agent:false,timeout:3000},res=>{
        let body="";
        res.on("data",chunk=>body+=chunk);
        res.once("error",reject);
        res.once("end",()=>{
          try{assert.equal(res.statusCode,200);
            assert.equal(res.headers["strict-transport-security"],"max-age=31536000");
            assert.deepEqual(JSON.parse(body),{host:"127.0.0.1:"+oppPort,forwarded:"127.0.0.1",path:"/probe"});
            resolve();
          }catch(error){reject(error);}
        });
      });
      req.once("error",reject);
      req.once("timeout",()=>req.destroy(new Error("TLS test timeout")));
    });
    await request();
    await edge.begin(12);
    await Promise.all(Array.from({length:12},request));
    const r=await edge.finish(12);
    validateFixtureMetrics(r.cpu,12);validateConnectionMetrics(r.connectionMetrics,12);
    assert.equal(r.edgePhaseMetrics.samples,12);
    assert.equal(r.connectionMetrics.clientToEdge.distinctSockets,12);
    assert.equal(r.connectionMetrics.edgeToOpp.distinctSockets,12);
    await edge.setPort(oppPort);
    await request();
  }finally{
    try{await edge?.close();}finally{
      upstream.closeAllConnections();
      await new Promise(resolve=>upstream.close(resolve));
      fs.rmSync(dir,{recursive:true,force:true});
    }
  }
});
