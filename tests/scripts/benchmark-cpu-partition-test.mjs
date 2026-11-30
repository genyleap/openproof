import assert from "node:assert/strict";
import {test} from "node:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {parseCpuList,planPartition,validatePartition,cpuMask,assertTaskAffinity,assertPgPartition} from "../../scripts/ci/benchmark-cpu-partition.mjs";
test("partition is deterministic, disjoint and rejects insufficient resources",()=>{
  assert.deepEqual(parseCpuList("2-3,8,12-14"),[2,3,8,12,13,14]);
  const plan={client:[2],edge:[3],opp:[8,12,13],pg:[14]};
  assert.deepEqual(planPartition("2-3,8,12-14"),plan);
  assert.deepEqual(validatePartition(plan),plan);
  for(const mask of ["","1-0","2,2","1-3,3","1,abc","1,70000","1-3"]){
    assert.throws(()=>planPartition(mask));
  }
  assert.throws(()=>validatePartition({...plan,pg:[3]}));
  assert.throws(()=>validatePartition({...plan,opp:[]}));
});
test("all task masks and effective PG cgroup mask must agree",()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"opp-cpu-partition-"));
  try{
    for(const tid of ["123","124"]){
      const task=path.join(dir,"123","task",tid);
      fs.mkdirSync(task,{recursive:true});
      fs.writeFileSync(path.join(task,"status"),"Cpus_allowed_list: 8,12-13\n");
    }
    assert.deepEqual(cpuMask("Cpus_allowed_list: 8,12-13\n"),[8,12,13]);
    assertTaskAffinity(123,[8,12,13],dir);
    fs.writeFileSync(path.join(dir,"123/task/124/status"),"Cpus_allowed_list: 3\n");
    assert.throws(()=>assertTaskAffinity(123,[8,12,13],dir));
    const group="/system.slice/postgresql@16-main.service";
    fs.mkdirSync(dir+group,{recursive:true});
    fs.writeFileSync(dir+group+"/cpuset.cpus.effective","14\n");
    assertPgPartition(group,[14],dir);
    assert.throws(()=>assertPgPartition(group,[13],dir));
    assert.throws(()=>assertPgPartition("/other.service",[14],dir));
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
