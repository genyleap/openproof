import assert from "node:assert/strict";
import {test} from "node:test";
import fs from "node:fs";
const workflow=fs.readFileSync(new URL("../../.github/workflows/ci.yml",import.meta.url),"utf8");
const step=name=>{
  const start=workflow.indexOf("      - name: "+name+"\n");
  assert.ok(start>=0,name);
  return workflow.slice(start,workflow.indexOf("\n      - name:",start+1)>=0?
    workflow.indexOf("\n      - name:",start+1):undefined);
};
test("independent qualification runs only after a verified build, even when another gate fails",()=>{
  assert.match(step("Preserve verified development bundle"),/id: qualification_ready/);
  for(const name of ["Qualify single-handler delayed TCP proxy","Qualify combined mode-aware pool under authenticated mutations"]){
    const s=step(name);
    assert.match(s,/!cancelled\(\) && steps\.qualification_ready\.outcome == 'success'/);
    assert.doesNotMatch(s,/continue-on-error|&& success\(\)/);
  }
  assert.match(step("Enforce combined mixed mutation non-regression"),/!cancelled\(\) && steps\.mutation_matrix\.outcome == 'success'/);
  assert.match(step("Enforce historical efficiency objectives"),/!cancelled\(\) && steps\.historical_matrix\.outcome == 'success'/);
});
test("preserve each attempted qualification, not artifacts from skipped jobs",()=>{
  for(const [name,id] of [["Preserve single-handler delayed TCP measurements","delayed_qualification"],
    ["Preserve combined mixed mutation measurements","mutation_matrix"],["Preserve historical prepared operation efficiency matrix","historical_matrix"]]){
    const s=step(name);
    assert.ok(s.includes("steps."+id+".outcome == 'success'"));
    assert.ok(s.includes("steps."+id+".outcome == 'failure'"));
    assert.match(s,/if-no-files-found: error/);
  }
});

test("release CI and packaging use the same checked-in optimized preset",()=>{
  const presets=JSON.parse(fs.readFileSync(new URL("../../CMakePresets.json",import.meta.url),"utf8"));
  const release=presets.configurePresets.find(x=>x.name==="gcc-release");
  for(const flag of ["OPENPROOF_EXPERIMENTAL_GATEWAY_LIMITED_INLINING","OPENPROOF_EXPERIMENTAL_POSTGRES_IO_LIMITED_INLINING"]){
    assert.equal(release.cacheVariables[flag],"ON");
    for(const preset of presets.configurePresets.filter(x=>x.name!=="gcc-release"))
      assert.notEqual(preset.cacheVariables?.[flag],"ON");
    assert.doesNotMatch(workflow,new RegExp("github.head_ref[^\\n]*"+flag));
  }
  const packaging=fs.readFileSync(new URL("../../.github/workflows/release.yml",import.meta.url),"utf8");
  assert.match(workflow,/cmake --preset gcc-release/);
  assert.match(packaging,/cmake --preset gcc-release/);
  assert.doesNotMatch(packaging,/-DOPENPROOF_EXPERIMENTAL_(?:GATEWAY|POSTGRES_IO)_LIMITED_INLINING=OFF/);
});
