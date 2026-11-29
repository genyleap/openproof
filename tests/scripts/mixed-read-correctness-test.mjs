import test from "node:test";
import assert from "node:assert/strict";
import {createMixedReadValidator,mutationName,profileMutationPayload,validateProfileMutation} from "../../scripts/ci/mixed-read-correctness.mjs";
test("mutation checks exact intended value, identity and protected fields",()=>{
  const reference={identity_id:"consumer",display_name:"old",email_verified:true,avatar_source:"auto"};
  const expected={...reference,display_name:mutationName(7)};
  validateProfileMutation(reference,{status:200,body:JSON.stringify(expected)},7);
  for(const invalid of [{...expected,identity_id:"foreign"},{...expected,email_verified:false},
    {...expected,display_name:"wrong"}, {...expected,extra:"secret"}])
    assert.throws(()=>validateProfileMutation(reference,{status:200,body:JSON.stringify(invalid)},7),/contract mismatch/);
  assert.throws(()=>validateProfileMutation(reference,{status:400,body:JSON.stringify(expected)},7),/contract mismatch/);
});
test("profile mutation payload preserves replacement fields and excludes protected fields",()=>{
  const reference={identity_id:"consumer",display_name:"original",preferred_username:"consumer",
    locale:"fa-IR",picture:"https://example.invalid/avatar.png",email_verified:true,avatar_source:"auto"};
  const payload=profileMutationPayload(reference,mutationName(7));
  assert.deepEqual(payload,{display_name:mutationName(7),preferred_username:"consumer",locale:"fa-IR",picture:"https://example.invalid/avatar.png"});
  assert.deepEqual(profileMutationPayload({},"new"),{display_name:"new",preferred_username:null,locale:null,picture:null});
  validateProfileMutation(reference,{status:200,body:JSON.stringify({...reference,...payload})},7);
  assert.throws(()=>validateProfileMutation(reference,{status:200,body:JSON.stringify({...reference,display_name:mutationName(7),locale:null})},7),/contract mismatch/);
});
const check=createMixedReadValidator({readiness:{status:"ready",duration_ms:1},
  discovery:{issuer:"fixture",token_endpoint:"fixture/token"},
  jwks:{keys:[{kid:"test"}]},userinfo:{sub:"owner",email:"fixture@example.invalid"},
  protectedProxy:{upstream:true,path:"/api/ping"},introspection:{active:true,sub:"owner"}});
const response=(body,status=200)=>({status,body:JSON.stringify(body)});
test("validates stable response semantics, not JSON key order or readiness timing",()=>{
  check("discovery",response({token_endpoint:"fixture/token",issuer:"fixture"}));
  check("readiness",response({status:"ready",duration_ms:2}));
  check("userinfo",response({sub:"owner",email:"fixture@example.invalid"}));
});
test("rejects 200 responses with different owner, key, scope or health",()=>{
  for(const [name,body] of [
    ["userinfo",{sub:"other"}],["jwks",{keys:[]}],["introspection",{active:false}],
    ["protected-proxy",{upstream:true,path:"/wrong"}],["readiness",{status:"down"}],
    ["discovery",{issuer:"wrong"}],
  ]) assert.throws(()=>check(name,response(body)),/contract mismatch/);
});
test("does not leak unexpected raw response content into errors",()=>{
  const secret="secret-fixture-value";
  for(const run of [
    ()=>check("userinfo",{status:200,body:secret}),
    ()=>check("userinfo",response({sub:secret})),
    ()=>check(secret,response({})),
    ()=>check("userinfo",response({sub:"owner"},401)),
  ]) assert.throws(run,e=>!e.message.includes(secret));
});
