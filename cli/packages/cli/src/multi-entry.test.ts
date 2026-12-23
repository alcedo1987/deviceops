import assert from "node:assert/strict";
import test from "node:test";
import {createRecoveryReader,trackRecovery} from "./intelligence.js";

const base="http://127.0.0.1:19012";
const token="intelligence1_"+"a".repeat(64);
const keys=["recovery","cases","canary","shadow","terminal"];
const labels=["故障立案","提案","人工批准","领取","执行回执","独立健康"];
function fixture(revision: number, state="APPROVED", digest="b".repeat(64)) {
  const ref={event_id:"synthetic",scope_epoch:"c".repeat(64),authority_epoch:"d".repeat(64),view_revision:revision};
  return {...ref,version:"e".repeat(64),digest,access_epoch:"f".repeat(64),remote:"BROWSER_ONLY",
    message:"合成样例",state,phases:labels.map(label=>({label,status:"已记录"})),
    sources:keys.map(kind=>({...ref,kind,state})),
    dashboard_path:"/dashboard/incidents?entry=terminal&event_id=synthetic&view_revision="+revision};
}
function reply(body:unknown) {return new Response(JSON.stringify(body),{headers:{"Cache-Control":"no-store"}})}
test("P202 TS uses scoped GET and verifies the same event revision and exact same-origin link",async()=>{
  const read=createRecoveryReader(base,token,async (input,init)=>{
    assert.equal(input,base+"/api/v1/ops/intelligence/incidents?event_id=synthetic");
    assert.equal(init?.method,"GET");
    assert.equal(init?.redirect,"error");
    assert.equal(new Headers(init?.headers).get("Authorization"),"Bearer "+token);
    return reply(fixture(18));
  },true);
  const view=await read("synthetic");
  assert.equal(view.reference?.revision,18);
  assert.equal(view.dashboardURL,base+"/dashboard/incidents?entry=terminal&event_id=synthetic&view_revision=18");
  for (const bad of [
    {...fixture(18),dashboard_path:"https://invalid.example/"},
    {...fixture(18),sources:fixture(17).sources},
  ]) {
    const rejected=createRecoveryReader(base,token,async()=>reply(bad),true);
    await assert.rejects(rejected("synthetic"));
  }
});

test("P202 terminal drops old terminal state, clears conflicts and rejects revoked requests",async()=>{
  const updates:number[]=[];
  const payloads=[fixture(18),fixture(17,"HOLD"),fixture(19,"HEALTHY")];
  const read=createRecoveryReader(base,token,async()=>reply(payloads.shift()),true);
  assert.equal(await trackRecovery(read,"synthetic",p=>updates.push(p.reference!.revision),AbortSignal.timeout(1000),0),"HEALTHY");
  assert.deepEqual(updates,[18,19]);
  const conflicting=[fixture(18),fixture(18,"APPROVED","a".repeat(64))];
  const conflict=createRecoveryReader(base,token,async()=>reply(conflicting.shift()),true);
  await assert.rejects(trackRecovery(conflict,"synthetic",()=>{},AbortSignal.timeout(1000),0),/重新核对/);
  const revoked=createRecoveryReader(base,token,async()=>new Response("",{status:404}),true);
  await assert.rejects(revoked("synthetic"),/授权范围/);
});
