import assert from "node:assert/strict";
import test from "node:test";
import { bindShadowSurface, makeShadowSurface, readBoards } from "./shadow-catalog.mjs";
import { getShadowBoards, getShadowDetail, isAuthorityLoss } from "./shadow-client.mjs";

const row={id:"obs-111111111111111111111111",target:"fixture-a",generation:1,rule:"heartbeat_gap",state:"UNKNOWN",
  reason:"heartbeat_gap",firstTick:3,updatedTick:3,hits:1,revision:1,inspect:"waiting"};
const board={scope:"east",revision:1,tick:3,periodSeconds:30,observed:0,expected:1,deviceWrites:0,episodes:[row]};
const detail={...row,evidence:[{source:"heartbeat",tick:3,receivedTick:null,freshness:"missing",claim:"missing"}]};

test("shadow trusted catalog binds scope, revision and readonly components",()=>{
  assert.deepEqual(bindShadowSurface(makeShadowSurface(board,detail),"east"),{board,detail});
  for (const mutate of [
    x=>x.createSurface.sendDataModel=true,
    x=>x.updateComponents.components[0].action="approve",
    x=>x.updateDataModel.value.board.deviceWrites=1,
    x=>x.updateDataModel.value.detail.revision=2,
    x=>x.updateDataModel.value.detail.inspect="idle",
    x=>x.updateDataModel.value.detail.evidence[0].rawLog="secret",
    x=>x.updateDataModel.value.board.episodes[0].state="HEALTHY",
  ]){
    const x=structuredClone(makeShadowSurface(board,detail));
    mutate(x);
    assert.throws(()=>bindShadowSurface(x,"east"));
  }
  assert.throws(()=>bindShadowSurface(makeShadowSurface(board,null),"west"));
  assert.throws(()=>readBoards({boards:[board,board]}));
  const longRow={...row,target:"n"+"a".repeat(31)};
  assert.doesNotThrow(()=>readBoards({boards:[{...board,episodes:[longRow]}]}));
  assert.throws(()=>readBoards({boards:[{...board,episodes:[{...longRow,target:longRow.target+"a"}]}]}));
});

test("shadow client only reads same-origin and rejects stale authority and cache",async()=>{
  const original=globalThis.fetch;
  let status=200, noStore=true;
  const routes=[];
  globalThis.fetch=async (url,init)=>{
    routes.push(url);
    assert.equal(init.method,"GET");
    assert.equal(init.mode,"same-origin");
    assert.equal(init.credentials,"same-origin");
    assert.equal(init.redirect,"error");
    assert.equal(init.cache,"no-store");
    const data=url.includes("?")?detail:{boards:[board]};
    return new Response(JSON.stringify(data),{status,headers:{"Cache-Control":noStore?"no-store":"public"}});
  };
  try{
    assert.equal((await getShadowBoards())[0].scope,"east");
    assert.deepEqual(await getShadowDetail("east",row),detail);
    assert.equal(routes[1],"/api/v1/ops/shadow-oncall/"+row.id+"?scope=east&revision=1");
    await assert.rejects(getShadowDetail("east",{...row,revision:2}));
    await assert.rejects(getShadowDetail("https://other.test",row));
    noStore=false;
    await assert.rejects(getShadowBoards());
    noStore=true;
    for(const code of [401,403,404]){
      status=code;
      await assert.rejects(getShadowBoards(),isAuthorityLoss);
    }
  }finally{globalThis.fetch=original}
});
