import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {join} from "node:path";
import {createRequire} from "node:module";
import test from "node:test";
import {bindSurface,compareSnapshots,kinds,linkFor,readAligned,readLink,surfaceCatalog,surfaceFor} from "./multi-entry-client.mjs";

const base={event_id:"synthetic",scope_epoch:"a".repeat(64),authority_epoch:"b".repeat(64),view_revision:18};
const fixture={...base,version:"c".repeat(64),access_epoch:"d".repeat(64),digest:"e".repeat(64),state:"HOLD",message:"原账待核对",
  phases:["故障立案","提案","人工批准","领取","执行回执","独立健康"].map(label=>({label,status:"待完成"})),
  sources:kinds.map((kind,i)=>({...base,kind,state:["HOLD","INSPECT","PENDING","ACTIONABLE","HOLD"][i]})),
  dashboard_path:linkFor("synthetic",18,"terminal"),remote:"STRICT_RELAY_DISABLED"};

test("P202 bindSurface accepts fixed A2UI directory and denies raw fields, actions and divergent entry versions",()=>{
  assert.equal(bindSurface(surfaceFor(fixture),"synthetic"),fixture);
  for(const f of [
    m=>m.sendDataModel=true,
    m=>m.components[0].action="stop",
    m=>m.components[0].component="custom",
    m=>m.components[3].data["@path"]="/credential",
    m=>m.dataModel.role="duty-audit",
    m=>m.dataModel.sources[0].view_revision=17,
    m=>m.dataModel.dashboard_path="https://outside.invalid/",
    m=>m.dataModel.sources[3].state="HEALTHY",
  ]){
    const tampered=structuredClone(surfaceFor(fixture));f(tampered.createSurface);
    assert.throws(()=>bindSurface(tampered,"synthetic"));
  }
  assert.throws(()=>bindSurface(surfaceFor(fixture),"foreign"));
});

test("P202 drops older versions and clears conflicting signatures and independent epochs",()=>{
  assert.equal(compareSnapshots(fixture,{...fixture,view_revision:17}),"drop");
  assert.equal(compareSnapshots(fixture,{...fixture,view_revision:19}),"accept");
  assert.equal(compareSnapshots(fixture,{...fixture,digest:"f".repeat(64)}),"conflict");
  for(const key of ["scope_epoch","authority_epoch","access_epoch","event_id"]){
    assert.equal(compareSnapshots(fixture,{...fixture,[key]:"different"}),"clear");
  }
  const query=fixture.dashboard_path.split("?")[1];
  assert.deepEqual(readLink("?"+query),{eventID:"synthetic",revision:18,entry:"terminal"});
  for(const invalid of ["entry=bad",query+"&entry=cases",query+"&url=external",query.replace("=18","=018")])assert.equal(readLink(invalid),null);
});

test("P202 canonical event references admit long IDs and reject invalid reads before requesting data",async()=>{
  const long="event-"+"a".repeat(58);
  const query=linkFor(long,Number.MAX_SAFE_INTEGER,"shadow").split("?")[1];
  assert.deepEqual(readLink("?"+query),{eventID:long,revision:Number.MAX_SAFE_INTEGER,entry:"shadow"});
  for(const id of [null,undefined,123,long+"a","x&entry=terminal","https://example.invalid"]){
    assert.throws(()=>linkFor(id,1,"shadow"));
    await assert.rejects(readAligned(id,undefined,()=>assert.fail("invalid reference made a request")),/事件引用无效/);
  }
});

test("P202 local official A2UI 1.0 and closed JSON Schema", {skip:!process.env.A2UI_SCHEMA_DIR}, ()=>{
  const req=createRequire(import.meta.url);
  const {default:Ajv2020}=req(process.env.A2UI_AJV||"ajv/dist/2020.js");
  const official=name=>JSON.parse(readFileSync(join(process.env.A2UI_SCHEMA_DIR,name+".json"),"utf8"));
  const a=new Ajv2020({strict:false});
  a.addSchema(official("common_types"));
  const catalog=surfaceCatalog();
  assert.ok(a.validate(official("catalog_definition"),catalog),JSON.stringify(a.errors));
  a.addSchema({...catalog,$id:"https://a2ui.org/specification/v1_0/catalog.json"});
  const envelope=a.compile(official("agent_to_renderer"));
  const schema=new Ajv2020({strict:true}).compile(JSON.parse(readFileSync(new URL("multi-entry.schema.json",import.meta.url),"utf8")));
  assert.ok(envelope(surfaceFor(fixture)),JSON.stringify(envelope.errors));
  assert.ok(schema(surfaceFor(fixture)),JSON.stringify(schema.errors));
  for(const corrupt of [
    m=>m.components[3].data["@path"]="/raw",
    m=>m.dataModel.authorization="ambient",
    m=>m.dataModel.sources[2].frozen=3,
  ]){
    const msg=structuredClone(surfaceFor(fixture));corrupt(msg.createSurface);
    assert.equal(schema(msg),false);
    assert.throws(()=>bindSurface(msg));
  }
});
