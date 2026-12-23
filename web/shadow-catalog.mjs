export const shadowCatalogId = "deviceops:jarvis.shadow.readonly.v1";
export const shadowComponents = Object.freeze([
  Object.freeze({id:"root", component:"ShadowBoard", children:Object.freeze(["coverage","incidents","evidence"])}),
  Object.freeze({id:"coverage", component:"CoverageStrip", path:"/board"}),
  Object.freeze({id:"incidents", component:"IncidentList", path:"/board/episodes"}),
  Object.freeze({id:"evidence", component:"EvidenceTimeline", path:"/detail"}),
]);

export const specification = {
  catalogId: shadowCatalogId, protocolVersion:"1.0", components: shadowComponents.map(x => x.component),
  actions: [], sendDataModel:false,
};

const exact = (x, keys) => x && typeof x === "object" && !Array.isArray(x) &&
  Object.keys(x).length === keys.length && keys.every(k => Object.hasOwn(x,k));
const integer = (x,min,max=100000000) => Number.isSafeInteger(x) && x>=min && x<=max;
export const validScope = x => typeof x === "string" && /^[a-z][a-z0-9-]{0,31}$/.test(x);
export const validID = x => typeof x === "string" && /^obs-[a-f0-9]{24}$/.test(x);
const rules=["heartbeat_gap","telemetry_stale","event_burst"];
const states=["UNKNOWN","NEEDS_EVIDENCE","ACTIONABLE","RESOLVED"];
const reasons=["heartbeat_gap","telemetry_stale","collector_gap","conflict","needs_confirmation","confirmed_event_burst","event_window_closed","fresh_samples"];
const proofKeys = ["source","tick","receivedTick","freshness","claim"];
const proofOK = x => exact(x,proofKeys) &&
  ["heartbeat","telemetry","events","diagnostic"].includes(x.source) && integer(x.tick,0) &&
  (x.receivedTick===null || integer(x.receivedTick,x.tick)) &&
  ["stale","fresh","missing","conflict"].includes(x.freshness) &&
  ["arrived","snapshot","missing","collector_gap","conflict","peripheral_error","independent_failure","projection_read"].includes(x.claim);

const episodeKeys = ["id","target","generation","rule","state","reason","firstTick","updatedTick","hits","revision","inspect"];
export function sameShadowEpisode(detail, episode) {
  return !!detail && !!episode && episodeKeys.every(key => detail[key]===episode[key]);
}

function validEpisode(x, detail) {
  return exact(x,detail?[...episodeKeys,"evidence"]:episodeKeys) && validID(x.id) && validScope(x.target) &&
    integer(x.generation,1,1000000) && rules.includes(x.rule) && states.includes(x.state) && reasons.includes(x.reason) &&
    integer(x.firstTick,0) && integer(x.updatedTick,x.firstTick) && integer(x.hits,1) && integer(x.revision,1) &&
    ["waiting","held","complete","idle"].includes(x.inspect) &&
    (!detail || Array.isArray(x.evidence) && integer(x.evidence.length,1,16) && x.evidence.every(proofOK));
}

function requireValid(value) {
  if (!value) throw Error("影子值守数据格式无效");
}

export function readBoards(x) {
  requireValid(exact(x,["boards"]) && Array.isArray(x.boards) && integer(x.boards.length,1,8));
  const seen = new Set();
  for (const b of x.boards) {
    requireValid(exact(b,["scope","revision","tick","periodSeconds","observed","expected","deviceWrites","episodes"]) &&
      validScope(b.scope) && !seen.has(b.scope) && integer(b.revision,1) && integer(b.tick,-1) &&
      b.periodSeconds===30 && integer(b.expected,1,64) && integer(b.observed,0,b.expected) && b.deviceWrites===0 &&
      Array.isArray(b.episodes) && b.episodes.length<=100 &&
      b.episodes.every(e=>validEpisode(e,false) && e.updatedTick<=b.tick) &&
      new Set(b.episodes.map(e=>e.id)).size===b.episodes.length);
    seen.add(b.scope);
  }
  return x.boards;
}

export function readShadowDetail(x, expected) {
  requireValid(validEpisode(x,true) && sameShadowEpisode(x,expected) &&
    x.evidence.every(e=> e.tick<=x.updatedTick && (e.receivedTick===null || e.receivedTick<=x.updatedTick)));
  return x;
}

export function makeShadowSurface(board, detail) {
  const surfaceId="shadow-"+board.scope;
  return {version:"1.0",createSurface:{surfaceId,catalogId:shadowCatalogId,sendDataModel:false},
    updateComponents:{surfaceId,components:structuredClone(shadowComponents)},
    updateDataModel:{surfaceId,path:"/",value:{board,detail}}};
}

export function bindShadowSurface(x, scope) {
  const id="shadow-"+scope;
  requireValid(exact(x,["version","createSurface","updateComponents","updateDataModel"]) && x.version==="1.0");
  const { createSurface:c,updateComponents:u,updateDataModel:m }=x;
  requireValid(exact(c,["surfaceId","catalogId","sendDataModel"])&& c.catalogId===shadowCatalogId&&c.sendDataModel===false &&
    exact(u,["surfaceId","components"])&&JSON.stringify(u.components)===JSON.stringify(shadowComponents)&&
    exact(m,["surfaceId","path","value"]) && m.path==="/" && [c,u,m].every(s=>s.surfaceId===id) &&
    exact(m.value,["board","detail"]));
  const {board,detail}=m.value;
  requireValid(readBoards({boards:[board]})[0].scope===scope);
  if(detail!==null) {
    const expected=board.episodes.find(e=>e.id===detail.id);
    requireValid(expected);
    readShadowDetail(detail,expected);
  }
  return m.value;
}
