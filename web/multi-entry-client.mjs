export const multiEntryPath = "/dashboard/incidents";
export const kinds = ["recovery", "cases", "canary", "shadow", "terminal"];
const event = /^[a-z0-9-]{1,64}$/;
const validEvent = value => typeof value === "string" && event.test(value);
const sha = /^[a-f0-9]{64}$/;
const sourceID = /^[a-zA-Z0-9_.:-]{1,96}$/;
const states = ["PROPOSED", "APPROVED", "DISPATCHED", "HEALTHY", "HOLD", "EXPIRED"];
const sourceStates = [states, ["UNAVAILABLE","NO_ELIGIBLE_CASE","APPLICABLE","INSPECT"], ["UNAVAILABLE","VERIFIED","HOLD","PENDING"],
  ["UNAVAILABLE","UNKNOWN","ACTIONABLE","NEEDS_EVIDENCE","RESOLVED"], states];
const remote = ["STRICT_RELAY_DISABLED", "DEVICE_OFFLINE", "PROFILE_NOT_ADMITTED", "CAPABILITY_UNAVAILABLE", "INDEPENDENT_SCOPE_REQUIRED"];
const labels = ["故障立案", "提案", "人工批准", "领取", "执行回执", "独立健康"];
const text = x => typeof x === "string" && x.length <= 256 && !/[<>\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(x);
const ordinal = x => Number.isSafeInteger(x) && x > 0;
const own = (x, required, optional = []) => x && typeof x === "object" && !Array.isArray(x) &&
  required.every(k => Object.hasOwn(x,k)) && Object.keys(x).every(k => required.includes(k) || optional.includes(k));
const refFields = ["event_id","scope_epoch","authority_epoch","view_revision"];
const catalogId = "deviceops:jarvis.multi-entry.readonly.v1";
const components = [
  {id:"root",component:"MultiEntryBoard",children:["phases","sources","remote"]},
  {id:"phases",component:"RecoveryPhases",data:{"@path":"/phases"}},
  {id:"sources",component:"EntryComparison",data:{"@path":"/sources"}},
  {id:"remote",component:"RemoteAvailability",data:{"@path":"/remote"}},
];

export function linkFor(eventID, revision, entry) {
  if (!validEvent(eventID) || !ordinal(revision) || !kinds.includes(entry)) throw Error("事件引用无效");
  const query = new URLSearchParams({entry,event_id:eventID,view_revision:String(revision)});
  return multiEntryPath+"?"+query;
}

export function readLink(query) {
  if (!query) return {};
  const q = new URLSearchParams(query);
  const key = q.get("event_id"), rev = Number(q.get("view_revision")), entry = q.get("entry");
  if ([...q].length !== 3 || ["event_id","view_revision","entry"].some(k=>q.getAll(k).length!==1) ||
      !validEvent(key) || !ordinal(rev) || q.get("view_revision")!==String(rev) || !kinds.includes(entry)) return null;
  return {eventID:key, revision:rev, entry};
}

function validProjection(p, expected) {
  return own(p,[...refFields,"version","digest","access_epoch","state","message","phases","sources","dashboard_path","remote"]) &&
    validEvent(p.event_id) && (!expected || p.event_id===expected) &&
    [p.scope_epoch,p.authority_epoch,p.version,p.digest,p.access_epoch].every(x=>typeof x==="string"&&sha.test(x)) &&
    ordinal(p.view_revision) && states.includes(p.state) && text(p.message) && remote.includes(p.remote) &&
    p.dashboard_path===linkFor(p.event_id,p.view_revision,"terminal") &&
    Array.isArray(p.phases)&&p.phases.length===labels.length && p.phases.every((x,i)=>own(x,["label","status"],["at"])&&x.label===labels[i]&&text(x.status)&&
      (x.at===undefined||typeof x.at==="string"&&Number.isFinite(Date.parse(x.at)))) &&
    Array.isArray(p.sources)&&p.sources.length===kinds.length && p.sources.every((x,i)=>
      own(x,[...refFields,"kind","state"],["source_id","source_digest","source_revision","frozen","healthy"]) &&
      x.kind===kinds[i] && refFields.every(k=>x[k]===p[k]) && sourceStates[i].includes(x.state) &&
      (x.source_id===undefined||typeof x.source_id==="string"&&sourceID.test(x.source_id)) &&
      (x.source_digest===undefined||typeof x.source_digest==="string"&&sha.test(x.source_digest)) &&
      (x.source_revision===undefined||ordinal(x.source_revision)) &&
      (x.frozen===undefined||x.frozen===1) && (x.healthy===undefined||x.healthy===1));
}

export function surfaceFor(projection) {
  return {version:"1.0",createSurface:{surfaceId:"multi-entry-review",catalogId,sendDataModel:false,
    components:structuredClone(components),dataModel:projection}};
}

export function bindSurface(surface, expected) {
  const m=surface?.createSurface;
  if (!own(surface,["version","createSurface"])||surface.version!=="1.0"||
      !own(m,["surfaceId","catalogId","sendDataModel","components","dataModel"])||
      m.surfaceId!=="multi-entry-review"||m.catalogId!==catalogId||m.sendDataModel!==false||
      JSON.stringify(m.components)!==JSON.stringify(components)||!validProjection(m.dataModel,expected)) {
    throw Error("只读事件数据无效");
  }
  return m.dataModel;
}

export function surfaceCatalog() {
  const definitions=Object.fromEntries(components.map(({id,component,...binding})=>[component,{
    type:"object",properties:{component:{const:component},...Object.fromEntries(Object.entries(binding).map(([k,v])=>[k,{const:v}]))},
    required:["component",...Object.keys(binding)],allowedParents:[id==="root"?"Surface":"MultiEntryBoard"],
  }]));
  return {$schema:"https://json-schema.org/draft/2020-12/schema",$id:catalogId,catalogId,protocolVersion:"1.0",
    components:definitions,functions:{},$defs:{anyComponent:{oneOf:Object.keys(definitions).map(k=>({$ref:"#/components/"+k}))},anyFunction:false}};
}

export function compareSnapshots(current, next) {
  if (!current) return "accept";
  if (["event_id","scope_epoch","authority_epoch","access_epoch"].some(k=>current[k]!==next[k])) return "clear";
  if (next.view_revision<current.view_revision) return "drop";
  if (next.view_revision===current.view_revision && next.digest!==current.digest) return "conflict";
  return "accept";
}

export async function readAligned(eventID, signal, request=fetch) {
  if (eventID!=="" && !validEvent(eventID)) throw Error("事件引用无效");
  const result=await request("/api/v1/ops/incidents"+(eventID?"?event_id="+eventID:""),{
    method:"GET",credentials:"same-origin",mode:"same-origin",cache:"no-store",redirect:"error",signal,
    headers:{Accept:"application/json"},
  });
  if (!result.ok || result.headers.get("Cache-Control")!=="no-store") {
    const error=Error("事件暂不可用");
    error.status=result.status;
    throw error;
  }
  const body=await result.text();
  if (body.length>32768) throw Error("事件数据超限");
  return bindSurface(surfaceFor(JSON.parse(body)),eventID);
}
