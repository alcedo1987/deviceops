export type EntryReference = {
  scopeEpoch: string;
  authorityEpoch: string;
  accessEpoch: string;
  revision: number;
  digest: string;
};

const sha = /^[a-f0-9]{64}$/;
const keys = ["recovery","cases","canary","shadow","terminal"];

export function alignedReference(data: Record<string, unknown>, origin: string, eventID: string) {
  const validDigest = (value: unknown): value is string => typeof value === "string" && sha.test(value);
  if (!validDigest(data.scope_epoch) || !validDigest(data.authority_epoch) || !validDigest(data.access_epoch) ||
      !validDigest(data.digest) || typeof data.view_revision !== "number" || !Number.isSafeInteger(data.view_revision) ||
      data.view_revision < 1 || data.remote !== "BROWSER_ONLY" || !Array.isArray(data.sources) ||
      data.sources.length !== keys.length || !data.sources.every((s,i)=>s?.kind===keys[i] &&
        s.event_id===eventID && s.scope_epoch===data.scope_epoch && s.authority_epoch===data.authority_epoch &&
        s.view_revision===data.view_revision)) {
    throw Error("事件跨入口引用无效");
  }
  const url = new URL("/dashboard/incidents", origin);
  url.search = new URLSearchParams({entry:"terminal",event_id:eventID,view_revision:String(data.view_revision)}).toString();
  if (data.dashboard_path!==url.pathname+url.search) throw Error("事件深链无效");
  return {
    dashboardURL: url.toString(),
    reference: {
      scopeEpoch:data.scope_epoch,authorityEpoch:data.authority_epoch,accessEpoch:data.access_epoch,
      revision:data.view_revision,digest:data.digest,
    } satisfies EntryReference,
  };
}

export function compareReferences(current: EntryReference | undefined, next: EntryReference | undefined) {
  if (!current && !next) return "accept";
  if (!current) return "accept";
  if (!next || next.scopeEpoch!==current.scopeEpoch || next.authorityEpoch!==current.authorityEpoch ||
      next.accessEpoch!==current.accessEpoch) return "clear";
  if (next.revision<current.revision) return "drop";
  if (next.revision===current.revision && next.digest!==current.digest) return "conflict";
  return "accept";
}
