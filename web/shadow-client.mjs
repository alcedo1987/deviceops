import { read, previewPath } from "./client.mjs";
import { readBoards, readShadowDetail, validID, validScope } from "./shadow-catalog.mjs";

export const shadowURL = previewPath + "?view=shadow";
const endpoint = "/api/v1/ops/shadow-oncall";

async function shadowJSON(route, signal) {
  const response=await read(route, signal);
  if (response.headers.get("Cache-Control")!=="no-store") throw Error("影子值守缓存策略无效");
  return response.json();
}

export async function getShadowBoards(signal) {
  return readBoards(await shadowJSON(endpoint, signal));
}

export async function getShadowDetail(scope, episode, signal) {
  if(!validScope(scope)||!validID(episode.id)||!Number.isSafeInteger(episode.revision)||episode.revision<1) {
    throw Error("影子告警引用无效");
  }
  const filter=new URLSearchParams({scope,revision:String(episode.revision)});
  const data=await shadowJSON(endpoint+"/"+episode.id+"?"+filter, signal);
  return readShadowDetail(data,episode);
}

export function isAuthorityLoss(error) {
  return [401,403,404].includes(error?.status);
}
