export const boardType = "application/vnd.deviceops.board+json";
const stateNames = new Map(Object.entries({
  pending: "待处理", downloading: "下载中", downloaded: "已下载", installing: "安装中",
  installed: "已安装", install_failed: "安装失败", succeeded: "成功", failed: "失败",
  needs_attended: "需人工接管", active: "已激活", revoked: "已吊销", rejected: "已拒绝",
  completed: "已完成", cancelled: "已取消", running: "进行中", paused: "已暂停",
  online: "在线", offline: "离线",
}));
export const stateName = value => stateNames.get(value) ?? value;

export function pollBoard(location, update, send = fetch, schedule = setTimeout) {
  // Never forward a spent nonce, poll another page or follow a login redirect.
  const query = new URLSearchParams(location.search);
  query.delete("grant");
  const path = location.pathname + (query.size ? "?" + query : "");
  const controller = new AbortController();
  let timer;
  async function refresh() {
    try {
      const r = await send(path, { signal: controller.signal, cache: "no-store", redirect: "error",
        credentials: "same-origin", headers: { Accept: boardType } });
      if (!r.ok) {
        if (!controller.signal.aborted) update({ error: r.status });
        if ([401, 403, 404].includes(r.status)) return;
      } else {
        const board = await r.json();
        if (!board.page || !board.data) throw Error("invalid board");
        if (!controller.signal.aborted) update({ board, at: new Date() });
      }
    } catch {
      if (!controller.signal.aborted) update({ error: 503 });
    }
    if (!controller.signal.aborted) timer = schedule(refresh, 10_000);
  }
  refresh();
  return () => { controller.abort(); clearTimeout(timer); };
}
