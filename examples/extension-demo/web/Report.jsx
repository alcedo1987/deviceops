import React, { useEffect, useState } from "react";

const metrics = [["total", "可见设备"], ["online", "在线"], ["offline", "离线"], ["other", "其他状态"]];

export default function Report({ endpoint, signal, reportAccessFailure }) {
  const [result, setResult] = useState(null);
  const [version, setVersion] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const abort = () => controller.abort();
    if (signal?.aborted) return;
    signal?.addEventListener("abort", abort);
    setResult(null);
    (async () => {
      const response = await fetch(endpoint, { credentials: "same-origin", mode: "same-origin",
        cache: "no-store", redirect: "error", signal: controller.signal });
      if (controller.signal.aborted) return;
      if (response.status === 401 || response.status === 403) reportAccessFailure(response.status);
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (!metrics.every(([key]) => Number.isSafeInteger(data[key]) && data[key] >= 0) ||
          data.total !== data.online + data.offline + data.other) throw new Error();
      if (!controller.signal.aborted) setResult(data);
    })().catch(() => { if (!controller.signal.aborted) setResult(false); });
    return () => {
      signal?.removeEventListener("abort", abort);
      abort();
    };
  }, [endpoint, signal, version, reportAccessFailure]);
  return <section aria-label="设备统计报表">
    <h2>当前可见设备</h2>
    <p>按最近一次上报的状态统计。维护中和未知状态归入其他状态。</p>
    {result ? <dl style={{ display: "flex", flexWrap: "wrap", gap: "1.5rem", marginBlock: "1.5rem" }}>
      {metrics.map(([key, title]) => <div key={key}>
        <dt>{title}</dt><dd style={{ margin: 0, fontSize: "1.8rem", fontWeight: 600 }}>{result[key]}</dd>
      </div>)}
    </dl> : <p role="status">{result === null ? "正在统计…" : "报表不可用，请检查权限或稍后重试。"}</p>}
    <button type="button" disabled={result === null} onClick={() => setVersion(value => value + 1)}>刷新统计</button>
  </section>;
}
