import React, { useEffect, useState } from "react";
import { flushSync } from "react-dom";
import { Copy } from "lucide-react";
import { Overlay } from "../shared/OverlayHost.jsx";
import { installerKeyReceiptSeconds, renderInstallerKeyReceipt } from "./enrollment-client.mjs";

const views = [["raw", "纯密钥"], ["config", "config.json 片段"], ["headless", "无头单行命令"]];
const platforms = [["linux", "Linux / macOS"], ["windows", "Windows / PowerShell"]];

export function InstallerKeyReceipt({ vault, close }) {
  const [view, setView] = useState("raw");
  const [platform, setPlatform] = useState("linux");
  const [revealed, setRevealed] = useState(false);
  const [feedback, setFeedback] = useState("");
  const [seconds, setSeconds] = useState(() => installerKeyReceiptSeconds(vault.read()));

  useEffect(() => {
    const countdown = setInterval(() => {
      const remaining = installerKeyReceiptSeconds(vault.read());
      if (remaining === 0) flushSync(close);
      else setSeconds(remaining);
    }, 250);
    return () => clearInterval(countdown);
  }, [vault, close]);

  const receipt = vault.read();
  if (!receipt) return null;
  function conceal() {
    setRevealed(false);
    setFeedback("");
  }

  async function copy() {
    const current = vault.read();
    if (!installerKeyReceiptSeconds(current)) return close();
    const ticket = vault.ticket();
    try {
      await navigator.clipboard.writeText(renderInstallerKeyReceipt(view, current, platform));
      if (vault.ticket() === ticket) setFeedback("已复制当前视图");
    } catch {
      if (vault.ticket() === ticket) setFeedback("复制失败，可显示明文后手动选取。");
    }
  }

  const clock = `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
  return <Overlay open title="一次性装机密钥回执" subtitle={receipt.id} onClose={close} className="en-fast-dialog credential-dialog credential-receipt">
    <div className="credential-dialog-body">
      <p className="credential-warning credential-countdown">剩余查看时间 <time aria-label="回执剩余时间" dateTime={`PT${seconds}S`}>{clock}</time></p>
      <div className="credential-segments" role="group" aria-label="密钥交付视图">
        {views.map(([key, label]) => <button key={key} type="button" aria-pressed={view === key}
          onClick={() => { if (view !== key) { conceal(); setView(key); } }}>{label}</button>)}
      </div>
      {view === "headless" && <div className="credential-segments" role="group" aria-label="运行命令的平台">
        {platforms.map(([key, label]) => <button key={key} type="button" aria-pressed={platform === key}
          onClick={() => { if (platform !== key) { conceal(); setPlatform(key); } }}>{label}</button>)}
      </div>}
      {view === "raw" && <p className="credential-guidance">保存本次密钥。关闭回执后无法再次查看明文。</p>}
      {view === "config" && <p className="credential-guidance">合并到终端配置，并将示例主机与端口替换为实际的终端接入地址。</p>}
      {view === "headless" && <p className="credential-guidance">将配置片段保存为 config.json，再在已安装 DeviceAgent 的目录运行此命令。</p>}
      <pre className="credential-secret" tabIndex={0} aria-label="密钥交付内容">
        {revealed ? renderInstallerKeyReceipt(view, receipt, platform) : "••••••••••••••••"}
      </pre>
      <div className="credential-receipt-actions">
        <button type="button" className="credential-button" onClick={() => {
          if (!installerKeyReceiptSeconds(vault.read())) return close();
          setRevealed(!revealed);
        }}>{revealed ? "隐藏明文" : "显示明文"}</button>
        <button type="button" className="credential-button" onClick={copy}><Copy size={15} aria-hidden="true"/>复制当前视图</button>
        {feedback && <span role="status">{feedback}</span>}
      </div>
      <p className="credential-token-note">终端首次审批通过后将换发并保存单设备专属令牌。轮换或吊销装机密钥不影响已入网设备。</p>
    </div>
    <footer className="en-fast-footer"><button type="button" className="en-fast-primary" onClick={close}>关闭回执</button></footer>
  </Overlay>;
}
