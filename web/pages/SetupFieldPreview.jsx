import React, { useEffect, useRef, useState } from "react";
import { Activity, ArrowLeft, Check, CircleCheck, Download, KeyRound, Monitor, RefreshCw, Shield, SlidersHorizontal, Terminal } from "lucide-react";
import { RoundSelect } from "../shared/RoundSelect.jsx";
import "./setup-field-preview.css";

const stepNames = ["验证安全码", "获取安装器", "安装与回连"];
const installStepNames = ["校验安全码并拉取套件", "校验制品 SHA-256", "安装并启动 DeviceAgent 服务", "设备自动注册", "首条心跳回连成功"];
const installSteps = { pull: 1, verify: 2, failed: 2, install: 3, pending: 4, complete: 5 };
const platformOptions = ["Windows", "macOS", "Linux", "Android"].map(value => ({ value, label: value }));
const sampleLabels = { "CODE-01": "有效码", "CODE-02": "门店码", "CODE-03": "公交码", "CODE-04": "过期码" };
const emptyDigits = () => Array(6).fill("");
const displayCode = value => value.replace(/^(.{3})(.{3})$/, "$1-$2");

function detectedPlatform() {
  const agent = globalThis.navigator?.userAgent ?? "";
  if (/Android/i.test(agent)) return "Android";
  return platformOptions.find(({ value }) => new RegExp(value === "macOS" ? "Macintosh|Mac OS X" : value, "i").test(agent))?.value ?? "Windows";
}

function PreviewIntro({ icon: Icon, title, description }) {
  return <div className="setup-field-intro">
    <span className="setup-field-icon"><Icon size={25} aria-hidden="true"/></span>
    <h1>{title}</h1><p>{description}</p>
  </div>;
}

function InstallerPreview({ code, platform, session, pickPlatform, start, copyCommand, error }) {
  const kit = code.kit ?? session?.kit;
  const matchesPlatform = kit?.platform === platform;
  const mobile = platform === "Android";
  const downloadLabel = mobile ? "下载预配置 APK" : "下载预配置一键安装器";
  const demoFile = kit && `DeviceOps /setup 离线演示\n平台：${kit.platform}\n关联制品：${kit.name}\n版本：${kit.version}\n`;
  return <>
    <PreviewIntro icon={Download} title="获取装机套件" description={matchesPlatform ? `${platform} · 安全码验证完成` : "安全码验证完成"}/>
    <dl className="setup-field-binding">
      <div><dt>目标设备组织</dt><dd><strong>{code.organization}</strong></dd></div>
      {kit && <div><dt>关联装机包 · {kit.platform}</dt><dd><strong>{kit.name}</strong><small>版本 {kit.version}</small></dd></div>}
      {kit && <div><dt>SHA-256</dt><dd>{kit.sha256 ? <code>{kit.sha256}</code> : <small>当前合成样例未提供 SHA-256</small>}</dd></div>}
    </dl>
    {!matchesPlatform ? <div className="setup-field-notice setup-field-notice--warning" role="status">
      {kit ? <>当前演练系统 {platform} 与演示装机包的平台不匹配。
        <button type="button" className="setup-field-button setup-field-button--primary" onClick={() => pickPlatform(kit.platform)}>
          切换为 {kit.platform} 演练</button></> : "当前安全码没有可用的合成装机包。"}
    </div> : <>
      <div className="setup-field-actions">
        <article><span className="setup-field-mini-icon"><Download size={16} aria-hidden="true"/></span><strong>{downloadLabel}</strong>
          <p>下载记录装机包名称和版本的离线文本样例。</p>
          <a className="setup-field-button setup-field-button--primary" href={`data:text/plain;charset=utf-8,${encodeURIComponent(demoFile)}`}
            download={`DeviceOps-${platform}-离线装机演示.txt`} onClick={start}>下载演示样例</a></article>
        <article><span className="setup-field-mini-icon"><Terminal size={16} aria-hidden="true"/></span><strong>{mobile ? "模拟 APK 安装" : "一键复制单行安装命令"}</strong>
          <p>{mobile ? "查看合成终端的安装与回连进度。" : "演示命令仅打印提示。"}</p>
          <button type="button" className="setup-field-button" onClick={mobile ? start : copyCommand}>{mobile ? "模拟本机安装器运行" : "复制演示命令"}</button></article>
      </div>
      <div className="setup-field-notice"><Shield size={16} aria-hidden="true"/><span>真实安装由本机安装器接手。本页使用合成数据演练网页进度。</span></div>
      {error && <p className="setup-field-error" role="status">{error}</p>}
      {!mobile && <button className="setup-field-link" type="button" onClick={start}>模拟本机安装器运行</button>}
    </>}
  </>;
}

function ProgressPreview({ session, reset }) {
  const current = installSteps[session.stage] ?? 1;
  const complete = session.stage === "complete";
  const pending = session.stage === "pending";
  const failed = session.stage === "failed";
  return <>
    <PreviewIntro icon={complete ? CircleCheck : Activity} title={complete ? "装机完成" : "查看装机进度"}
      description={`${session.device} · ${session.platform} · ${session.id}`}/>
    <div className="setup-field-notice setup-field-organization"><span>目标设备组织</span><strong>{session.organization}</strong></div>
    <ol className="setup-field-install-steps" aria-label="五步装机进度">
      {installStepNames.map((name, index) => {
        const number = index + 1;
        const done = complete || number < current;
        const active = number === current && !complete;
        const tone = done ? "done" : !active ? "idle" : failed ? "failed" : pending ? "pending" : "active";
        const label = done ? "已完成" : !active ? "待处理" : failed ? "失败" : pending ? "等待运维审批" : "进行中";
        return <li key={name} data-tone={tone} aria-current={active ? "step" : undefined}>
          <span className="setup-field-stage-dot" aria-hidden="true">{done ? <Check size={13}/> : number}</span>
          <span>{name}</span><span className="setup-field-stage-label">{label}</span>
        </li>;
      })}
    </ol>
    {pending && <div className="setup-field-notice setup-field-notice--warning"><strong>等待控制台审批</strong><span>审批通过后，终端将上报首条心跳。</span></div>}
    {failed && <div className="setup-field-notice setup-field-notice--warning"><strong>装机异常</strong><span>{session.failure}</span></div>}
    <div className="setup-field-log"><strong>实时安装日志 · 合成记录</strong>
      {session.logs.map(({ time, level, message }) => <div key={`${time}:${message}`}><time>{time}</time><span data-level={level}>{level}</span><span>{message}</span></div>)}
    </div>
    {(failed || complete) && <button type="button" className="setup-field-button setup-field-restart" onClick={reset}>开始新的装机演练</button>}
  </>;
}

// The real /setup page is independently embedded. This viewer only accepts
// an explicit review fixture and is never a recovery path for failed live requests.
export function SetupFieldPreview(props) {
  if (!Array.isArray(props.previewData?.codes) || !Array.isArray(props.previewData?.sessions)) return null;
  return <SetupFieldFixture {...props}/>;
}

function SetupFieldFixture({ previewData, sessionID = "", backHref, onBack }) {
  const { codes, sessions } = previewData;
  const initialSession = sessions.find(row => row.id === sessionID);
  const [detected] = useState(detectedPlatform);
  const [platform, setPlatform] = useState(initialSession?.platform ?? detected);
  const [session, setSession] = useState(initialSession);
  const [code, setCode] = useState(null);
  const [digits, setDigits] = useState(emptyDigits);
  const [attempts, setAttempts] = useState(5);
  const [error, setError] = useState(sessionID && !initialSession ? "未找到指定的装机演示。" : "");
  const inputs = useRef([]);
  const heading = useRef(null);
  const step = session ? 3 : code ? 2 : 1;
  const examples = code ? sessions.filter(row => row.codeID === code.id) : [];
  const matchingSession = examples.find(row => row.platform === platform);
  const displaySession = matchingSession ?? examples[0];

  useEffect(() => {
    const previousTitle = document.title;
    document.title = "DeviceOps · 现场装机";
    return () => { document.title = previousTitle; };
  }, []);

  useEffect(() => {
    if (step > 1) heading.current?.focus();
  }, [step]);

  useEffect(() => {
    if (attempts !== 0) return;
    const timer = setTimeout(() => {
      setAttempts(5);
      setError("");
    }, 30000);
    return () => clearTimeout(timer);
  }, [attempts]);

  function reset() {
    setPlatform(detected);
    setSession(undefined);
    setCode(null);
    setDigits(emptyDigits());
    setAttempts(5);
    setError("");
  }

  function fillDigits(start, input) {
    const cleaned = input.toUpperCase().replace(/[^A-HJ-KM-NP-Z2-9]/g, "").slice(0, 6 - start);
    setDigits(previous => {
      const next = [...previous];
      next.splice(start, cleaned.length || 1, ...(cleaned ? [...cleaned] : [""]));
      return next;
    });
    setError("");
    if (cleaned) inputs.current[Math.min(start + cleaned.length, 5)]?.focus();
  }

  function moveBetweenDigits(event, index) {
    const previous = event.key === "ArrowLeft" || event.key === "Backspace" && !digits[index];
    if (!previous && event.key !== "ArrowRight") return;
    event.preventDefault();
    const target = inputs.current[index + (previous ? -1 : 1)];
    if (event.key === "Backspace" && target) fillDigits(index - 1, "");
    target?.focus();
  }

  function verify(event) {
    event.preventDefault();
    if (!attempts) return;
    const missing = digits.indexOf("");
    if (missing !== -1) {
      setError("请输入完整的 6 位安全码。");
      inputs.current[missing]?.focus();
      return;
    }
    const match = codes.find(row => row.value === digits.join(""));
    if (!match || match.seconds <= 0 || match.revoked || match.used >= match.limit) {
      setAttempts(attempts - 1);
      setError(match ? "该样例安全码已过期或不可用。" : "未找到该样例安全码，请核对后重试。");
      inputs.current[0]?.focus();
      return;
    }
    setAttempts(5);
    setError("");
    setCode(match);
  }

  function start() {
    if (matchingSession) {
      setError("");
      setSession(matchingSession);
    } else {
      setError(`当前安全码没有 ${platform} 装机日志样例。`);
    }
  }

  async function copyCommand() {
    const command = platform === "Windows" ? 'Write-Output "DeviceOps setup preview: simulated installer"' : "printf '%s\\n' 'DeviceOps setup preview: simulated installer'";
    try {
      await navigator.clipboard.writeText(command);
      start();
    } catch {
      setError("无法访问剪贴板，可以直接模拟本机安装器运行。");
    }
  }

  return <div className="setup-field-preview">
    <aside className="setup-field-review" aria-label="原型评审工具栏">
      <strong><SlidersHorizontal size={16} aria-hidden="true"/>原型评审工具</strong>
      <span>原型预览模式 · 正式终端 <code>/setup</code> 不含评审工具</span>
      <div className="setup-field-review-actions">
        {step > 1 && <button type="button" className="setup-field-button" onClick={reset}><RefreshCw size={14} aria-hidden="true"/>更换安全码</button>}
        {backHref ? <a className="setup-field-button" href={backHref} onClick={onBack}><ArrowLeft size={15} aria-hidden="true"/>返回控制台</a> :
          onBack && <button type="button" className="setup-field-button" onClick={onBack}><ArrowLeft size={15} aria-hidden="true"/>返回控制台</button>}
      </div>
    </aside>
    <header className="setup-field-top">
      <div className="setup-field-brand"><span><Monitor size={20} aria-hidden="true"/></span><div><strong>DeviceOps</strong><small>现场装机</small></div></div>
      <span className="setup-field-security"><Shield size={13} aria-hidden="true"/>TLS 加密装机入口 · 原型标识</span>
    </header>
    <main className="setup-field-main" tabIndex={-1} ref={heading}>
      <ol className="setup-field-steps" aria-label="现场装机流程">
        {stepNames.map((name, index) => <li key={name} aria-current={step === index + 1 ? "step" : undefined} data-done={step > index + 1}>
          <b aria-hidden="true">{step > index + 1 ? <Check size={14}/> : index + 1}</b><span>{name}</span>
        </li>)}
      </ol>
      <section className="setup-field-card">
        {step === 3 ? <ProgressPreview session={session} reset={reset}/> : step === 2 ? <InstallerPreview code={code} platform={platform}
          session={displaySession} pickPlatform={setPlatform} start={start} copyCommand={copyCommand} error={error}/> : <>
          <PreviewIntro icon={KeyRound} title="输入装机安全码" description="使用运维人员提供的 6 位限时安全码验证本次现场装机。"/>
          <form className="setup-field-form" onSubmit={verify}>
            <div className="setup-field-platform"><span id="setup-field-system-label">当前系统 · 检测到 {detected}</span>
              <RoundSelect labelledBy="setup-field-system-label" value={platform} options={platformOptions} onChange={setPlatform}/></div>
            <div className="setup-field-pins" role="group" aria-label="装机安全码">
              {digits.map((digit, index) => <input type="text" key={index} value={digit} disabled={!attempts}
                ref={input => { inputs.current[index] = input; }} aria-label={`安全码第 ${index + 1} 位`}
                autoCapitalize="characters" autoComplete={index === 0 ? "one-time-code" : "off"} spellCheck={false}
                onChange={event => fillDigits(index, event.target.value)} onKeyDown={event => moveBetweenDigits(event, index)}
                onFocus={event => event.target.select()} onPaste={event => {
                  event.preventDefault();
                  fillDigits(index, event.clipboardData.getData("text"));
                }}/>)
              }
            </div>
            <p className="setup-field-attempts">剩余验证次数 <strong>{attempts}</strong>{!attempts && " · 请在 30 秒后重试"}</p>
            {error && <p className="setup-field-error" role="alert">{error}</p>}
            <button type="submit" className="setup-field-button setup-field-button--primary" disabled={!attempts}>验证安全码</button>
          </form>
          <div className="setup-field-examples"><span>评审样例</span>{codes.map(({ id, value }) => <button key={id}
            type="button" disabled={!attempts} className="setup-field-link" onClick={() => fillDigits(0, value)}>
            填入{sampleLabels[id] ?? "样例码"} {displayCode(value)}</button>)}</div>
        </>}
      </section>
      <p className="setup-field-foot"><Shield size={15} aria-hidden="true"/>离线演示 · 使用合成终端与安装回执</p>
    </main>
  </div>;
}
