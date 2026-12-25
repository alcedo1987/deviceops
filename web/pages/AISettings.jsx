import React, { useEffect, useState } from "react";
import { CheckCircle2, Cpu, Eye, EyeOff, Lock, PlugZap, RefreshCw, Sparkles, XCircle } from "lucide-react";
import { applyProviderPreset, readAISettings, saveAISettings, testAISettings } from "./ai-settings-client.mjs";
import "./ai-settings.css";

function emptyEndpoint() {
  return {
    enabled: false,
    provider: "deepseek",
    base_url: "",
    model: "",
    api_key: "",
    clear_api_key: false,
    api_key_configured: false,
    api_key_hint: "",
  };
}

function formFromServer(data) {
  return {
    planner: {
      enabled: Boolean(data?.planner?.enabled),
      provider: data?.planner?.provider || "deepseek",
      base_url: data?.planner?.base_url || "",
      model: data?.planner?.model || "",
      api_key: "",
      clear_api_key: false,
      api_key_configured: Boolean(data?.planner?.api_key_configured),
      api_key_hint: data?.planner?.api_key_hint || "",
    },
    embedding: {
      enabled: Boolean(data?.embedding?.enabled),
      provider: data?.embedding?.provider || "openai",
      base_url: data?.embedding?.base_url || "",
      model: data?.embedding?.model || "",
      api_key: "",
      clear_api_key: false,
      api_key_configured: Boolean(data?.embedding?.api_key_configured),
      api_key_hint: data?.embedding?.api_key_hint || "",
    },
  };
}

function ModelSection({
  title,
  description,
  target,
  value,
  presets,
  disabled,
  probing,
  probeResult,
  onChange,
  onProbe,
}) {
  const [showKey, setShowKey] = useState(false);
  const activePreset = presets.find(item => item.id === value.provider);
  const canProbe = Boolean(value.base_url.trim() && value.model.trim()) && !probing;

  return <section className="panel ai-settings-card" aria-label={title}>
    <div className="ai-settings-card-head">
      <div>
        <h2>{title}</h2>
        <p>{description}</p>
      </div>
      <label className="ai-settings-toggle">
        <input
          type="checkbox"
          checked={value.enabled}
          disabled={disabled}
          onChange={e => onChange({ ...value, enabled: e.target.checked })}
        />
        <span>{value.enabled ? "已开启" : "未开启"}</span>
      </label>
    </div>

    <div className="ai-settings-presets" role="group" aria-label={`${title}厂商预设`}>
      {presets.map(preset => (
        <button
          key={preset.id}
          type="button"
          className="ai-settings-preset-btn"
          aria-pressed={value.provider === preset.id}
          disabled={disabled}
          onClick={() => onChange(applyProviderPreset({ ...value, enabled: true }, preset))}
        >
          {preset.label}
        </button>
      ))}
    </div>
    {activePreset?.hint && <p className="ai-settings-hint">{activePreset.hint}</p>}

    <div className="ai-settings-fields">
      <label className="ai-settings-field">
        <span>Base URL（OpenAI 兼容地址）</span>
        <input
          type="url"
          placeholder="https://api.deepseek.com/v1 或 http://host.docker.internal:11434/v1"
          value={value.base_url}
          disabled={disabled}
          onChange={e => onChange({ ...value, base_url: e.target.value })}
        />
      </label>

      <label className="ai-settings-field">
        <span>模型 ID（Model）</span>
        <input
          type="text"
          placeholder={activePreset?.model || "deepseek-chat"}
          value={value.model}
          disabled={disabled}
          onChange={e => onChange({ ...value, model: e.target.value })}
        />
      </label>

      <div className="ai-settings-field ai-settings-field-full">
        <label htmlFor={`ai-key-${target}`}>
          API Key{activePreset?.key_optional ? "（本地模型可留空）" : ""}
        </label>
        <div className="ai-settings-key-row">
          <input
            id={`ai-key-${target}`}
            type={showKey ? "text" : "password"}
            autoComplete="new-password"
            placeholder={
              value.api_key_configured && !value.clear_api_key
                ? `已加密保存（${value.api_key_hint || "****"}），留空则保持不变`
                : activePreset?.key_optional
                  ? "本地模型可留空"
                  : "输入新的 API Key（保存后 AES-256-GCM 加密存库，不再明文回显）"
            }
            value={value.api_key}
            disabled={disabled}
            onChange={e => onChange({ ...value, api_key: e.target.value, clear_api_key: false })}
          />
          <button
            type="button"
            className="ops-quiet-button"
            aria-label={showKey ? "隐藏 API Key" : "显示 API Key"}
            onClick={() => setShowKey(v => !v)}
          >
            {showKey ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}
          </button>
        </div>
        {value.api_key_configured && !disabled && (
          <label className="ai-settings-hint">
            <input
              type="checkbox"
              checked={value.clear_api_key}
              onChange={e => onChange({ ...value, clear_api_key: e.target.checked, api_key: e.target.checked ? "" : value.api_key })}
            />{" "}
            保存时清除已保存的 API Key（切换到免鉴权本地模型时勾选）
          </label>
        )}
      </div>
    </div>

    <div className="ai-settings-actions">
      <button
        type="button"
        className="ops-quiet-button"
        disabled={!canProbe}
        onClick={onProbe}
      >
        <PlugZap size={14} aria-hidden="true" /> {probing ? "正在测试连接…" : "测试连接"}
      </button>
      <span className="ai-settings-hint">
        安全策略：远程地址强制 HTTPS 且拦截内网/云元数据 SSRF；本地模型支持 127.0.0.1 / localhost / host.docker.internal。
      </span>
    </div>

    {probeResult && (
      <div className="ai-settings-probe" data-ok={String(Boolean(probeResult.ok))} role="status">
        {probeResult.ok ? <CheckCircle2 size={14} aria-hidden="true" /> : <XCircle size={14} aria-hidden="true" />}{" "}
        <strong>{probeResult.ok ? "连接成功" : "连接失败"}</strong>：{probeResult.message}
        {typeof probeResult.latency_ms === "number" && `（耗时 ${probeResult.latency_ms} ms）`}
        {probeResult.dimensions > 0 && `，向量维度 ${probeResult.dimensions}`}
      </div>
    )}
  </section>;
}

export function AISettings({ session, reportAccessFailure, onRefreshSession }) {
  const [serverData, setServerData] = useState(null);
  const [form, setForm] = useState(() => ({ planner: emptyEndpoint(), embedding: emptyEndpoint() }));
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [probingTarget, setProbingTarget] = useState("");
  const [probes, setProbes] = useState({ planner: null, embedding: null });
  const [embeddingOpen, setEmbeddingOpen] = useState(false);
  const [banner, setBanner] = useState(null);

  async function load(signal) {
    setLoading(true);
    setBanner(null);
    try {
      const data = await readAISettings({ signal, onAccessFailure: reportAccessFailure });
      setServerData(data);
      setForm(formFromServer(data));
      if (data?.embedding?.enabled) setEmbeddingOpen(true);
    } catch (error) {
      if (error.name !== "AbortError") {
        setBanner({ tone: "error", text: error.message || "无法读取 AI 模型配置。" });
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal);
    return () => controller.abort();
  }, [session.version]);

  const readOnly = Boolean(serverData?.locked || !serverData?.encryption_ready);

  async function handleProbe(target) {
    const current = form[target];
    setProbingTarget(target);
    setProbes(prev => ({ ...prev, [target]: null }));
    try {
      const res = await testAISettings({
        target,
        base_url: current.base_url.trim(),
        model: current.model.trim(),
        api_key: current.api_key.trim(),
        use_saved_key: !current.api_key.trim() && !current.clear_api_key && current.api_key_configured,
      }, { onAccessFailure: reportAccessFailure });
      setProbes(prev => ({ ...prev, [target]: res }));
    } catch (error) {
      setProbes(prev => ({
        ...prev,
        [target]: { ok: false, message: error.message || "测试请求失败。" },
      }));
    } finally {
      setProbingTarget("");
    }
  }

  async function handleSave(event) {
    event.preventDefault();
    if (saving || readOnly || !serverData) return;
    setSaving(true);
    setBanner(null);
    try {
      const updated = await saveAISettings({
        expected_revision: serverData.revision,
        planner: {
          enabled: form.planner.enabled,
          provider: form.planner.provider,
          base_url: form.planner.base_url.trim(),
          model: form.planner.model.trim(),
          api_key: form.planner.api_key.trim(),
          clear_api_key: form.planner.clear_api_key,
        },
        embedding: {
          enabled: form.embedding.enabled,
          provider: form.embedding.provider,
          base_url: form.embedding.base_url.trim(),
          model: form.embedding.model.trim(),
          api_key: form.embedding.api_key.trim(),
          clear_api_key: form.embedding.clear_api_key,
        },
      }, { onAccessFailure: reportAccessFailure });
      setServerData(updated);
      setForm(formFromServer(updated));
      const warnText = updated.warnings?.length ? ` 注意：${updated.warnings.join(" ")}` : "";
      setBanner({
        tone: updated.warnings?.length ? "warn" : "ok",
        text: `配置已保存并热加载生效（无需重启服务）。${warnText}`,
      });
      onRefreshSession?.();
    } catch (error) {
      setBanner({ tone: "error", text: error.message || "保存失败，请检查配置后重试。" });
    } finally {
      setSaving(false);
    }
  }

  const plannerPresets = serverData?.presets?.planner ?? [];
  const embeddingPresets = serverData?.presets?.embedding ?? [];
  const sourceLabel = serverData?.source === "console" ? "控制台热配置" : serverData?.source === "env" ? "环境变量" : "默认内置模式";

  return <section className="ai-settings-page" aria-labelledby="ai-settings-title">
    <header className="ai-settings-header">
      <div>
        <h1 id="ai-settings-title"><Cpu size={20} aria-hidden="true" /> AI 模型配置</h1>
        <p>为 Agent 控制台配置外部或本地 OpenAI 兼容大模型，保存后热生效，无需重启容器。</p>
      </div>
      <button type="button" className="ops-quiet-button" disabled={loading} onClick={() => load()}>
        <RefreshCw size={14} aria-hidden="true" /> 刷新状态
      </button>
    </header>

    {serverData && (
      <div className="ai-settings-status-bar" aria-label="当前 AI 运行状态">
        <span className="ai-settings-pill" data-tone={serverData.planner?.active ? "ok" : "warn"}>
          <Sparkles size={13} aria-hidden="true" />
          对话与规划：{serverData.planner?.active ? `大模型已就绪（${serverData.planner.model}）` : "内置规则模式"}
        </span>
        <span className="ai-settings-pill" data-tone={serverData.embedding?.active ? "ok" : ""}>
          知识检索：{serverData.embedding?.active ? `混合向量检索（${serverData.embedding.model}）` : "内置 BM25 检索"}
        </span>
        <span className="ai-settings-pill">配置来源：{sourceLabel}</span>
        {serverData.locked && (
          <span className="ai-settings-pill" data-tone="warn">
            <Lock size={13} aria-hidden="true" /> 环境变量只读锁定
          </span>
        )}
      </div>
    )}

    {serverData?.locked && (
      <div className="ai-settings-banner" data-tone="warn" role="status">
        当前实例已通过环境变量 <code>DEVICEOPS_LLM_CONFIG_LOCKED=1</code> 锁定模型配置。页面仅展示脱敏状态与连通性测试，如需修改请更新部署环境变量。
      </div>
    )}

    {serverData && !serverData.locked && !serverData.encryption_ready && (
      <div className="ai-settings-banner" data-tone="warn" role="status">
        服务端尚未配置 32 字节主加密密钥（<code>DEVICEOPS_CONFIG_ENCRYPTION_KEY</code> 或 <code>DEVICEOPS_CONFIG_ENCRYPTION_KEY_FILE</code>），控制台暂不可持久化保存 API Key。使用官方 Docker Compose 预览会自动生成该密钥。
      </div>
    )}

    {banner && (
      <div className="ai-settings-banner" data-tone={banner.tone} role="status">{banner.text}</div>
    )}

    {loading && !serverData ? (
      <p className="ai-settings-hint">正在读取当前 AI 模型配置…</p>
    ) : (
      <form onSubmit={handleSave} style={{ display: "grid", gap: "16px" }}>
        <ModelSection
          title="对话与规划模型（主配置）"
          description="用于 Agent 控制台自然语言查询规划、智能分析与操作草稿起草。关闭或未配置时自动运行在内置规则模式。"
          target="planner"
          value={form.planner}
          presets={plannerPresets}
          disabled={readOnly}
          probing={probingTarget === "planner"}
          probeResult={probes.planner}
          onChange={next => setForm(prev => ({ ...prev, planner: next }))}
          onProbe={() => handleProbe("planner")}
        />

        <div className="panel ai-settings-card">
          <div className="ai-settings-card-head">
            <div>
              <h2>向量检索 Embedding（可选高级）</h2>
              <p>未启用时自动使用内置 BM25 词法检索，零外部调用；启用后将热升级为 BM25 + 向量混合召回。</p>
            </div>
            <button type="button" className="ops-quiet-button" onClick={() => setEmbeddingOpen(v => !v)}>
              {embeddingOpen ? "收起配置" : "展开配置"}
            </button>
          </div>
          {embeddingOpen && (
            <ModelSection
              title="Embedding 端点"
              description="需兼容 OpenAI /v1/embeddings 接口。本地模型（如 Ollama nomic-embed-text）可免 API Key。"
              target="embedding"
              value={form.embedding}
              presets={embeddingPresets}
              disabled={readOnly}
              probing={probingTarget === "embedding"}
              probeResult={probes.embedding}
              onChange={next => setForm(prev => ({ ...prev, embedding: next }))}
              onProbe={() => handleProbe("embedding")}
            />
          )}
        </div>

        {!readOnly && (
          <div className="ai-settings-actions">
            <button type="submit" className="ai-settings-primary-btn" disabled={saving}>
              {saving ? "正在保存并热加载…" : "保存并立即生效"}
            </button>
            {serverData?.updated_by && (
              <span className="ai-settings-hint">
                上次更新：{serverData.updated_by}（版本 #{serverData.revision}）
              </span>
            )}
          </div>
        )}
      </form>
    )}

    <details className="panel ai-settings-card ai-settings-cli-note">
      <summary>独立命令行助手（AI CLI）如何配置 API Key？</summary>
      <p className="ai-settings-hint">
        为保证管理员凭据安全，服务端不会向外部 CLI 下发 API Key。使用仓库内 <code>cli/</code> 独立终端助手时，在 <code>cli/.env</code> 中配置即可（参见 <code>cli/.env.example</code>）：
      </p>
      <pre>{`LLM_PROVIDER=deepseek
LLM_MODEL=deepseek-chat
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_API_KEY=你的密钥
DEVICEOPS_API_BASE_URL=http://127.0.0.1:18080`}</pre>
    </details>
  </section>;
}
