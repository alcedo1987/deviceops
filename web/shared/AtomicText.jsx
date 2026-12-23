import React, { useEffect, useRef, useState } from "react";
import { Copy } from "lucide-react";
import "./shared.css";

export function AtomicText({ value, displayValue, href, tooltip, copyable = true, copyLabel = "复制完整值", empty = "—" }) {
  const raw = value == null ? "" : String(value);
  const [feedback, setFeedback] = useState(null);
  const result = feedback?.raw === raw ? feedback : null;
  const text = raw ? (result?.failed ? raw : displayValue ?? raw) : empty;
  const generation = useRef(0);

  useEffect(() => {
    return () => { generation.current += 1; };
  }, [raw]);

  async function copy() {
    const request = ++generation.current;
    setFeedback(null);
    try {
      await navigator.clipboard.writeText(raw);
      if (request === generation.current) setFeedback({ raw, message: "已复制完整值" });
    } catch {
      if (request === generation.current) setFeedback({ raw, message: "复制失败，请手动复制", failed: true });
    }
  }

  return <span className="shared-atomic">
    <code className="shared-atomic-value" title={tooltip ?? (raw || undefined)} dir="auto">{href && raw ?
      <a href={href}>{text}</a> : text}</code>
    {!!raw && copyable && <button type="button" className="shared-icon-button" title={copyLabel} aria-label={copyLabel} onClick={copy}>
      <Copy size={14} aria-hidden="true"/>
    </button>}
    {copyable && <span className="shared-sr-only" role="status">{result?.message ?? ""}</span>}
  </span>;
}
