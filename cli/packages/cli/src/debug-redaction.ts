const SENSITIVE_KEY = /(^|_)(token|secret|password)$/i;

function redactString(value: string): string {
  return value
    .replace(/(\/bootstrap\/)[A-Za-z0-9._~-]+/gi, "$1[REDACTED]")
    .replace(/(installer_key=)[^\s&"']+/gi, "$1[REDACTED]")
    .replace(/(authorization:\s*bearer\s+)[^\s,"'}]+/gi, "$1[REDACTED]");
}

function isSensitiveKey(key: string): boolean {
  const normalized = key.toLowerCase();
  return normalized === "bootstrap_url" || normalized === "installer_key" || SENSITIVE_KEY.test(key);
}

/**
 * 复制并递归清洗 DEBUG 数据，避免一次性 bootstrap URL 和密钥进入日志。
 * 正常工具返回值不经过本函数，仍可向当前操作员展示一次。
 */
export function redactDebugValue(value: unknown, seen = new WeakSet<object>()): unknown {
  if (typeof value === "string") return redactString(value);
  if (value === null || typeof value !== "object") return value;
  if (seen.has(value)) return "[Circular]";
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactDebugValue(item, seen));
  }

  const output: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    output[key] = isSensitiveKey(key) ? "[REDACTED]" : redactDebugValue(item, seen);
  }
  return output;
}
