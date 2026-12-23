export const platforms = ["Windows", "macOS", "Linux", "Android"];

const systemUnix = new Set(["boot", "dev", "bin", "sbin", "proc", "sys", "root", "lib", "lib32", "lib64", "usr", "system", "private"]);
const sensitive = new Set(["shadow", "shadow-", "gshadow", "passwd", "sudoers", "sudoers.d", "sudo.conf", "ssh", "sshd_config", ".ssh", ".gnupg",
  ".aws", "sam", "system32", "ntds", "security", "keychains", "credentials", "hosts", "authtok", "pam.d", "ssl", "pki", "crypto"]);
const windowsSystemRoots = new Set(["windows", "winnt", "$recycle.bin", "system volume information"]);
const windowsBroadRoots = new Set(["programdata", "users", "program files", "program files (x86)"]);
const unixBroadRoots = new Set(["etc", "var", "data", "home", "users", "library"]);
const unixSystemPrefixes = ["etc/init.d", "etc/systemd", "var/lib/dpkg", "data/system", "library/keychains"];

export const splitPolicyText = value => value.split(/[\n,，]/).map(piece => piece.trim()).filter(Boolean);
export const normalizedPolicyPath = (value, platform) => value.trim().replace(/[\\/]/g, platform === "Windows" ? "\\" : "/")
  .replace(/[\\/]+$/, "");
export const comparablePolicyPath = (value, platform) => platform === "Windows" ? value.toLowerCase() : value;
export const isSensitivePolicyPathSegment = part => sensitive.has(part.toLowerCase());

export function invalidPolicyPathSegment(part, platform) {
  return !/^[-\w.\p{L}\p{N} ]+$/u.test(part) || part.startsWith(".") || part.trim() !== part || part.endsWith(".") ||
    (platform === "Windows" && /^(?:con|aux|prn|nul|com[0-9¹²³]|lpt[0-9¹²³])(?:\.|$)/i.test(part));
}

// This is a UI check for illustrative policy drafts. Path resolution and enforcement belong to the service.
export function policyRootError(root, platform) {
  const value = String(root ?? "").trim();
  const windows = platform === "Windows";
  const canonical = value.replaceAll("\\", "/").replace(/\/+$/, "");
  const segments = canonical.split("/");
  if (!value) return "请填写业务目录的绝对路径。";
  if (segments.some(part => part.trim() === "..")) return "已拒绝 .. 路径穿越。";
  if (!canonical || value.startsWith("~") || segments.some(isSensitivePolicyPathSegment)) return "已拒绝系统根目录或敏感系统路径。";
  if (windows ? !/^[a-z]:\/[^/]/i.test(canonical) : !/^\/[^/]/.test(canonical) || value.includes("\\")) {
    return /^[a-z]:$/i.test(canonical) ? "已拒绝磁盘根目录。请登记专用业务目录。" : "请填写当前平台上的本地绝对目录。";
  }

  const parts = segments.slice(1);
  const names = parts.map(part => part.toLowerCase());
  if (windows && (windowsSystemRoots.has(names[0]) || names.length === 1 && windowsBroadRoots.has(names[0]))) {
    return "已拒绝系统根目录或敏感系统路径。请登记专用业务目录。";
  }
  if (parts.some((part, index) => invalidPolicyPathSegment(part, platform) &&
    !(windows && index === 0 && names[0] === "program files (x86)"))) {
    return "目录含无效目录名、保留名称或特殊字符。";
  }
  const unixPath = names.join("/");
  if (!windows && (systemUnix.has(names[0]) || names.length === 1 && unixBroadRoots.has(names[0]) ||
    unixSystemPrefixes.some(prefix => unixPath === prefix || unixPath.startsWith(prefix + "/")))) {
    return "已拒绝系统根目录或敏感系统路径。请登记专用业务目录。";
  }
  return "";
}

const pullFields = {
  name: "规则名称", platform: "适用平台", nodeId: "适用组织", path: "目录路径", extensions: "允许扩展名",
  maxMB: "单次体积上限", retentionHours: "留存时长",
};

export function validatePullPolicy(draft, rows, previous, orgPaths, { live = false } = {}) {
  const { platform, nodeId } = draft;
  const name = draft.name.trim();
  if (!name) return { error: "请填写规则名称。" };
  if (!platforms.includes(platform)) return { error: "请选择有效的适用平台。" };
  if (nodeId && (live ? !/^[a-f0-9]{64}$/.test(nodeId) : !orgPaths.has(nodeId))) {
    return { error: "请选择有效的适用组织范围。" };
  }
  const error = policyRootError(draft.path, platform);
  if (error) return { error };

  const path = normalizedPolicyPath(draft.path, platform);
  const extensions = [...new Set(splitPolicyText(draft.extensionText).map(value => value.toLowerCase()))];
  if (!extensions.length || extensions.length > 32 || extensions.some(value => !/^\*\.[a-z0-9]{1,12}$/.test(value))) {
    return { error: "请填写有效的扩展名规则，例如 *.log, *.txt。" };
  }
  const maxMB = Number(draft.maxMB);
  const retentionHours = Number(draft.retentionHours);
  if (!Number.isSafeInteger(maxMB) || maxMB < 1 || maxMB > 100) return { error: "单次体积上限须为 1–100 MB 的整数。" };
  if (!Number.isSafeInteger(retentionHours) || retentionHours < 1 || retentionHours > 168) {
    return { error: "留存时长须为 1–168 小时的整数。" };
  }
  const comparablePath = comparablePolicyPath(path, platform);
  if (rows.some(item => item.id !== previous?.id && item.platform === platform && item.nodeId === nodeId &&
    comparablePath === comparablePolicyPath(item.path, platform))) {
    return { error: "当前平台和组织范围已有同目录规则。" };
  }

  const record = { ...previous, id: previous?.id ?? (live ? undefined : "pull-custom-" + crypto.randomUUID()), name, platform, nodeId, path,
    maxMB, extensions, retentionHours, enabled: previous?.enabled ?? true };
  const changes = previous && Object.entries(pullFields).flatMap(([key, label]) => {
    if (JSON.stringify(record[key]) === JSON.stringify(previous[key])) return [];
    const unit = key === "maxMB" ? " MB" : key === "retentionHours" ? " 小时" : "";
    return [unit ? `${label} ${previous[key]}${unit} → ${record[key]}${unit}` : label];
  });
  if (changes && !changes.length) return { error: "尚未修改任何策略字段。" };
  const verb = previous ? "已修改拉取白名单目录" : "已新增拉取白名单目录";
  return { record, summary: [verb, name, platform, changes && "修改 " + changes.join("、")].filter(Boolean).join(" · ") };
}
