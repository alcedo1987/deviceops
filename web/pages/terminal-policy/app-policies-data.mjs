import { comparablePolicyPath, invalidPolicyPathSegment, isSensitivePolicyPathSegment,
  normalizedPolicyPath, platforms, policyRootError } from "./pull-policies-data.mjs";

const protectedServices = new Set([
  "lsass", "services", "winlogon", "rpcss", "dcomlaunch", "systemd", "init", "dbus",
  "sshd", "launchd", "loginwindow", "system_server", "surfaceflinger", "deviceagent", "device-agent",
]);

export function isProtectedService(name) {
  return protectedServices.has(name.trim().toLowerCase().replace(/\.(?:exe|service)$/i, "").split("@")[0]);
}

export function serviceNameError(name) {
  if (isProtectedService(name)) return "系统核心保护服务不可加入白名单。";
  return /^[\w\p{L}.-][\w\p{L} .@-]{0,79}$/u.test(name) ? "" : "请填写有效的业务服务名。";
}

function relativePathError(value, platform) {
  if (!value) return "请填写相对于业务根目录的路径。";
  if (/^(?:[a-z]:|[\\/~])/i.test(value)) return "请填写业务根目录内的相对路径。";
  const parts = value.split(/[\\/]/);
  if (parts.some(part => part.trim() === "..")) return "相对路径不能包含 .. 路径穿越。";
  if (parts.some(part => invalidPolicyPathSegment(part, platform) || isSensitivePolicyPathSegment(part))) {
    return "路径含无效目录名、保留名称或特殊字符。";
  }
  if (!/\.(?:json|ini|ya?ml|xml|conf)$/i.test(parts.at(-1))) return "配置文件须使用 .json、.ini、.yaml、.xml 或 .conf 扩展名。";
  return "";
}

function uniqueValues(values, platform) {
  return new Set(values.map(value => comparablePolicyPath(value, platform))).size === values.length;
}

export const appPolicyFields = {
  name: "应用名称", platform: "适用平台", nodeId: "适用组织", root: "业务根目录",
  paths: "配置文件路径", services: "白名单业务服务",
};

export function validateAppPolicy(draft, scopeIsValid) {
  const { platform, nodeId, enabled } = draft;
  const name = draft.name.trim();
  if (!name) return { error: "请填写应用名称。" };
  if (!platforms.includes(platform)) return { error: "请选择有效的适用平台。" };
  if (!scopeIsValid) return { error: "请从设备组织树选择适用组织范围。" };
  const problem = policyRootError(draft.root, platform);
  if (problem) return { error: problem };

  const paths = draft.paths.map(path => path.trim());
  if (!paths.length) return { error: "请至少登记一项配置文件路径。" };
  for (const path of paths) {
    const error = relativePathError(path, platform);
    if (error) return { error };
  }
  const canonicalPaths = paths.map(path => normalizedPolicyPath(path, platform));
  if (!uniqueValues(canonicalPaths, platform)) return { error: "请移除重复的配置文件路径。" };

  const services = draft.services.map(service => service.trim());
  if (services.some(serviceNameError)) return { error: "请检查白名单服务。系统核心保护服务不可加入。" };
  if (!uniqueValues(services, platform)) return { error: "请移除重复的服务。" };

  return { record: { name, platform, nodeId, root: normalizedPolicyPath(draft.root, platform), paths: canonicalPaths, services, enabled } };
}

export function eligibleReportedServices(devices, platform, contains) {
  const catalog = new Map();
  for (const device of devices) {
    if (device.platform !== platform || !contains(device.nodeId)) continue;
    for (const name of device.services) {
      const key = comparablePolicyPath(name, platform);
      const entry = catalog.get(key) ?? { name, deviceIds: [] };
      if (entry.deviceIds.length < 3 && !entry.deviceIds.includes(device.id)) entry.deviceIds.push(device.id);
      catalog.set(key, entry);
    }
  }
  return [...catalog.values()];
}
