export const parameterPlatforms = ["Windows", "macOS", "Linux", "Android"];

export const parameterControlTypes = {
  range: "滑块", boolean: "开关", time: "时间", number: "数字", select: "下拉选项", text: "文本",
};

export const parameterSeeds = [
  ["screen_brightness", "屏幕亮度", "range", 70, 0, 100],
  ["volume_level", "系统音量", "range", 45, 0, 100],
  ["auto_reboot_enabled", "定时自动重启", "boolean", false],
  ["auto_reboot_time", "重启时间点", "time", "03:00"],
  ["screen_timeout_sec", "屏幕休眠时间", "number", 300, 15, 3600, [], "1.20.0"],
  ["agent_log_level", "Agent 日志级别", "select", "info", null, null, ["debug", "info", "warn", "error"], "1.20.0"],
  ["heartbeat_interval_sec", "心跳上报周期", "number", 60, 10, 600, [], "1.21.0"],
].map(([key, name, type, defaultValue, min, max, options = [], minVersion = "1.16.0"]) =>
  ({ key, name, type, defaultValue, min, max, options, minVersion, platforms: [...parameterPlatforms], enabled: true }));

export const templateSeeds = [
  { id: "counter", name: "门诊窗口标准", values: {
    screen_brightness: 85, volume_level: 55, auto_reboot_enabled: false, auto_reboot_time: "03:00",
    screen_timeout_sec: 600, agent_log_level: "info", heartbeat_interval_sec: 30,
  }, enabled: true },
  { id: "night", name: "夜间低功耗", values: {
    screen_brightness: 30, volume_level: 25, auto_reboot_enabled: true, auto_reboot_time: "03:30",
    screen_timeout_sec: 120, heartbeat_interval_sec: 90,
  }, enabled: true },
  { id: "station", name: "场站边缘终端", values: {
    screen_brightness: 65, volume_level: 35, auto_reboot_enabled: true, auto_reboot_time: "04:15",
    agent_log_level: "warn", heartbeat_interval_sec: 45,
  }, enabled: true },
];

export const numericParameter = type => type === "number" || type === "range";
export const splitParameterOptions = text => [...new Set(text.split(/[,，\n]/).map(option => option.trim()).filter(Boolean))];
export const validParameterKey = key => typeof key === "string" && /^[a-z][a-z0-9_]{1,63}$/.test(key) &&
  !["constructor", "prototype", "__proto__"].includes(key);

export function commonParameterPlatforms(definitions) {
  return parameterPlatforms.filter(platform => definitions.every(definition => definition.platforms.includes(platform)));
}

export function parameterValueText(value) {
  if (typeof value === "boolean") return value ? "开启" : "关闭";
  return String(value ?? "—");
}

export function validateParameterValue(definition, value) {
  if (definition.type === "boolean") return typeof value === "boolean" ? "" : "请选择开启或关闭。";
  if (definition.type === "time") return /^([01]\d|2[0-3]):[0-5]\d$/.test(value) ? "" : "请输入有效的 24 小时时间。";
  if (definition.type === "select") return definition.options.includes(value) ? "" : "请选择一个已登记的值。";
  if (definition.type === "text") return typeof value === "string" && value.length <= 120 ? "" : "文本最多 120 个字符。";
  return Number.isFinite(value) && value >= definition.min && value <= definition.max ? "" :
    `数值须介于 ${definition.min} 与 ${definition.max} 之间。`;
}

export function validateParameter(definition, siblings, previous) {
  if (!definition.name) return "请填写参数中文名。";
  if (!validParameterKey(definition.key)) {
    return "参数 Key 以小写字母开头，包含 2–64 个小写字母、数字或下划线。";
  }
  if (siblings.some(item => item.key === definition.key && item.key !== previous?.key)) return "此参数 Key 已登记。";
  if (!/^\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(definition.minVersion)) return "请填写完整的最低 Agent 版本，例如 1.21.0。";
  if (!definition.platforms.length || !definition.platforms.every(platform => parameterPlatforms.includes(platform))) {
    return "请至少勾选一个适用平台。";
  }
  if (numericParameter(definition.type) &&
    (!Number.isFinite(definition.min) || !Number.isFinite(definition.max) || definition.min >= definition.max)) {
    return "取值范围须为有限数值，且最大值大于最小值。";
  }
  if (definition.type === "select" && (!definition.options.length || definition.options.length > 20)) {
    return "请输入 1–20 个下拉选项。";
  }
  const issue = validateParameterValue(definition, definition.defaultValue);
  return issue ? "默认值无效。" + issue : "";
}

export function initialParameterValue(type, min, options) {
  if (numericParameter(type)) return min;
  if (type === "boolean") return false;
  if (type === "time") return "00:00";
  return type === "select" ? options[0] ?? "" : "";
}
