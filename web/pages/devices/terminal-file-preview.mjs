const encoder = new TextEncoder();
const KiB = 1024;
export const MB = 1_000_000;

export function previewSize(bytes) {
  if (bytes >= KiB ** 2) return `${(bytes / KiB ** 2).toFixed(1)} MB`;
  if (bytes >= KiB) return `${(bytes / KiB).toFixed(1)} KB`;
  return `${bytes} B`;
}

export function matchesPreviewName(name, query) {
  const mask = query.trim().toLowerCase();
  const target = name.toLowerCase();
  if (!/[*?]/.test(mask)) return target.includes(mask);
  let letter = 0;
  let pattern = 0;
  let wildcard = -1;
  let wildcardEnd = 0;
  while (letter < target.length) {
    if (mask[pattern] === "?" || mask[pattern] === target[letter]) {
      letter++;
      pattern++;
    } else if (mask[pattern] === "*") {
      wildcard = pattern++;
      wildcardEnd = letter;
    } else if (wildcard >= 0) {
      letter = ++wildcardEnd;
      pattern = wildcard + 1;
    } else {
      return false;
    }
  }
  return /^\**$/.test(mask.slice(pattern));
}

export function previewFiles(device, rule) {
  if (!rule) return [];
  const stamp = "2026-11-21 10:34:38";
  const log = (level, message) => `${stamp} [${level}] ${message}\n`;
  const banner = log("INFO", `离线合成终端 ${device.id} · ${rule.platform}`);
  const file = (name, text, changed = "11-21 10:34", padding = 0) => ({
    name, text, changed, size: Math.max(encoder.encode(text).length, padding)
  });
  const json = content => JSON.stringify({ fixture: true, ...content }, null, 2) + "\n";
  const fixtures = {
    agent: [
      file("device-agent.log", banner + log("INFO", "合成心跳正常，已收到配置快照。") + log("INFO", "白名单目录演练。")),
      file("device-agent.1.log", banner + log("WARN", "合成网络采样延迟，已重试。"), "11-21 09:50", 32 * KiB),
      file("health-summary.json", json({ device: device.id, platform: rule.platform, status: "sample" }), "11-20 18:40"),
    ],
    app: [
      file("frontdesk.log", banner + log("INFO", "合成业务进程就绪。") + log("WARN", "本地表单预检耗时 182ms。")),
      file("frontend-startup.txt", banner + log("INFO", "读取合成模板 v3。"), "11-21 10:16"),
      file("http-summary.log", banner + log("INFO", "合成请求已脱敏，不含身份信息。"), "11-21 09:49", 24 * KiB),
    ],
    dumps: [
      file(`crash-${device.id}.log`, banner + log("ERROR", "模拟应用异常退出，退出码 139。") +
        log("INFO", "堆栈样例：AppMain → RenderPanel → RefreshView。")),
      file(`mini-${device.id}.dmp`, banner + log("ERROR", "合成 Dump 头部样例，正文为填充数据。"), "11-21 10:30", 256 * KiB),
      file(`full-${device.id}.dmp`, banner + "超限演练夹具。\n", "11-21 09:58", 108 * MB),
    ],
    config: [
      file("runtime-settings.json", json({ restart: false, brightness: 68, volume: 40 })),
      file("device-capabilities.json", json({ platform: rule.platform, readOnly: true }), "11-21 10:05"),
    ],
  };
  const files = fixtures[rule.fixture] ?? rule.extensions.map((mask, index) => {
    const extension = mask.replace(/^\*\./, "");
    return file(`policy-sample-${index + 1}.${extension}`, extension === "json" ? json({ device: device.id }) :
      banner + log("INFO", "已加载合成文件样例。"));
  });
  return files.filter(({ name }) => rule.extensions.some(mask => matchesPreviewName(name, mask)));
}

const crcTable = Array.from({ length: 256 }, (_, index) => {
  let crc = index;
  for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
  return crc >>> 0;
});

// 仅将演示生成的字节按 ZIP 存储格式组合，终端目录和磁盘不参与。
function packStoredZip(parts) {
  let bodySize = 0;
  let directorySize = 0;
  const entries = parts.map(part => {
    const name = encoder.encode(part.name);
    let crc = 0xffffffff;
    for (const byte of part.bytes) crc = (crc >>> 8) ^ crcTable[(crc ^ byte) & 255];
    const entry = { name, crc: (crc ^ 0xffffffff) >>> 0, bytes: part.bytes, offset: bodySize };
    bodySize += 30 + name.length + part.bytes.length;
    directorySize += 46 + name.length;
    return entry;
  });
  const bytes = new Uint8Array(bodySize + directorySize + 22);
  const view = new DataView(bytes.buffer);
  const short = (at, value) => view.setUint16(at, value, true);
  const long = (at, value) => view.setUint32(at, value, true);
  const date = (46 << 9) | (11 << 5) | 21;
  let central = bodySize;
  for (const { name, crc, bytes: entryBytes, offset } of entries) {
    long(offset, 0x04034b50);
    short(offset + 4, 20);
    short(offset + 6, 0x0800);
    short(offset + 12, date);
    long(offset + 14, crc);
    long(offset + 18, entryBytes.length);
    long(offset + 22, entryBytes.length);
    short(offset + 26, name.length);
    bytes.set(name, offset + 30);
    bytes.set(entryBytes, offset + 30 + name.length);
    long(central, 0x02014b50);
    short(central + 4, 20);
    short(central + 6, 20);
    short(central + 8, 0x0800);
    short(central + 14, date);
    long(central + 16, crc);
    long(central + 20, entryBytes.length);
    long(central + 24, entryBytes.length);
    short(central + 28, name.length);
    long(central + 42, offset);
    bytes.set(name, central + 46);
    central += 46 + name.length;
  }
  long(central, 0x06054b50);
  short(central + 8, entries.length);
  short(central + 10, entries.length);
  long(central + 12, directorySize);
  long(central + 16, bodySize);
  return bytes;
}

async function sha256(bytes) {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(hash, byte => byte.toString(16).padStart(2, "0")).join("");
}

export async function buildPreviewPull(files, zip) {
  const parts = files.map(file => {
    const bytes = new Uint8Array(file.size).fill(32);
    bytes.set(encoder.encode(file.text));
    const extension = file.name.split(".").at(-1);
    const mime = { json: "application/json", dmp: "application/octet-stream" }[extension] ?? "text/plain";
    return { name: file.name, bytes, mime };
  });
  const payload = zip ? { bytes: packStoredZip(parts), mime: "application/zip" } : parts.length === 1 ? parts[0] : null;
  const total = files.reduce((sum, file) => sum + file.size, 0);
  const digestBytes = payload?.bytes ?? encoder.encode(JSON.stringify(await Promise.all(parts.map(async part =>
    ({ name: part.name, sha256: await sha256(part.bytes), bytes: part.bytes.length })))));
  return {
    digest: await sha256(digestBytes),
    digestLabel: payload ? "完整 SHA-256" : "文件组摘要 SHA-256",
    files: files.map(({ name, size }) => ({ name, size: previewSize(size) })),
    hasManifest: zip || files.length > 1 || total > 4 * KiB || parts[0].mime === "application/octet-stream",
    size: previewSize(payload?.bytes.length ?? total),
    text: new TextDecoder().decode(parts[0].bytes.subarray(0, 1024)).trim(),
    payload,
    parts: payload ? null : parts,
  };
}
