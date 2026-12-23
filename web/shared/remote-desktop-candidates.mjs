import { readDeviceDetail } from "../management-client.mjs";
import { normalizeDevicePlatform } from "./organization-client.mjs";

export async function readRemoteDesktopCandidate(device, signal, read = readDeviceDetail) {
  signal.throwIfAborted();
  const detail = await read(device.id, signal);
  signal.throwIfAborted();
  const platform = normalizeDevicePlatform(device.platform);
  if (detail?.id !== device.id || detail.canWrite !== true || detail.status !== "online" ||
      !platform || normalizeDevicePlatform(detail.platform) !== platform) return null;
  return detail;
}
