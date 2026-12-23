import assert from "node:assert/strict";
import { test } from "node:test";
import { readRemoteDesktopCandidate } from "./remote-desktop-candidates.mjs";

test("preflight checks fresh device identity, all supported platforms, online state and current permission", async () => {
  const controller = new AbortController();
  for (const [platform, alias] of [["android", "AND"], ["linux", "linux"], ["windows", "win"], ["macos", "mac"]]) {
    const device = {id: "demo-device", platform};
    const detail = {id: device.id, platform: alias, status: "online", canWrite: true};
    assert.equal(await readRemoteDesktopCandidate(device, controller.signal, async id => {
      assert.equal(id, device.id);
      return detail;
    }), detail);
    for (const rejection of [{id: "other"}, {status: "offline"}, {platform: "unknown"}, {canWrite: false}]) {
      assert.equal(await readRemoteDesktopCandidate(device, controller.signal, async () => ({...detail, ...rejection})), null);
    }
  }
  const stale = readRemoteDesktopCandidate({id: "demo-device", platform: "android"}, controller.signal, async () => {
    controller.abort();
    return {id: "demo-device", platform: "android", status: "online", canWrite: true};
  });
  await assert.rejects(stale, {name: "AbortError"});
});
