import assert from "node:assert/strict";
import test from "node:test";
import { statusPresentation } from "./status.mjs";

test("status labels use the domain's wire meaning", () => {
  assert.deepEqual(statusPresentation("releaseBatchDevice", "needs_attended"), { label: "需人工接管", tone: "warning" });
  assert.deepEqual(statusPresentation("releaseAttendance", "dispatching"), { label: "人工接管中", tone: "info" });
  assert.deepEqual(statusPresentation("releaseAttendance", "delivery_unknown"), { label: "接管送达待核验", tone: "warning" });
  assert.deepEqual(statusPresentation("releaseBatchDevice", "succeeded"), { label: "成功", tone: "success" });
  assert.deepEqual(statusPresentation("releaseAttendance", "succeeded"), { label: "人工安装成功", tone: "success" });
  assert.equal(statusPresentation("device", "error").label, "故障");
  assert.equal(statusPresentation("enrollment", "active").label, "已生效");
});

test("recovery labels preserve independent verification semantics", () => {
  assert.equal(statusPresentation("recoveryExecution", "SCHEDULED").label, "已安排重启");
  assert.equal(statusPresentation("recoveryExecution", "EFFECT_UNKNOWN").label, "效果待核验");
  assert.equal(statusPresentation("recoveryExecution", "VERIFIED").label, "已独立核验");
});

test("missing and unrecognized statuses use a neutral presentation", () => {
  for (const [domain, status] of [["__proto__", "online"], ["device", "toString"], ["device", null], ["enrollment", "online"]]) {
    assert.deepEqual(statusPresentation(domain, status), { label: "状态待确认", tone: "neutral" });
  }
});
