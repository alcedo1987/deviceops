import assert from "node:assert/strict";
import test from "node:test";
import { isProtectedService, validateAppPolicy } from "./app-policies-data.mjs";
import { commonParameterPlatforms, parameterSeeds, validateParameter, validParameterKey } from "./parameter-policies-data.mjs";
import { policyRootError, validatePullPolicy } from "./pull-policies-data.mjs";

test("白名单接受体积和留存上限，拒绝超限与额外扩展名", () => {
  const draft = { name: "合成", platform: "Windows", nodeId: "", path: "C:\\DeviceOps\\Logs", extensionText: "*.LOG",
    maxMB: 100, retentionHours: 168 };
  const validate = patch => validatePullPolicy({ ...draft, ...patch }, [], null, new Map(), { live: true });
  assert.deepEqual(validate({}).record.extensions, ["*.log"]);
  assert.match(validate({ maxMB: 101 }).error, /100/);
  assert.match(validate({ retentionHours: 169 }).error, /168/);
  assert.match(validate({ extensionText: Array.from({ length: 33 }, (_, index) => "*.ext" + index).join(",") }).error, /扩展名/);
});

test("本地表单拦截试图跨出业务目录及受保护服务", () => {
  for (const path of ["C:\\", "C:\\data\\..\\logs", "C:\\Windows\\Logs", "C:\\data\\COM¹"]) {
    assert.ok(policyRootError(path, "Windows"), path);
  }
  for (const service of ["lsass.exe", "sshd.service", "systemd@synthetic.service"]) assert.equal(isProtectedService(service), true);
  const draft = { name: "合成档案", platform: "Linux", nodeId: "synthetic", root: "/opt/deviceops", paths: ["config.yaml"],
    services: ["app-worker.service"], enabled: true };
  assert.equal(validateAppPolicy(draft, true).record.paths[0], "config.yaml");
  assert.match(validateAppPolicy({ ...draft, paths: ["../config.yaml"] }, true).error, /穿越/);
  assert.match(validateAppPolicy({ ...draft, paths: ["config.exe"] }, true).error, /扩展名/);
});

test("参数键、种子与模板共同平台校验", () => {
  assert.equal(parameterSeeds.length, 7);
  assert.ok(parameterSeeds.every(seed => !validateParameter(seed, [])));
  for (const key of ["__proto__", "constructor", "prototype", "UpperCase"]) assert.equal(validParameterKey(key), false);
  assert.deepEqual(commonParameterPlatforms([{ platforms: ["Windows", "Linux"] }, { platforms: ["Linux", "Android"] }]), ["Linux"]);
  assert.deepEqual(commonParameterPlatforms([{ platforms: ["Windows"] }, { platforms: ["Linux"] }]), []);
});
