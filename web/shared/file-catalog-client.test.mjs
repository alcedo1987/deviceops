import assert from "node:assert/strict";
import test from "node:test";
import {
  ARTIFACT_PURPOSES, MAX_ARTIFACT_BYTES, artifactDownloadHref, artifactMismatchReasons,
  artifactPartition, canEditArtifact, digestArtifact, fileCatalogURL, loadFileCatalog,
  partitionAllowed, patchArtifactMetadata, uploadArtifact,
} from "./file-catalog-client.mjs";

const prefix = "/api/v1/ops/catalog";
const partition = { scope_mode: "restricted", scope_key: "site", scope_value: "A" };
const signal = new AbortController().signal;
const sha256 = "d".repeat(64);
const fileRow = {
  ...partition, file_id: "artifact-one", file_name: "package.apk", sha256, file_size: 3,
  file_type: "apk", purpose_source: "legacy_fallback", purpose: "business_app",
  platform: "android", target_models: null, artifact_version: null,
};

test("authorized B6 list uses exact filter keys and valid explicit pagination", async () => {
  const filters = { ...partition, purpose: "business_app", file_type: "apk", platform: "android",
    target_model: " MODEL&1 ", q: " 测试 ", org_node_id: "unsupported" };
  const href = fileCatalogURL({ page: 2, pageSize: 20, filters });
  assert.equal(new URL(href, "http://fixture.invalid").pathname, prefix + "/files");
  assert.deepEqual(Object.fromEntries(new URL(href, "http://fixture.invalid").searchParams), {
    page: "2", page_size: "20", ...partition, purpose: "business_app", file_type: "apk", platform: "android",
    target_model: "MODEL&1", q: "测试",
  });
  assert.throws(() => fileCatalogURL({ filters: { scope_value: "A" } }), /筛选条件无效/);
  assert.throws(() => fileCatalogURL({ filters: { scope_mode: "global_shared", scope_key: "site" } }), /筛选条件无效/);
  assert.throws(() => fileCatalogURL({ filters: { purpose: "toString" } }), /筛选条件无效/);
  assert.deepEqual(await loadFileCatalog({ page: 2, pageSize: 20, filters }, signal, async (path, sentSignal) => {
    assert.equal(path, href);
    assert.equal(sentSignal, signal);
    return { result: { files: [fileRow], page: 2, page_size: 20, total: 21 }, canWrite: true };
  }), { items: [fileRow], total: 21, canWrite: true });
  await assert.rejects(loadFileCatalog({}, signal, async () =>
    ({ result: { files: [fileRow, fileRow], page: 1, page_size: 10, total: 2 } })), /无法核对/);
});

test("organization paths map only to the authoritative last pair and scopes preserve write gates", () => {
  const node = { kind: "organization", selectable: true, path: [{ key: "region", value: "east" }, { key: "site", value: "A" }] };
  assert.deepEqual(artifactPartition(node), partition);
  assert.equal(artifactPartition({ ...node, selectable: false }), null);
  assert.equal(artifactPartition({ kind: "project", selectable: true, path: [] }), null);
  const scope = { global: false, partitions: [{ key: "site", value: "A" }] };
  const operator = { role: "viewer", actions: ["file.read", "file.metadata.write"],
    scopes: { "file.read": scope, "file.metadata.write": scope } };
  assert.equal(partitionAllowed(operator, partition), true);
  assert.equal(partitionAllowed({ role: "admin", scope_mode: "global" }, null), false);
  assert.equal(partitionAllowed(operator, { scope_mode: "global_shared" }), true);
  assert.equal(canEditArtifact(operator, fileRow), true);
  assert.equal(canEditArtifact({ ...operator, actions: ["file.read"] }, fileRow), false);
  assert.equal(canEditArtifact(operator, { ...fileRow, scope_key: "region" }), false);
  assert.equal(artifactDownloadHref("artifact-one"), prefix + "/file-download?file_id=artifact-one");
  assert.equal(artifactDownloadHref("../api"), null);
});

test("artifact eligibility combines purpose, verification, platform, exact models and scope", () => {
  assert.equal(Object.keys(ARTIFACT_PURPOSES).length, 5);
  assert.deepEqual(artifactMismatchReasons(fileRow, {
    purpose: "business_app", platform: "android", targetScope: { labels: [{ key: "site", value: "A" }] },
  }), []);
  assert.deepEqual(artifactMismatchReasons({ ...fileRow, sha256: "" }, {
    purpose: "ota_firmware", platform: "windows", targetModels: ["MODEL"],
    targetScope: { devices: [{ platform: "windows", organization_path: [{ key: "site", value: "B" }] }] },
  }), [
    "用途不匹配，需要系统与固件包（OTA）", "平台不匹配，目标为 Windows", "适配硬件型号未覆盖所选目标",
    "文件分区未覆盖全部目标终端", "缺少可核对的完整 SHA-256",
  ]);
  assert.deepEqual(artifactMismatchReasons({ ...fileRow, purpose: "device_agent" }, { purpose: "device_agent" }), ["该用途需要显式登记"]);
});

test("setup preview only offers explicit, verified kits shared globally or matched to the selected organization path", () => {
  const kit = { ...fileRow, purpose: "installer_bundle", purpose_source: "explicit" };
  const requirement = { purpose: "installer_bundle", targetScope: {
    requireOrganizationMatch: true, labels: [{ key: "site", value: "A" }, { key: "floor", value: "2" }],
  } };
  for (const file of [kit, { ...kit, scope_mode: "global_shared" }]) {
    assert.deepEqual(artifactMismatchReasons(file, requirement), []);
  }
  for (const file of [{ ...kit, scope_key: "region" }, { ...kit, scope_value: "B" }, { ...kit, scope_mode: "legacy_global" }]) {
    assert.deepEqual(artifactMismatchReasons(file, requirement), ["文件分区未覆盖所选组织"]);
  }
  assert.deepEqual(artifactMismatchReasons({ ...kit, purpose_source: "legacy_fallback", sha256: "" }, requirement),
    ["该用途需要显式登记", "缺少可核对的完整 SHA-256"]);
});

test("preflight hashes original bytes, rejects oversized input before reading, ignores aborted work", async () => {
  const file = new File(["abc"], "package.apk");
  const digest = await digestArtifact(file, signal);
  assert.equal(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  await assert.rejects(digestArtifact({ name: "big.zip", size: MAX_ARTIFACT_BYTES + 1, arrayBuffer: () => assert.fail() }), /100 MiB/);
  await assert.rejects(digestArtifact(file, signal, {}), /HTTPS/);
  const cancelled = new AbortController();
  await assert.rejects(digestArtifact({ name: "test.apk", size: 0, async arrayBuffer() {
    cancelled.abort();
    return new ArrayBuffer(0);
  } }, cancelled.signal), { name: "AbortError" });
});

test("multipart SHA and metadata are verified again before an upload can be bound", async () => {
  const file = new File(["abc"], fileRow.file_name);
  const body = { file, digest: sha256, fileType: "", partition,
    metadata: { purpose: "business_app", platform: "", target_models: [], artifact_version: " 2.0.0 " } };
  const expected = { ...fileRow, purpose_source: "explicit", artifact_version: "2.0.0" };
  const chosen = await uploadArtifact(body, signal, async (path, requestSignal, form, method) => {
    assert.equal(path, prefix + "/files");
    assert.equal(requestSignal, signal);
    assert.equal(method, "POST");
    assert.equal(form.get("file").name, "package.apk");
    assert.equal(form.get("sha256"), sha256);
    assert.equal(form.get("artifact_version"), "2.0.0");
    assert.equal(form.get("scope_mode"), "restricted");
    assert.equal(form.has("file_type"), false);
    return { result: expected };
  });
  assert.deepEqual(chosen, expected);
  await assert.rejects(uploadArtifact(body, signal, async () => ({ result: { ...expected, scope_value: "B" } })),
    { uncertain: true });
  await assert.rejects(uploadArtifact({ ...body, metadata: { ...body.metadata, purpose: "ota_firmware" } }, signal,
    () => assert.fail("OTA was sent without compatible metadata")), /OTA 必须登记/);
});

test("metadata patch preserves fallback semantics and immutable metadata or reports uncertainty", async () => {
  const draft = { purpose: "", platform: "android", target_models: [], artifact_version: "1.0.1" };
  const result = await patchArtifactMetadata(fileRow, draft, signal, async (url, requestSignal, patch, method) => {
    assert.equal(url, prefix + "/files?file_id=artifact-one");
    assert.equal(method, "PATCH");
    assert.equal(requestSignal, signal);
    assert.deepEqual(patch, { artifact_version: "1.0.1" });
    return { result: { ...fileRow, artifact_version: "1.0.1" } };
  });
  assert.equal(result.purpose_source, "legacy_fallback");
  const conflict = Object.assign(new Error("in use"), { status: 409, code: "FILE_METADATA_IN_USE" });
  await assert.rejects(patchArtifactMetadata(fileRow, draft, signal, () => { throw conflict; }), conflict);
  await assert.rejects(patchArtifactMetadata(fileRow, draft, signal, async () => ({ result: fileRow })), { uncertain: true });
});
