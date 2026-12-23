import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import {
  decodeMaterialBase64, encodeMaterialBase64, inspectOriginal, isSHA256, MAX_ORIGINAL_BYTES,
  preflightOriginalMaterial, preflightSignatureMaterial, preflightSignedMaterial, readRawOriginal,
} from "./signed-material.mjs";

const raw = new TextEncoder().encode(' {\r\n "名字": "示例", "嵌套": [1,2] \r\n} \n');
const digest = bytes => createHash("sha256").update(bytes).digest("hex");
const source = "/api/v1/ops/jarvis/recovery/11111111-1111-4111-8111-111111111111/proposal";
const signal = new AbortController().signal;
const asBase64 = bytes => ({ mode: "base64", value: encodeMaterialBase64(bytes) });

test("format, SHA-256 and downloadable original bind to the same exact UTF-8 bytes", async () => {
  const material = await inspectOriginal(raw, { expectedSHA256: digest(raw), requireDigest: true, signal });
  assert.equal(material.verified, true);
  assert.equal(material.sha256, digest(raw));
  assert.notEqual(material.rawText, material.formattedText);
  assert.deepEqual(decodeMaterialBase64(material.originalBase64), raw);
  assert.equal(material.json["名字"], "示例");
  assert.equal(Object.isFrozen(material), true);
  assert.equal(Object.isFrozen(material.json["嵌套"]), true);
  let copy = raw.slice();
  const reading = inspectOriginal(copy, { expectedSHA256: digest(raw), signal });
  copy.fill(0);
  assert.equal((await reading).sha256, digest(raw));
});

test("source viewing preserves BOM but signed upload rejects BOM, invalid UTF-8, and nonobjects", async () => {
  const bom = Uint8Array.from([0xef, 0xbb, 0xbf, ...raw]);
  const material = await inspectOriginal(bom, { expectedSHA256: digest(bom), allowBOM: true });
  assert.equal(material.rawText.startsWith("\ufeff"), true);
  assert.deepEqual(decodeMaterialBase64(material.originalBase64), bom);
  await assert.rejects(preflightOriginalMaterial(asBase64(bom)), /UTF-8 JSON/);
  await assert.rejects(inspectOriginal(Uint8Array.from([0xc0, 0xaf])), /UTF-8 JSON/);
  await assert.rejects(inspectOriginal(new TextEncoder().encode("[]")), /JSON 对象/);
  await assert.rejects(inspectOriginal(new Uint8Array(MAX_ORIGINAL_BYTES + 1)), /65536/);
});

test("preview reports computed-only without treating missing or wrong digest as verified", async () => {
  assert.equal((await inspectOriginal(raw)).verified, false);
  await assert.rejects(inspectOriginal(raw, { requireDigest: true }), /完整 64 位/);
  await assert.rejects(inspectOriginal(raw, { expectedSHA256: "b".repeat(64) }), /不一致/);
  await assert.rejects(inspectOriginal(raw, { expectedSHA256: "a".repeat(63) }), /完整 64 位/);
  for (const invalid of ["a".repeat(63), "a".repeat(65), "g".repeat(64), "A".repeat(64)]) assert.equal(isSHA256(invalid), false);
});

test("preflight snapshots actual uploaded or encoded bytes and requires 64 decoded signature bytes", async () => {
  const signature = Uint8Array.from({ length: 64 }, (_, i) => i);
  const material = await preflightSignedMaterial({
    original: { mode: "file", file: new File([raw], "original.json") },
    signature: asBase64(signature),
  }, { signal, validateJSON: value => assert.equal(value["名字"], "示例") });
  assert.equal(material.sha256, digest(raw));
  assert.deepEqual(decodeMaterialBase64(material.signatureBase64), signature);
  for (const length of [0, 63, 65]) {
    await assert.rejects(preflightSignatureMaterial(asBase64(new Uint8Array(length)), signal), /64|Base64/);
  }
  assert.throws(() => decodeMaterialBase64("AA"), /Base64/);
  assert.throws(() => decodeMaterialBase64("AR=="), /Base64/);
  assert.deepEqual(decodeMaterialBase64("YWJj\r\nZGVm"), new TextEncoder().encode("abcdef"));
});

test("abort suppresses already delayed byte reads and fail-closed JSON binding", async () => {
  const abort = new AbortController();
  await assert.rejects(preflightOriginalMaterial({
    mode: "file", file: { size: raw.length, async arrayBuffer() { abort.abort(); return raw.slice().buffer; } },
  }, { signal: abort.signal }), { name: "AbortError" });
  await assert.rejects(inspectOriginal(raw, { validateJSON() { throw new Error("上下文不符"); } }), /上下文不符/);
});

test("raw proposal reads require strict local binding, exact digest, and original response metadata", async () => {
  const material = await readRawOriginal(source, { expectedSHA256: digest(raw), signal }, async (path, options) => {
    assert.equal(path, source);
    assert.deepEqual(options, { method: "GET", mode: "same-origin", credentials: "same-origin", redirect: "error",
      cache: "no-store", signal });
    return new Response(raw, { headers: { "Cache-Control": "no-store", "Content-Type": "application/json" } });
  });
  assert.equal(material.sha256, digest(raw));
  for (const invalid of ["https://example.invalid" + source, source + "?copy=1", source.replace("proposal", "approve")]) {
    await assert.rejects(readRawOriginal(invalid, { expectedSHA256: digest(raw) }, () => assert.fail("looked up unsafe path")), /地址无效/);
  }
  await assert.rejects(readRawOriginal(source, { expectedSHA256: digest(raw) }, async () => new Response(null, { status: 403 })), { status: 403 });
  await assert.rejects(readRawOriginal(source, { expectedSHA256: digest(raw) },
    async () => new Response(raw, { headers: { "Content-Type": "application/json" } })), /安全核对/);
});
