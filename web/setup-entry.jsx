import { downloadSetupMaterial, normalizeSetupCode, pairingReceipt, readSetupStatus, redeemSetup, suggestedPlatform } from "./setup-public-client.mjs";
import "./setup.css";

const byID = id => document.getElementById("setup-" + id);
const form = byID("form");
const code = byID("code");
const platform = byID("platform");
const error = byID("error");
const download = byID("download");
const message = byID("message");
const status = byID("state");
const pairing = byID("pairing");
const steps = [...byID("steps").children];
const retryButton = form.querySelector("button");
const platformNames = { windows: "Windows", macos: "macOS", linux: "Linux", android: "Android" };
const stageMessage = {
  pull: "正在准备或下载装机材料。", verify: "安装器已确认制品摘要。", install: "正在安装并启动服务。",
  pending: "等待运维审批。", complete: "首条认证心跳已回连，装机完成。", failed: "装机未完成，请联系运维核对本次会话。",
};
const currentPlatform = suggestedPlatform(navigator.userAgent);
platform.value = currentPlatform || "windows";
byID("origin").textContent = location.origin;

let active = null;
let generation = 0;
let pending = null;
let pollTimer = null;
let statusRequest = null;
let cooldown = null;
let delay = 2000;

function clearPoll() {
  clearTimeout(pollTimer);
  statusRequest?.abort();
  statusRequest = null;
}

function clearSession() {
  generation += 1;
  pending?.abort();
  pending = null;
  clearPoll();
  active = null;
  pairing.value = "";
  message.textContent = "";
  code.value = "";
  byID("android-pair").hidden = true;
  byID("session").hidden = true;
  byID("redeem").hidden = false;
  retryButton.disabled = Boolean(cooldown);
  download.disabled = false;
  form.removeAttribute("aria-busy");
  for (const node of steps) {
    node.removeAttribute("aria-current");
    node.removeAttribute("data-complete");
  }
}

function concealTickets() {
  active.readToken = active.handoffToken = active.artifactToken = active.pairingTicket = null;
  pairing.value = "";
  byID("android-pair").hidden = true;
  download.disabled = true;
}

function showError(text) {
  error.hidden = !text;
  error.textContent = text;
}

function schedule() {
  clearTimeout(pollTimer);
  if (active && !active.terminal && !document.hidden && !statusRequest) pollTimer = setTimeout(poll, delay);
}

function showStatus(detail) {
  const step = detail.stage === "failed" ? detail.lastStage : detail.stage;
  const index = steps.findIndex(item => item.dataset.stage === step);
  steps.forEach((node, position) => {
    node.toggleAttribute("aria-current", position === index);
    if (position === index) node.setAttribute("aria-current", "step");
    node.dataset.complete = String(position < index || detail.stage === "complete");
  });
  status.textContent = detail.stage === "pending" && detail.approved ? "已批准，等待首条认证心跳。" : stageMessage[detail.stage];
}

async function poll() {
  if (!active || active.terminal || document.hidden || statusRequest) return;
  const controller = new AbortController();
  statusRequest = controller;
  const current = generation;
  try {
    const deadline = AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]);
    const detail = await readSetupStatus(active, deadline);
    if (current !== generation || controller.signal.aborted) return;
    showStatus(detail);
    delay = 2000;
    active.terminal = detail.stage === "complete" || detail.stage === "failed";
    if (active.terminal) concealTickets();
  } catch (failure) {
    if (current !== generation || controller.signal.aborted) return;
    if ([401, 403, 404, 410].includes(failure.status)) {
      status.textContent = "状态票据不可用。请联系运维核对，必要时开启新的装机会话。";
      active.terminal = true;
      concealTickets();
    } else {
      status.textContent = "暂无法读取装机状态，稍后自动重试。";
      delay = Math.min(15000, delay * 2);
    }
  } finally {
    if (statusRequest === controller) {
      statusRequest = null;
      schedule();
    }
  }
}

form.addEventListener("submit", async event => {
  event.preventDefault();
  if (pending || cooldown) return;
  const normalized = normalizeSetupCode(code.value);
  if (!normalized) {
    showError("请输入 6 位字母或数字的装机安全码。");
    code.focus();
    return;
  }
  showError("");
  const controller = new AbortController();
  const current = generation;
  pending = controller;
  retryButton.disabled = true;
  form.setAttribute("aria-busy", "true");
  try {
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]);
    const next = await redeemSetup({ requestID: crypto.randomUUID(), code: normalized, platform: platform.value }, signal);
    if (current !== generation || controller.signal.aborted) return;
    code.value = "";
    active = next;
    byID("kit").textContent = next.kit.name + " · " + next.kit.version + " · " + platformNames[next.platform];
    byID("sha").textContent = next.kit.sha256;
    byID("instructions").textContent = next.platform === "android" ?
      "下载并安装已批准的 APK。下载后在本页复制本次配对回执。" :
      "下载本会话引导文件，由有权人员在该终端的受控安装流程中使用。请勿转发文件。";
    download.textContent = next.platform === "android" ? "下载 APK" : "下载引导文件";
    showStatus({ stage: "pull" });
    byID("redeem").hidden = true;
    byID("session").hidden = false;
    download.focus();
    delay = 2000;
    schedule();
  } catch (failure) {
    if (current !== generation || controller.signal.aborted) return;
    if (failure.status === 429) {
      showError("尝试过多，请稍后再试。");
      cooldown = setTimeout(() => { cooldown = null; retryButton.disabled = false; }, failure.retryAfter * 1000);
    } else if (failure.status === 409) {
      showError("本次请求已处理，装机材料不会重复发放。请联系运维核对。");
    } else {
      showError("无法使用该安全码开始装机。请核对平台和安全码；如仍不可用，请联系运维。");
    }
  } finally {
    if (pending === controller) {
      retryButton.disabled = Boolean(cooldown);
      pending = null;
      form.removeAttribute("aria-busy");
    }
  }
});

download.addEventListener("click", async () => {
  if (!active || pending || download.disabled || active.terminal) return;
  const controller = new AbortController();
  pending = controller;
  const current = generation;
  download.disabled = true;
  message.textContent = "正在领取本次装机材料…";
  try {
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(120000)]);
    const { filename, bytes } = await downloadSetupMaterial(active, signal);
    if (current !== generation || active.terminal) return;
    const href = URL.createObjectURL(bytes);
    const link = document.createElement("a");
    link.href = href;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(href), 1000);
    if (active.platform === "android") {
      pairing.value = pairingReceipt(active) ?? "";
      byID("android-pair").hidden = !pairing.value;
    }
    message.textContent = "装机材料已交付。后续进度以服务端状态为准。";
  } catch {
    if (current === generation && !active.terminal) message.textContent = "无法确认材料是否已领取。票据不可重复使用，请联系运维核对。";
  } finally {
    if (current === generation) {
      active.handoffToken = active.artifactToken = active.pairingTicket = null;
      pending = null;
    }
  }
});

byID("copy").addEventListener("click", async () => {
  if (!active || !pairing.value) return;
  const current = generation;
  try {
    await navigator.clipboard.writeText(pairing.value);
    if (current === generation) message.textContent = "已复制该会话的配对回执。";
  } catch {
    if (current === generation) { pairing.focus(); pairing.select(); }
  }
});
byID("reset").addEventListener("click", () => {
  clearSession();
  showError("");
  code.focus();
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden) clearPoll();
  else schedule();
});
window.addEventListener("pagehide", clearSession);
