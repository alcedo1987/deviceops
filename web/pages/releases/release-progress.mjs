const terminalTaskStates = new Set(["draft", "paused", "completed", "cancelled"]);

export function shouldPollReleaseProgress(task, batch, counts, confirmationOpen) {
  return !!task && !confirmationOpen && !terminalTaskStates.has(task.status) &&
    (task.status === "running" || batch?.status === "pushing" || (counts?.attending ?? 0) > 0);
}

export function canPushReleaseBatch(task, batch, pending = batch?.pending_devices) {
  return task.status === "running" && !!batch && batch.status !== "completed" &&
    Number.isSafeInteger(pending) && pending > 0;
}

export function needsFirstBatchPush(task, batches) {
  return task.status === "running" && batches.length > 0 && batches.every(batch => batch.status === "pending");
}

export function pollVisibleReleaseProgress(refresh, visibility = document, clock = globalThis) {
  let timer;
  let controller;
  function stop() {
    if (timer === undefined) return;
    clock.clearInterval(timer);
    timer = undefined;
    controller.abort();
  }
  function visibilityChanged() {
    if (visibility.visibilityState !== "visible") {
      stop();
    } else if (timer === undefined) {
      controller = new AbortController();
      timer = clock.setInterval(() => refresh(controller.signal), 4000);
    }
  }
  visibilityChanged();
  visibility.addEventListener("visibilitychange", visibilityChanged);
  return () => {
    visibility.removeEventListener("visibilitychange", visibilityChanged);
    stop();
  };
}
