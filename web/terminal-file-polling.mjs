export const TERMINAL_FILE_POLL_INTERVAL = 4000;
export const terminalFileClock = () => performance.now();

export function createsNewRecordEpoch(error) {
  return [401, 403, 404, 410].includes(error?.status);
}

export function terminalFileScopeKey(session) {
  return JSON.stringify([session.identity.user_id, session.version]);
}

export function terminalFileRemaining(expiresAt, snapshot, now = terminalFileClock()) {
  if (expiresAt === null || !snapshot) return 0;
  return Math.max(0, expiresAt - snapshot.serverNow - Math.max(0, now - snapshot.receivedAt));
}

export function nextTerminalFileExpiry(snapshot, now, ignored) {
  return (snapshot?.items ?? []).reduce((soonest, item) => {
    if (item.stage !== "ready" || item.expiresAt === null) return soonest;
    const key = item.id + ":" + item.expiresAt;
    if (ignored.has(key)) return soonest;
    const delay = terminalFileRemaining(item.expiresAt, snapshot, now);
    return delay < (soonest?.delay ?? Infinity) ? { key, delay } : soonest;
  }, null);
}

/**
 * Each query epoch owns one read and its timer. Abort invalidates responses
 * even when a transport ignores cancellation. Opening a dialog pauses polling
 * without clearing the authorized table or disturbing its focus.
 */
export function createTerminalFilePolling({
  read, receive, fail, clear, active, expiry = () => null,
  now = terminalFileClock, schedule = setTimeout, cancel = clearTimeout,
}) {
  let visible = false;
  let blocked = false;
  let stopped = false;
  let pending = true;
  let request = null;
  let timer = null;
  let snapshot = null;
  const checkedExpiries = new Set();

  function clearTimer() {
    if (timer !== null) cancel(timer);
    timer = null;
  }

  function abort() {
    request?.abort();
    request = null;
    clearTimer();
  }

  function plan() {
    clearTimer();
    if (!visible || blocked || stopped || request || !snapshot) return;
    const deadline = expiry(snapshot, now(), checkedExpiries);
    const delay = Math.min(deadline?.delay ?? Infinity, active(snapshot) ? TERMINAL_FILE_POLL_INTERVAL : Infinity);
    if (!Number.isFinite(delay)) return;
    timer = schedule(() => {
      const elapsed = expiry(snapshot, now(), checkedExpiries);
      if (elapsed?.delay === 0) {
        checkedExpiries.add(elapsed.key);
        if (checkedExpiries.size > 100) checkedExpiries.delete(checkedExpiries.values().next().value);
      }
      refresh();
    }, delay);
  }

  async function refresh() {
    pending = true;
    if (stopped || !visible || blocked || request) return;
    pending = false;
    clearTimer();
    const controller = new AbortController();
    request = controller;
    try {
      const data = await read(controller.signal);
      if (controller.signal.aborted) return;
      snapshot = { ...data, receivedAt: now() };
      receive(snapshot);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (createsNewRecordEpoch(error)) {
        snapshot = null;
        checkedExpiries.clear();
        pending = false;
      }
      fail(error, Boolean(snapshot));
    } finally {
      if (request === controller) {
        request = null;
        if (pending) void refresh();
        else plan();
      }
    }
  }

  return {
    refresh,
    setActivity(nextVisible, nextBlocked) {
      if (stopped || visible === nextVisible && blocked === nextBlocked) return;
      const wasVisible = visible;
      visible = nextVisible;
      blocked = nextBlocked;
      if (!visible) {
        abort();
        snapshot = null;
        checkedExpiries.clear();
        pending = true;
        clear();
      } else if (blocked) {
        pending ||= Boolean(request);
        abort();
      } else if (pending || !wasVisible) {
        void refresh();
      } else {
        plan();
      }
    },
    stop() {
      stopped = true;
      abort();
      snapshot = null;
    },
  };
}

/**
 * Both entries feed this bounded per-authority cache only after a fresh
 * successful GET. It never supplies a row that the current response omitted.
 */
export function createTerminalFileRecordCache(capacity = 100) {
  const records = new Map();
  const listeners = new Set();
  let scope;
  function enter(value) {
    if (scope === value) return;
    records.clear();
    scope = value;
  }
  return {
    reconcile(value, rows) {
      enter(value);
      return rows.map(row => {
        const previous = records.get(row.id);
        const fingerprint = JSON.stringify(row);
        const record = previous?.fingerprint === fingerprint ? previous : { row, fingerprint };
        records.delete(row.id);
        records.set(row.id, record);
        if (records.size > capacity) records.delete(records.keys().next().value);
        return record.row;
      });
    },
    invalidate(value, id) {
      if (scope === value) records.delete(id);
      for (const listener of listeners) listener(value);
    },
    clear(value) {
      if (scope === value) records.clear();
    },
    listen(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}

export const terminalFileRecordCache = createTerminalFileRecordCache();
