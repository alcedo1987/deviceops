import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createsNewRecordEpoch, createTerminalFilePolling, terminalFileClock } from "./terminal-file-polling.mjs";

const pageVisible = () => document.visibilityState !== "hidden";

export function useTerminalFileVisibility(onHide) {
  const [visible, setVisible] = useState(pageVisible);
  const hide = useRef(onHide);
  hide.current = onHide;
  useLayoutEffect(() => {
    const update = () => {
      const showing = pageVisible();
      if (!showing) hide.current?.();
      setVisible(showing);
    };
    document.addEventListener("visibilitychange", update);
    return () => document.removeEventListener("visibilitychange", update);
  }, []);
  return visible;
}

export function useTerminalFileClock(visible) {
  const [now, setNow] = useState(terminalFileClock);
  useEffect(() => {
    if (!visible) return;
    const tick = () => setNow(terminalFileClock());
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [visible]);
  return now;
}

/** The key includes authority, resource, filters, and pagination. */
export function useTerminalFileQuery(key, { read, active, expiry, blocked, onError, onClear }) {
  const current = useRef(null);
  const options = useRef(null);
  options.current = { read, onError, onClear, blocked, active, expiry };
  const [result, setResult] = useState(null);
  const refresh = useCallback(() => current.current?.refresh(), []);

  useLayoutEffect(() => {
    setResult(null);
    if (key === null) return;
    const polling = createTerminalFilePolling({
      read: signal => options.current.read(signal),
      active: snapshot => options.current.active(snapshot),
      expiry: (...args) => options.current.expiry?.(...args) ?? null,
      receive: data => setResult({ key, data, error: null, stale: false }),
      fail: (error, keep) => {
        setResult(previous => ({ key, data: keep && previous?.key === key ? previous.data : null, error, stale: keep }));
        options.current.onError?.(error);
      },
      clear: () => {
        setResult(null);
        options.current.onClear?.();
      },
    });
    current.current = polling;
    const update = () => polling.setActivity(pageVisible(), options.current.blocked);
    update();
    document.addEventListener("visibilitychange", update);
    return () => {
      document.removeEventListener("visibilitychange", update);
      current.current = null;
      polling.stop();
    };
  }, [key]);
  useLayoutEffect(() => {
    current.current?.setActivity(pageVisible(), blocked);
  }, [blocked]);
  const currentResult = key !== null && result?.key === key ? result : null;
  return { ...currentResult, loading: key !== null && !currentResult, refresh };
}

export function useTerminalFileAction(epoch, onError) {
  const request = useRef(null);
  const abort = useCallback(() => {
    request.current?.abort();
    request.current = null;
  }, []);
  useLayoutEffect(() => abort, [epoch, abort]);
  const visible = useTerminalFileVisibility(abort);

  async function run(action, accept, reject) {
    if (!visible || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    try {
      const result = await action(controller.signal);
      if (!controller.signal.aborted) accept(result);
    } catch (error) {
      if (!controller.signal.aborted) {
        if (createsNewRecordEpoch(error)) onError?.(error);
        reject?.(error);
      }
    } finally {
      if (request.current === controller) request.current = null;
    }
  }

  return { run, abort, visible };
}
