import { useLayoutEffect, useRef, useState } from "react";
import { startDistributionPoller } from "./distribution-data.mjs";

export function useDistributionRead(key, load, reportAccessFailure, interval = 0) {
  const [state, setState] = useState(null);
  const current = useRef(null);
  const callbacks = useRef(null);
  callbacks.current = { load, reportAccessFailure };

  useLayoutEffect(() => {
    if (!key) return;
    let suspended = false;
    const poll = startDistributionPoller({ load: signal => callbacks.current.load(signal), interval,
      publish: reply => setState(reply ? { key, ...reply } : null), deny: status => callbacks.current.reportAccessFailure?.(status) });
    current.current = poll;
    function visible() {
      if (suspended || document.visibilityState === "hidden") return;
      poll.resume();
    }
    function pagehide() {
      suspended = true;
      poll.pause(true);
    }
    function pageshow(event) {
      if (!event.persisted) return;
      suspended = false;
      visible();
    }
    function visibilityChange() {
      if (document.visibilityState === "hidden") poll.pause(false);
      else visible();
    }
    function focus() {
      if (suspended || document.visibilityState === "hidden") return;
      visible();
      poll.refresh();
    }
    visible();
    addEventListener("pagehide", pagehide);
    addEventListener("pageshow", pageshow);
    addEventListener("focus", focus);
    document.addEventListener("visibilitychange", visibilityChange);
    return () => {
      poll.pause();
      if (current.current === poll) current.current = null;
      removeEventListener("pagehide", pagehide);
      removeEventListener("pageshow", pageshow);
      removeEventListener("focus", focus);
      document.removeEventListener("visibilitychange", visibilityChange);
    };
  }, [key, interval]);

  const reply = key && state?.key === key ? state : null;
  return { data: reply?.data, error: reply?.error, loading: !reply,
    refresh: (clear = false) => {
      if (clear === true) setState(null);
      return current.current?.refresh(true);
    } };
}
