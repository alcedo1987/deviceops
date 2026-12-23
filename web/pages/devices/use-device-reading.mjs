import { useEffect, useRef, useState } from "react";

export function useDeviceReading(key, load, onFailure) {
  const [state, setState] = useState(null);
  const [version, setVersion] = useState(0);
  const callbacks = useRef(null);
  callbacks.current = { load, onFailure };
  useEffect(() => {
    if (key == null) return;
    const controller = new AbortController();
    const signal = controller.signal;
    Promise.resolve().then(() => {
      if (!signal.aborted) return callbacks.current.load(signal);
    }).then(data => {
      if (!signal.aborted) setState({ key, version, data });
    }, error => {
      if (signal.aborted) return;
      callbacks.current.onFailure?.(error);
      setState({ key, version, error });
    });
    return () => controller.abort();
  }, [key, version]);
  const current = key != null && state?.key === key && state.version === version ? state : null;
  return { data: current?.data, error: current?.error, loading: key != null && !current,
    retry: () => setVersion(value => value + 1) };
}
