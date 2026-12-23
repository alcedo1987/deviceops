import { useEffect, useState } from "react";
import { moleExpiry } from "./mole-client.mjs";

export function useMoleFreshness(snapshot) {
  const [expired, setExpired] = useState(null);
  const deadline = moleExpiry(snapshot);
  useEffect(() => {
    if (deadline == null) return;
    const expire = () => { if (performance.now() >= deadline) setExpired(snapshot); };
    const timer = setTimeout(() => setExpired(snapshot), Math.ceil(Math.max(0, deadline - performance.now())));
    document.addEventListener("visibilitychange", expire);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", expire);
    };
  }, [snapshot, deadline]);
  return deadline != null && (expired === snapshot || performance.now() >= deadline);
}
