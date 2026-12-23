import React, { createContext, useCallback, useContext, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { hasConsoleScope } from "./route.mjs";
import { authoritySignature, authorityVersion, coversAuthorityVersions, mergeAuthorityVersions, readConsoleAuthority } from "./session-authority.mjs";

const SessionContext = createContext(null);
const initialSession = { status: "checking", identity: null, capabilities: null, version: 0, message: "", passwordChangedFor: null };

export function SessionProvider({ modules, children }) {
  const [session, setSession] = useState(initialSession);
  const [eventsEnabled, setEventsEnabled] = useState(false);
  const requestGeneration = useRef(0);
  const reading = useRef(null);
  const logoutTicket = useRef(null);
  const currentAuthority = useRef(null);
  const currentIdentity = useRef(null);
  const scopeRequests = useRef(null);
  const concealed = useRef(false);
  const operationRequests = useRef(null);
  const observedVersions = useRef({});
  const streamVersions = useRef({});
  const projectedVersions = useRef({});
  const [streamCurrent, setStreamCurrent] = useState(false);

  const resetOperationRequests = useCallback(() => {
    operationRequests.current?.abort();
    operationRequests.current = new AbortController();
    return operationRequests.current.signal;
  }, []);

  const updateStreamCurrent = useCallback(() => {
    const stream = streamVersions.current;
    setStreamCurrent(Boolean(stream.authz_version && stream.operation_event_version &&
      coversAuthorityVersions(stream, observedVersions.current)));
  }, []);
  const authorityChannel = useRef(null);

  const cancelRead = useCallback(() => {
    requestGeneration.current++;
    reading.current?.abort();
    reading.current = null;
  }, []);

  const resetScopedRequests = useCallback(() => {
    scopeRequests.current?.abort();
    scopeRequests.current = new AbortController();
    return scopeRequests.current.signal;
  }, []);

  const clear = useCallback((status, message = "", passwordChanged = false) => {
    cancelRead();
    currentAuthority.current = null;
    currentIdentity.current = null;
    if (status === "expired" || status === "logging-out") setEventsEnabled(false);
    const scopeSignal = resetScopedRequests();
    const operationSignal = resetOperationRequests();
    projectedVersions.current = {};
    setSession(old => ({ ...initialSession, operationSignal, version: old.version + 1, status, message, scopeSignal,
      passwordChangedFor: passwordChanged ? old.identity?.user_id : null }));
  }, [cancelRead, resetOperationRequests, resetScopedRequests]);

  const refresh = useCallback(async () => {
    if (logoutTicket.current || concealed.current) return;
    cancelRead();
    const generation = requestGeneration.current;
    const controller = new AbortController();
    reading.current = controller;
    const signal = controller.signal;
    const stillCurrent = () => !signal.aborted && requestGeneration.current === generation;
    try {
      const { identity, capabilities, message } = await readConsoleAuthority(modules, signal, undefined, undefined, current => {
        if (!stillCurrent()) return;
        const identityAuthority = authoritySignature(current, null);
        if (currentIdentity.current !== null && currentIdentity.current !== identityAuthority) {
          // A changed whoami is authoritative before the optional Jarvis
          // capability request has finished. Never keep old scoped UI visible.
          currentAuthority.current = null;
          const scopeSignal = resetScopedRequests();
          const operationSignal = resetOperationRequests();
          setSession(old => ({ ...old, status: "checking", scopeSignal, operationSignal, version: old.version + 1 }));
        }
        currentIdentity.current = identityAuthority;
      });
      if (!stillCurrent()) return;
      if (!coversAuthorityVersions(identity, observedVersions.current)) {
        clear("checking", "正在重新核验权限。");
        return;
      }
      const previous = projectedVersions.current;
      projectedVersions.current = mergeAuthorityVersions({}, identity);
      const advanced = mergeAuthorityVersions(observedVersions.current, identity);
      if (advanced !== observedVersions.current) {
        const known = observedVersions.current;
        observedVersions.current = advanced;
        if (advanced.authz_version !== known.authz_version) authorityChannel.current?.postMessage({ version: advanced.authz_version });
        if (advanced.operation_event_version !== known.operation_event_version) {
          authorityChannel.current?.postMessage({ operation_event_version: advanced.operation_event_version });
        }
        updateStreamCurrent();
      }
      setEventsEnabled(identity.authority_events === true);
      const authority = authoritySignature(identity, capabilities);
      const changed = currentAuthority.current !== authority;
      currentAuthority.current = authority;
      const scopeSignal = changed ? resetScopedRequests() : scopeRequests.current?.signal;
      const operationChanged = changed || previous.operation_event_version !== identity.operation_event_version;
      const operationSignal = operationChanged || !operationRequests.current ? resetOperationRequests() : operationRequests.current.signal;
      setSession(old => ({
        status: "ready", identity, capabilities, version: old.version + Number(changed), operationSignal,
        message, scopeSignal, passwordChangedFor: old.passwordChangedFor === identity.user_id ? old.passwordChangedFor : null,
      }));
    } catch (failure) {
      if (!stillCurrent()) return;
      clear(failure.status === 401 ? "expired" : failure.status === 403 ? "denied" : "unavailable",
        failure.status === 401 ? "登录会话已失效。" : failure.status === 403 ?
          "当前会话权限已变更。" : "身份服务暂不可用。");
    } finally {
      if (reading.current === controller) reading.current = null;
    }
  }, [cancelRead, clear, modules, resetOperationRequests, resetScopedRequests, updateStreamCurrent]);

  function refreshAfterPasswordChange() {
    // The Cookie changed even if the authority signature stays identical.
    clear("checking", "", true);
    refresh();
  }

  const invalidate = useCallback(() => {
    if (logoutTicket.current || concealed.current) return;
    flushSync(() => clear("checking"));
    if (navigator.onLine !== false) refresh();
  }, [clear, refresh]);

  const versionNotice = useCallback((versions, source) => {
    if (source === "stream") {
      streamVersions.current = mergeAuthorityVersions(streamVersions.current, versions);
    }
    const old = observedVersions.current;
    const next = mergeAuthorityVersions(old, versions);
    if (next !== old) {
      observedVersions.current = next;
      if (source === "stream") {
        if (next.authz_version !== old.authz_version) authorityChannel.current?.postMessage({ version: next.authz_version });
        if (next.operation_event_version !== old.operation_event_version) {
          authorityChannel.current?.postMessage({ operation_event_version: next.operation_event_version });
        }
      }
      if (next.authz_version !== old.authz_version) {
        invalidate();
      } else if (!logoutTicket.current && !concealed.current) {
        // Operation/strategy events do not revoke unrelated scoped routes.
        // Synchronously drop operation projections before fetching whoami.
        const operationSignal = resetOperationRequests();
        flushSync(() => setSession(current => ({ ...current, operationSignal, operationPending: true })));
        if (navigator.onLine !== false) refresh();
      }
    }
    updateStreamCurrent();
  }, [invalidate, refresh, resetOperationRequests, updateStreamCurrent]);

  useLayoutEffect(() => {
    const channel = typeof BroadcastChannel === "function" ? new BroadcastChannel("deviceops-authority") : null;
    authorityChannel.current = channel;
    if (channel) channel.onmessage = event => versionNotice({
      authz_version: event.data?.version, operation_event_version: event.data?.operation_event_version,
    }, "channel");
    return () => {
      channel?.close();
      authorityChannel.current = null;
    };
  }, [versionNotice]);

  useLayoutEffect(() => {
    if (!eventsEnabled || typeof EventSource !== "function") return;
    let stream = null;
    let retry = null;
    let delay = 1000;
    let disconnected = false;
    function reconnect() {
      if (retry !== null) return;
      retry = setTimeout(() => {
        retry = null;
        if (navigator.onLine === false || document.visibilityState === "hidden") reconnect();
        else connect();
      }, delay);
      delay = Math.min(delay * 2, 5000);
    }
    function reset() {
      streamVersions.current = {};
      disconnected = true;
      updateStreamCurrent();
      invalidate();
    }
    function connect() {
      const source = new EventSource("/api/v1/ops/auth/authority-events");
      stream = source;
      const receive = (event, key) => {
        if (source !== stream) return;
        try {
          const data = JSON.parse(event.data);
          if (!authorityVersion(data?.[key]) || Object.keys(data).length !== 1) throw new Error("Malformed authority notice");
          versionNotice({ [key]: data[key] }, "stream");
          if (streamVersions.current.authz_version && streamVersions.current.operation_event_version) {
            delay = 1000;
            if (disconnected) {
              disconnected = false;
              if (!reading.current) refresh();
            }
          }
        } catch {
          source.close();
          reset();
          reconnect();
        }
      };
      source.addEventListener("authority", event => receive(event, "authz_version"));
      source.addEventListener("operation", event => receive(event, "operation_event_version"));
      source.addEventListener("error", () => {
        if (source !== stream) return;
        reset();
        // EOF retries natively. An HTTP failure (such as 503) can close
        // EventSource permanently, requiring a fresh connection.
        if (source.readyState === EventSource.CLOSED) reconnect();
      });
    }
    connect();
    return () => {
      if (retry !== null) clearTimeout(retry);
      stream?.close();
      stream = null;
      streamVersions.current = {};
    };
  }, [eventsEnabled, invalidate, refresh, updateStreamCurrent, versionNotice]);

  useLayoutEffect(() => {
    function hide() {
      concealed.current = true;
      flushSync(() => clear("checking"));
    }
    function restore(event) {
      if (event.persisted || concealed.current) {
        concealed.current = false;
        invalidate();
      }
    }
    function focus() {
      if (!reading.current && document.visibilityState !== "hidden" && navigator.onLine !== false) refresh();
    }
    const timer = setInterval(focus, 5000);
    refresh();
    addEventListener("pagehide", hide);
    addEventListener("pageshow", restore);
    addEventListener("focus", focus);
    addEventListener("offline", invalidate);
    addEventListener("online", invalidate);
    document.addEventListener("visibilitychange", focus);
    return () => {
      clearInterval(timer);
      removeEventListener("pagehide", hide);
      removeEventListener("pageshow", restore);
      removeEventListener("focus", focus);
      removeEventListener("offline", invalidate);
      removeEventListener("online", invalidate);
      document.removeEventListener("visibilitychange", focus);
      cancelRead();
      scopeRequests.current?.abort();
      operationRequests.current?.abort();
      logoutTicket.current?.abort();
    };
  }, [cancelRead, clear, invalidate, refresh]);

  const reportAccessFailure = useCallback(status => {
    if (status === 401) clear("expired", "登录会话已失效。");
    else if (status === 403) {
      // A denial may apply to one object or module. The caller discards its
      // local result while the authoritative recheck determines shell changes.
      if (!reading.current) refresh();
      return false;
    } else return false;
    return true;
  }, [clear, refresh]);

  async function logout() {
    if (logoutTicket.current) return;
    const controller = new AbortController();
    logoutTicket.current = controller;
    clear("logging-out");
    try {
      const response = await fetch("/dashboard/logout", {
        method: "POST", mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store",
        headers: { Accept: "application/json" }, signal: controller.signal,
      });
      if (response.status === 204 || response.status === 401) {
        location.replace("/login");
        return;
      }
      throw new Error("退出会话失败");
    } catch {
      if (!controller.signal.aborted) clear("logout-error", "退出会话失败，请重试。");
    } finally {
      if (logoutTicket.current === controller) logoutTicket.current = null;
    }
  }

  const currentModules = session.identity ? { ...modules, profileOnly: !hasConsoleScope(session.identity) } : modules;
  const operationEventVersion = session.identity?.operation_event_version ?? null;
  const operationsReady = session.status === "ready" && !session.operationPending && eventsEnabled && streamCurrent &&
    authorityVersion(operationEventVersion) && Boolean(streamVersions.current.operation_event_version) &&
    coversAuthorityVersions(streamVersions.current, observedVersions.current) && !session.identity?.emergency_read_only;
  return <SessionContext.Provider value={{ ...session, operationEventVersion, operationsReady, modules: currentModules,
    logout, refresh, refreshAfterPasswordChange, reportAccessFailure }}>
    {children}
  </SessionContext.Provider>;
}

export function useConsoleSession() {
  return useContext(SessionContext);
}
