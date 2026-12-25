import { actionScope, hasAction } from "../../shell/capabilities.mjs";
import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createJarvisAgentClient } from "../../jarvis-agent-client.mjs";
import { canAccessConsoleRoute, consoleHref, parseConsoleRoute } from "../../shell/route.mjs";
import { consoleAgentAccess } from "../../shell/session-authority.mjs";
import { agentActionLink, handleAgentActionError, openAgentAction } from "./agent-actions.mjs";
import { AgentHistory } from "./AgentHistory.jsx";
import { AgentConversation } from "./AgentConversation.jsx";
import { AgentActionDrafts } from "./AgentActionDrafts.jsx";
import { createAgentActionDraftClient, isDraftUUID } from "./agent-action-draft.mjs";
import "./agent-console.css";

const emptyThreads = Object.freeze([]);
const threadBucket = thread => thread.archived ? "archived" : "active";

function PreviewAgentConsole({ session, preview, initialDraft }) {
  const [threads, setThreads] = useState(() => preview?.threads ?? emptyThreads);
  const [handoffDraft, setHandoffDraft] = useState(initialDraft);
  const [bucket, setBucket] = useState("active");
  const [keyword, setKeyword] = useState("");
  const [selectedID, setSelectedID] = useState(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [focusComposer, setFocusComposer] = useState(false);
  const serial = useRef(0);
  const canWrite = hasAction(session.identity, "agent.thread.write");
  const bucketThreads = threads.filter(thread => threadBucket(thread) === bucket);
  const thread = bucketThreads.find(item => item.id === selectedID) ?? bucketThreads[0];

  function chooseBucket(next) {
    if (next === bucket) return;
    setBucket(next);
    setSelectedID(null);
    setFocusComposer(false);
  }

  function chooseThread(id) {
    setSelectedID(id);
    setFocusComposer(false);
    setMobileOpen(false);
  }

  function createThread() {
    if (!canWrite) return;
    const draft = { id: `local-thread-${++serial.current}`, title: "新会话", time: "刚刚", turns: [] };
    setThreads(items => [draft, ...items]);
    setBucket("active");
    setKeyword("");
    setSelectedID(draft.id);
    setMobileOpen(false);
    setFocusComposer(true);
  }

  function moveThread(id, archived) {
    if (!canWrite) return;
    const target = threads.find(item => item.id === id);
    if (!target || target.manageable === false || Boolean(target.archived) === archived) return;
    setThreads(items => items.map(item => item.id === id ? { ...item, archived } : item));
    if (thread?.id === id) {
      setBucket(archived ? "archived" : "active");
      setSelectedID(id);
      setKeyword("");
      setFocusComposer(false);
    }
  }

  function deleteArchivedThread(id) {
    if (!canWrite || bucket !== "archived") return;
    const index = bucketThreads.findIndex(item => item.id === id);
    const target = bucketThreads[index];
    if (!target || target.manageable === false) return;
    setThreads(items => items.filter(item => item.id !== id));
    if (thread?.id === id) {
      setSelectedID((bucketThreads[index + 1] ?? bucketThreads[index - 1])?.id ?? null);
      setKeyword("");
    }
  }

  function sendPreview(text) {
    const input = text.trim();
    if (!preview || !canWrite || !thread || thread.archived || !input) return;
    const turn = { input, text: "本地演示已记录这条消息。运维指令执行随 Phase 2 开放。" };
    setThreads(items => items.map(item => item.id === thread.id && !item.archived ? {
      ...item,
      title: item.turns.length ? item.title : Array.from(input).slice(0, 24).join(""),
      time: "刚刚",
      turns: [...item.turns, turn],
    } : item));
  }

  return <section className="agent-console" aria-labelledby="agent-console-title">
    <header className="agent-console-heading">
      <div><h1 id="agent-console-title">Agent 控制台</h1>
        <p>{preview ? "查看智能伙伴会话、工具执行记录和关联业务实体。" : "会话功能未启用。可通过智能伙伴打开工作页面。"}</p></div>
      <div className="agent-console-tags">
        <span className="agent-console-tag">Phase 2 · C-8</span>
        {preview && <span className="agent-console-tag">原型合成数据</span>}
      </div>
    </header>
    <div className="agent-console-grid">
      <AgentHistory {...{ threads, bucket, keyword, mobileOpen }} selectedID={thread?.id}
        onBucketChange={chooseBucket} onKeywordChange={setKeyword} onSelect={chooseThread}
        onCreate={createThread} canCreate={canWrite}
        onArchive={canWrite ? id => moveThread(id, true) : undefined}
        onRestore={canWrite ? id => moveThread(id, false) : undefined}
        onDeleteArchived={canWrite ? deleteArchivedThread : undefined}
        onToggleMobile={() => setMobileOpen(open => !open)}/>
      <AgentConversation key={thread?.id ?? bucket} {...{ thread, canWrite, focusComposer, handoffDraft, setHandoffDraft }}
        preview={Boolean(preview)} canSend={Boolean(preview) && canWrite} onSend={sendPreview}
        onRestore={id => moveThread(id, false)}/>
    </div>
  </section>;
}

export function useAgentTransport(session, threadId, runId, available = true) {
  const { enabled, canWrite } = consoleAgentAccess(session);
  const [visible, setVisible] = useState(() => document.visibilityState !== "hidden");
  const client = useMemo(() => createJarvisAgentClient({ onAccessFailure: session.reportAccessFailure }),
    [session.version, session.reportAccessFailure]);
  const scope = useMemo(() => {
    const controller = new AbortController();
    return { controller, sessionVersion: session.version, threadId, runId, enabled: enabled && available && visible, canWrite };
  }, [session.version, threadId, runId, enabled, available, visible, canWrite]);

  useLayoutEffect(() => {
    const synchronize = () => {
      const shown = document.visibilityState !== "hidden";
      if (!shown) {
        client.setContext({ ...scope, visible: false });
        scope.controller.abort();
      }
      setVisible(shown);
    };
    client.setContext(scope);
    document.addEventListener("visibilitychange", synchronize);
    return () => {
      scope.controller.abort();
      document.removeEventListener("visibilitychange", synchronize);
    };
  }, [client, scope]);

  useLayoutEffect(() => () => client.dispose(), [client]);
  return { client, scope, canWrite: scope.enabled && canWrite, enabled, visible };
}

function mergeHistory(items, nextItems) {
  return [...new Map([...items, ...nextItems].map(item => [item.id, item])).values()];
}

const turnInProgress = new Set(["QUEUED", "INVESTIGATING", "INTERRUPTED", "WAITING_GO", "RESUME_READY", "REVIEWING", "HOLD"]);
const emptyHistory = { items: [], counts: { active: 0, archived: 0 } };
const cursorSequence = run => Number(run?.last_event_id?.split(":").at(-1)) || 0;

function canBrowseDeviceResults(href, session) {
  const route = parseConsoleRoute(href);
  if (session.status !== "ready" || route.view !== "devices" || route.tab != null && route.tab !== "running" ||
      !canAccessConsoleRoute(route, session)) return false;
  const { project_id: projectId, org_node_id: nodeId } = route.params;
  if (!projectId) return !nodeId;

  // Jarvis intersects device and organization read scopes for an organization query.
  // The native devices route applies device scope, so prove it cannot widen that intersection.
  const devices = actionScope(session.identity, "device.read");
  const organizations = actionScope(session.identity, "device.organization.read");
  if (organizations?.global) return true;
  const orgNodes = organizations?.nodes?.filter(node => node.project_id === projectId) ?? [];
  if (nodeId && orgNodes.some(node => node.node_id === nodeId && node.descendants)) return true;
  const deviceNodes = devices?.nodes?.filter(node => node.project_id === projectId) ?? [];
  return !devices?.global && deviceNodes.length > 0 && deviceNodes.every(deviceNode =>
    orgNodes.some(orgNode => orgNode.node_id === deviceNode.node_id && (orgNode.descendants || !deviceNode.descendants)));
}

function LiveAgentConsole({ session, threadID, onSelectThread, onThreadLoaded, navigate, openDesktop, openRemotePicker, initialDraft }) {
  const [handoffDraft, setHandoffDraft] = useState(initialDraft);
  const [bucket, changeBucket] = useState("active");
  const [keyword, setKeyword] = useState("");
  const [history, setHistory] = useState(emptyHistory);
  const [snapshot, setSnapshot] = useState(null);
  const [queryPage, setQueryPage] = useState(null);
  const queryGeneration = useRef(0);
  const noticeThread = useRef(null);
  const [queryActionBusy, setQueryActionBusy] = useState(false);
  const queryAction = useRef(null);
  const firstThread = useRef(null);
  const [acceptedRun, setAcceptedRun] = useState(null);
  const [events, setEvents] = useState(null);
  const [readback, setReadback] = useState(null);
  const [refresh, setRefresh] = useState(0);
  const [notice, setNotice] = useState("");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [focusComposer, setFocusComposer] = useState(false);
  const [liveRemote, setLiveRemote] = useState(null);
  const liveRemoteRef = useRef(null);
  const turnSurface = useRef(null);
  const request = useRef(null);
  const thread = snapshot?.id === threadID ? snapshot : null;
  const runID = acceptedRun?.thread_id === threadID ? acceptedRun.run_id : thread?.latest_run?.run_id;
  const { client, scope, canWrite, visible } = useAgentTransport(session, threadID || null, runID || null);
  // Data round trips outlive changes to the independent ops SSE subscription.
  const { client: queryClient, scope: queryScope } = useAgentTransport(session, threadID || null);
  const currentQueryPage = queryScope.enabled && queryPage && queryPage.id === threadID &&
    queryPage.version === session.version ? queryPage : null;
  const newest = currentQueryPage?.items.at(-1);
  const currentRemote = liveRemote?.threadID === threadID && liveRemote?.version === session.version &&
    visible && canWrite && newest?.id === liveRemote?.turn.id && newest?.status === "completed" && !newest?.masked ?
    liveRemote.turn : null;
  const queryTurns = currentRemote ?
    [...currentQueryPage.items.slice(0, -1), currentRemote] : currentQueryPage?.items;
  const recordedRun = runID && thread?.latest_run?.run_id === runID ? thread.latest_run : null;
  const currentRun = runID && readback?.run_id === runID ? readback : null;
  const run = currentRun && currentRun.revision >= (recordedRun?.revision ?? 0) ? currentRun :
    recordedRun ?? (runID && acceptedRun?.run_id === runID ? acceptedRun : null);
  const runEvents = runID && events?.id === runID ? events.items : [];
  const isRunning = Boolean(run && turnInProgress.has(run.state));
  const archived = thread?.archived === true;
  // Transport and pending keys are independent of the conversation and run cursors.
  const draftAttempts = useMemo(() => new Map(), [session.version]);
  const draftClient = useMemo(() => isDraftUUID(threadID) ? createAgentActionDraftClient(threadID) : null,
    [session.version, threadID]);
  useLayoutEffect(() => () => draftAttempts.clear(), [draftAttempts]);
  const refreshThread = () => setRefresh(value => value + 1);
  const filters = useMemo(() => ({ bucket, q: keyword.trim() }), [bucket, keyword]);

  useLayoutEffect(() => {
    if (!noticeThread.current || noticeThread.current !== threadID) setNotice("");
    noticeThread.current = null;
    setBusy(false);
    request.current = null;
    if (!visible) {
      setHistory(emptyHistory);
      setSnapshot(null);
      queryGeneration.current++;
      setQueryPage(null);
      setAcceptedRun(null);
      setReadback(null);
      setEvents(null);
    }
  }, [threadID, visible]);

  function publishRemote(value) {
    liveRemoteRef.current = value;
    setLiveRemote(value);
  }

  useLayoutEffect(() => {
    const active = liveRemoteRef.current;
    if (active && (!visible || !canWrite || archived || active.version !== session.version || active.threadID !== threadID)) {
      publishRemote(null);
    }
  }, [threadID, session.version, visible, canWrite, archived]);

  useEffect(() => {
    if (!scope.enabled) return;
    let active = true;
    const timer = setTimeout(async () => {
      try {
        const page = await client.listThreads(filters);
        if (active) setHistory({ ...page, filters });
      } catch (error) {
        if (active && error.name !== "AbortError") setNotice("会话列表暂不可用。");
      }
    }, filters.q ? 160 : 0);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [client, scope, filters, refresh]);

  useEffect(() => {
    if (!threadID || !scope.enabled) return;
    let active = true;
    client.getThread(threadID).then(detail => {
      if (!active) return;
      setSnapshot(detail);
      onThreadLoaded?.(detail.id);
      if (detail.archived) changeBucket("archived");
    }).catch(error => {
      if (!active || error.name === "AbortError") return;
      setSnapshot(null);
      if (error.status === 401 || error.status === 403 || error.status === 404) publishRemote(null);
      setNotice("会话不存在或当前不可查看。");
    });
    return () => { active = false; };
  }, [client, scope, threadID, refresh, onThreadLoaded]);

  useEffect(() => {
    if (!threadID || !queryScope.enabled) return;
    let active = true;
    const selectionAtRead = liveRemoteRef.current;
    const generation = queryGeneration.current;
    queryClient.getTurns(threadID).then(turns => {
      if (!active || generation !== queryGeneration.current) return;
      const last = turns.items.at(-1);
      const current = liveRemoteRef.current;
      if (current && (current === selectionAtRead || last?.ordinal >= current.turn.ordinal) &&
          (last?.id !== current.turn.id || last.masked || last.status !== "completed")) publishRemote(null);
      const surface = turnSurface.current;
      const items = surface?.id === last?.id && surface?.threadID === threadID && surface.version === session.version &&
        last.status === "completed" && !last.masked ?
        [...turns.items.slice(0, -1), { ...last, ...surface.projection }] : turns.items;
      setQueryPage(old => generation === queryGeneration.current ?
        { ...turns, items, id: threadID, version: session.version } : old);
    }).catch(error => {
      if (!active || generation !== queryGeneration.current || error.name === "AbortError") return;
      setQueryPage(null);
      publishRemote(null);
      if (error.status !== 404 || thread?.id === threadID) setNotice("查询轮次暂不可查看。");
    });
    return () => { active = false; };
  }, [queryClient, queryScope, threadID, refresh, session.version]);

  useEffect(() => {
    if (!queryTurns?.some(turn => turn.status === "pending" && turn.turn_kind !== "ops_run")) return;
    const retry = setTimeout(refreshThread, 900);
    return () => clearTimeout(retry);
  }, [queryTurns]);

  useLayoutEffect(() => {
    queryAction.current = null;
    setQueryActionBusy(false);
  }, [queryScope]);

  useEffect(() => {
    if (!runID || !threadID || !scope.enabled) return;
    const controller = new AbortController();
    const updateRun = (value, { resetCursor } = {}) => {
      if (!controller.signal.aborted) {
        setReadback(current => !resetCursor && current?.run_id === runID &&
          (current.revision > value.revision || current.revision === value.revision && cursorSequence(current) > cursorSequence(value)) ?
          current : value);
        if (resetCursor) {
          setEvents(null);
          refreshThread();
        }
      }
    };
    client.getRun(threadID, runID).then(updateRun).catch(() => {});
    client.watchRun({
      threadId: threadID, runId: runID, signal: controller.signal,
      onReadback: updateRun,
      onEvent: event => {
        setEvents(current => {
          const items = current?.id === runID ? current.items : [];
          return items.some(item => item.seq === event.seq) ? current : { id: runID, items: [...items, event].slice(-128) };
        });
        if (event.payload.state) setReadback(value => {
          const current = value?.run_id === runID ? value : { run_id: runID, thread_id: threadID };
          const { state, stage, revision, proposal_id } = event.payload;
          if (event.seq <= cursorSequence(current) || revision && current.revision > revision) return current;
          return { ...current, state, stage: stage ?? current.stage ?? 1, revision: revision ?? current.revision ?? 1,
            last_event_id: event.id,
            governance: proposal_id ? { ...current.governance, recovery_id: proposal_id } : current.governance };
        });
        if (event.type === "terminal") refreshThread();
      },
      onError: error => {
        if (error.name !== "AbortError") setNotice("实时状态暂不可用，请刷新会话。");
      },
    }).catch(() => {});
    return () => controller.abort();
  }, [client, scope, runID, threadID]);

  function chooseThread(id, focus = false, preserveRemote = false) {
    if (!preserveRemote) {
      publishRemote(null);
      turnSurface.current = null;
    }
    firstThread.current = null;
    setAcceptedRun(null);
    setFocusComposer(focus);
    setMobileOpen(false);
    onSelectThread(id);
  }

  function switchBucket(next) {
    if (next === bucket) return;
    changeBucket(next);
    chooseThread(null);
  }

  async function mutate(action, conflictText) {
    if (!canWrite || request.current) return false;
    const ticket = {};
    request.current = ticket;
    setBusy(true);
    setNotice("");
    try {
      await action();
      return true;
    } catch (error) {
      if (error.name !== "AbortError" && !scope.controller.signal.aborted) {
        if (error.status === 409) {
          refreshThread();
          setNotice(conflictText || "状态已变化，已重新读取。");
        } else setNotice("操作未完成。请核对权限和当前状态后重试。");
      }
      return false;
    } finally {
      if (request.current === ticket) {
        request.current = null;
        setBusy(false);
      }
    }
  }

  const create = () => mutate(async () => {
    const value = await client.createThread({ title: "新会话" });
    setSnapshot(value);
    changeBucket("active");
    setKeyword("");
    chooseThread(value.id, true);
    refreshThread();
  });
  async function sendQuery(input) {
    if (!queryScope.enabled || !queryScope.canWrite || archived || threadID && !thread) return false;
    const signal = queryScope.controller.signal;
    const generation = queryGeneration.current;
    publishRemote(null);
    turnSurface.current = null;
    let target = thread;
    setNotice("");
    try {
      if (!threadID) {
        // Keep the creation id and thread stable if the first round needs retry.
        firstThread.current ??= { requestId: crypto.randomUUID() };
        const record = firstThread.current;
        target = record.thread ??= await queryClient.createThread({ title: "新会话", requestId: record.requestId });
      }
      signal.throwIfAborted();
      if (generation !== queryGeneration.current) return false;
      const turn = await queryClient.startQuery({ threadId: target.id, ...input });
      signal.throwIfAborted();
      if (generation !== queryGeneration.current) return false;
      setQueryPage(old => {
        if (generation !== queryGeneration.current) return old;
        const same = old?.id === target.id && old.version === session.version;
        const rows = new Map((same ? old.items : []).map(item => [item.ordinal, item]));
        rows.set(turn.ordinal, turn);
        return { id: target.id, version: session.version, next_before: same ? old.next_before : 0,
          items: [...rows.values()].sort((a, b) => a.ordinal - b.ordinal) };
      });
      if (turn.remote_interactive) publishRemote({ threadID: target.id, version: session.version, turn });
      if (turn.surface_component || turn.surface_invalid) turnSurface.current = {
        id: turn.id, threadID: target.id, version: session.version,
        projection: turn.surface_invalid ? {surface_invalid: true} : {surface_component: turn.surface_component},
      };
      if (!threadID) {
        if (turn.status === "failed") setHandoffDraft(input.text);
        setSnapshot(target);
        changeBucket("active");
        setKeyword("");
        chooseThread(target.id, true, true);
      }
      refreshThread();
      if (input.recommendation_id && turn.status === "pending") return "pending";
      return turn.status === "failed" ? "failed" : true;
    } catch (error) {
      if (error.name !== "AbortError" && !signal.aborted && generation === queryGeneration.current) {
        if (error.status === 403 && error.code === "DATASET_FORBIDDEN") {
          queryGeneration.current++;
          turnSurface.current = null;
          publishRemote(null);
          // The denial body intentionally carries no dataset identifier.
          // Conceal cards while the server revalidates the current page.
          setQueryPage(old => old ? { ...old, next_before: 0, items: old.items.map(item =>
            ["query", "clarify", "remote_select"].includes(item.turn_kind) ? {
              id: item.id, ordinal: item.ordinal, turn_kind: item.turn_kind, status: item.status,
              created_at: item.created_at, completed_at: item.completed_at, masked: true,
            } : item) } : old);
          if (!threadID && target) {
            noticeThread.current = target.id;
            setHandoffDraft(input.text);
            setSnapshot(target);
            changeBucket("active");
            setKeyword("");
            chooseThread(target.id, true);
          }
          setNotice("当前查询超出数据集权限。已请求刷新权限和查询记录。");
          void session.refresh();
          refreshThread();
          return false;
        }
        setNotice(error.status === 409 ? "会话状态已变化，已重新读取。草稿仍保留。" :
          "查询未提交。请核对权限或稍后重试，草稿仍保留。");
        if (error.status === 409) refreshThread();
        if (error.status === 401 || error.status === 403) setQueryPage(null);
      }
      return false;
    }
  }

  const send = (text, intent, deviceId, requestId) => {
    if (intent === "query") return sendQuery({ text, intent, requestId });
    return mutate(async () => {
      if (!thread || thread.archived || isRunning) throw Error("STATE");
      publishRemote(null);
      turnSurface.current = null;
      const value = await client.startTurn({ threadId: thread.id, expectedRevision: thread.revision, text, deviceId, intent, requestId });
      setAcceptedRun(value);
      refreshThread();
    }, "会话状态已变化，已重新读取。草稿仍保留。");
  };

  async function runQueryAction(turn, action) {
    const current = currentQueryPage?.items.find(item => item.id === turn.id);
    if (!queryScope.canWrite || archived || queryAction.current?.pending || !current || current.masked ||
        (turn.turn_kind === "remote_select" || turn.normalized_query?.remote_selection) &&
        liveRemoteRef.current?.turn.id !== turn.id) return;
    if (action.option_id && (current.id !== newest?.id || current.clarification_active !== true ||
        !current.display?.choices?.some(choice => choice.option_id === action.option_id))) return;
    if (action.recommendation_id) {
      const recommendations = current.display?.explanation?.recommendations ?? current.display?.recommendations;
      if (current.id !== newest?.id || current.recommendation_active !== true ||
          !recommendations?.some(choice => choice.id === action.recommendation_id)) return;
    }
    const payload = { text: "", intent: "query", parent_ordinal: turn.ordinal, ...action };
    const fingerprint = JSON.stringify(payload);
    if (queryAction.current?.fingerprint !== fingerprint) queryAction.current = { fingerprint, id: crypto.randomUUID() };
    const attempt = queryAction.current;
    attempt.pending = true;
    setQueryActionBusy(true);
    const accepted = await sendQuery({ ...payload, requestId: attempt.id });
    if (queryAction.current === attempt) {
      setQueryActionBusy(false);
      if (accepted && accepted !== "pending") queryAction.current = null;
      else attempt.pending = false;
    }
  }

  async function submitFeedback(turn, value, signal) {
    const current = queryTurns?.find(item => item.id === turn.id && item.ordinal === turn.ordinal);
    if (!queryScope.enabled || !queryScope.canWrite || !thread || archived || !current || current.masked ||
        current.feedback_allowed !== true || current.feedback_value || current.display?.explanation?.schema_version !== 1) {
      throw new DOMException("Feedback is unavailable", "AbortError");
    }
    return queryClient.submitFeedback({threadId: threadID, ordinal: current.ordinal, value, signal});
  }

  function currentSelection(turn) {
    if (!threadID || !canWrite || archived || currentRemote?.id !== turn.id ||
        liveRemoteRef.current?.turn.id !== turn.id) return null;
    return { thread_id: threadID, ordinal: turn.ordinal };
  }

  function startRemotePreflight(turn, device) {
    const selection = currentSelection(turn);
    if (!selection || !openDesktop?.(device, { selection })) return false;
    publishRemote(null);
    return true;
  }

  function browseRemote(turn, intent) {
    const selection = currentSelection(turn);
    return Boolean(selection && openRemotePicker?.(intent, {
      selection, canPreflight: () => Boolean(currentSelection(turn)), onPreflight: () => publishRemote(null),
    }));
  }

  const manage = (kind, item) => mutate(async () => {
    if (item.manageable !== true || Boolean(item.archived) !== (kind !== "archive")) throw Error("STATE");
    const action = { archive: "archiveThread", restore: "restoreThread", delete: "deleteThread" }[kind];
    const target = item.id === threadID ? client : createJarvisAgentClient({ onAccessFailure: session.reportAccessFailure });
    const signal = scope.controller.signal;
    const dispose = () => target.dispose();
    if (target !== client) {
      target.setContext({ ...scope, threadId: item.id, runId: null });
      signal.addEventListener("abort", dispose, { once: true });
    }
    try {
      await target[action]({ threadId: item.id, expectedRevision: item.revision });
      signal.throwIfAborted();
    } finally {
      if (target !== client) {
        signal.removeEventListener("abort", dispose);
        dispose();
      }
    }
    if (item.id === threadID) {
      if (kind === "delete") chooseThread(null);
      else changeBucket(kind === "archive" ? "archived" : "active");
    }
    refreshThread();
  });

  async function nextHistory() {
    if (!history.next_cursor || history.filters !== filters) return;
    try {
      const page = await client.listThreads({ ...filters, cursor: history.next_cursor });
      setHistory(old => old.filters === filters && old.next_cursor === history.next_cursor ?
        { ...page, filters, items: mergeHistory(old.items, page.items) } : old);
    } catch (error) {
      if (error.status === 409 && error.readback?.items)
        setHistory(old => old.filters === filters ? { ...error.readback, filters } : old);
      else if (error.name !== "AbortError") setNotice("无法读取下一页会话。");
    }
  }

  async function olderMessages() {
    if (!thread?.next_cursor) return;
    try {
      const value = await client.getThread(thread.id, { cursor: thread.next_cursor });
      setSnapshot(old => old?.id === value.id && old.next_cursor === thread.next_cursor ?
        { ...old, next_cursor: value.next_cursor, messages: [...(value.messages ?? []), ...(old.messages ?? [])] } : old);
    } catch (error) {
      if (error.status === 409 && error.readback?.id === thread.id) setSnapshot(error.readback);
      else if (error.name !== "AbortError") setNotice("无法读取更早消息。");
    }
  }

  async function olderTurns() {
    const before = currentQueryPage?.next_before;
    if (!before) return;
    const generation = queryGeneration.current;
    try {
      const value = await queryClient.getTurns(threadID, { before });
      if (generation !== queryGeneration.current) return;
      setQueryPage(old => generation === queryGeneration.current && old?.id === threadID && old.next_before === before ?
        { ...old, next_before: value.next_before, items: [...value.items, ...old.items] } : old);
    } catch (error) {
      if (generation !== queryGeneration.current) return;
      if (error.status === 401 || error.status === 403) setQueryPage(null);
      if (error.name !== "AbortError") setNotice("无法读取更早查询。");
    }
  }

  async function olderTimeline() {
    await Promise.all([olderMessages(), olderTurns()]);
  }

  const actionFor = action => agentActionLink(action, session);
  async function navigateAction(action) {
    if (!scope.enabled) return;
    const { signal } = scope.controller;
    const showUnavailable = () => setNotice("当前无法查看该关联记录。");
    try {
      if (!await openAgentAction(action, session, signal, navigate) && !signal.aborted) showUnavailable();
    } catch (error) {
      handleAgentActionError(error, signal, session.reportAccessFailure, showUnavailable);
    }
  }

  const page = visible && history.filters === filters ? history : emptyHistory;
  const plannerMode = session.capabilities?.planner_mode;
  const aiSettingsManage = session.modules?.aiSettings === true && session.capabilities?.ai_settings_manage === true;
  const aiSettingsHref = aiSettingsManage ? consoleHref("ai-settings") : null;
  const agentWorkerEnabled = session.capabilities?.agent_worker !== false;
  return <section className="agent-console" data-agent-live aria-labelledby="agent-console-title">
    <header className="agent-console-heading">
      <div><h1 id="agent-console-title">Agent 控制台</h1></div>
      <div className="agent-console-tags">
        {plannerMode === "llm" && <span className="agent-console-tag" data-tone="ok">大模型已就绪</span>}
        {plannerMode === "rule_fallback" && <span className="agent-console-tag" data-tone="warn">内置规则模式</span>}
        {aiSettingsHref && <a className="ops-quiet-button agent-console-settings-link" href={aiSettingsHref}
          onClick={event => {
            if (navigate?.(aiSettingsHref)) event.preventDefault();
          }}>AI 模型配置</a>}
      </div>
    </header>
    {plannerMode === "rule_fallback" && (
      <div className="agent-console-llm-banner" role="status">
        <span>当前运行在内置规则模式（支持基础设备、健康与页面查询）。配置大模型 API Key 即可解锁自由自然语言理解与智能分析。</span>
        {aiSettingsHref ? (
          <a className="ops-quiet-button" href={aiSettingsHref} onClick={event => {
            if (navigate?.(aiSettingsHref)) event.preventDefault();
          }}>配置大模型</a>
        ) : <span>请联系全局管理员在「AI 模型配置」中设置。</span>}
      </div>
    )}
    {notice && visible && <p role="status" className="agent-console-notice">{notice}</p>}
    <div className="agent-console-grid">
      <AgentHistory live threads={page.items} counts={visible ? history.counts : emptyHistory.counts}
        {...{ bucket, keyword, mobileOpen }} selectedID={threadID}
        onBucketChange={switchBucket} onKeywordChange={setKeyword} onSelect={chooseThread}
        onCreate={create} canCreate={canWrite} busy={busy}
        onArchive={canWrite ? item => manage("archive", item) : undefined}
        onRestore={canWrite ? item => manage("restore", item) : undefined}
        onDeleteArchived={canWrite ? item => manage("delete", item) : undefined}
        onNext={page.next_cursor ? nextHistory : undefined} onToggleMobile={() => setMobileOpen(open => !open)}/>
      <AgentConversation live key={threadID || "empty"} thread={visible ? thread : null}
        run={visible ? run : null} events={visible ? runEvents : []}
        {...{ canWrite, focusComposer, busy, isRunning, actionFor, handoffDraft, setHandoffDraft, queryTurns, queryActionBusy, navigate, agentWorkerEnabled }}
        canSend={canWrite && (!threadID || Boolean(thread))} onSend={send} onOpenAction={navigateAction} onQueryAction={runQueryAction}
        onFeedback={submitFeedback} feedbackSessionVersion={session.version}
        canBrowseDevices={href => canBrowseDeviceResults(href, session)}
        actionDrafts={visible && thread && draftClient && hasAction(session.identity, "agent.action_draft.read") && <AgentActionDrafts key={JSON.stringify([session.version, threadID])}
          client={draftClient} attempts={draftAttempts} {...{ archived, threadID }}
          reportAccessFailure={session.reportAccessFailure} refreshSession={session.refresh} sessionSignal={session.scopeSignal}/>}
        liveRemoteID={currentRemote?.id} reportAccessFailure={session.reportAccessFailure}
        onRemotePreflight={startRemotePreflight} onBrowseRemote={browseRemote}
        onRestore={item => manage("restore", item)} onOlder={olderTimeline}
        hasOlder={Boolean(thread?.next_cursor || currentQueryPage?.next_before)}
        onCancel={run && ["QUEUED", "INVESTIGATING"].includes(run.state) && run.revision && hasAction(session.identity, "agent.run.cancel") ? () => mutate(async () => {
          await client.cancelRun({ threadId: threadID, runId: runID, expectedRevision: run.revision });
          refreshThread();
        }) : undefined}/>
    </div>
  </section>;
}

export function AgentConsole(props) {
  return consoleAgentAccess(props.session).enabled ? <LiveAgentConsole {...props}/> : <PreviewAgentConsole {...props}/>;
}
