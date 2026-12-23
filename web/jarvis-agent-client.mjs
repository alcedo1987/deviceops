import { jarvisSurfaceVersion, verifyJarvisTurnSurface } from "./pages/agent/agent-turn-surface.mjs";
import { projectReportingPlan, projectReportingResult, reportingDataset } from "./pages/agent/reporting-query-card.mjs";

const threadsPath = "/api/v1/ops/jarvis/agent/threads";
const uuidPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const nilUUID = "00000000-0000-0000-0000-000000000000";
const devicePattern = /^[\p{L}\p{M}\p{N}._:-]+$/u;
const codePattern = /^[A-Z0-9_]{1,80}$/;
const pages = [10, 20, 50];
const maxTextBytes = 8192;
const maxPageBytes = 50 * maxTextBytes * 6 + 32 * 1024;
const maxJSONBytes = 128 * 1024;
const maxQueryResultBytes = 128 * 1024;
const maxQueryTurnBytes = maxQueryResultBytes + 6 * maxTextBytes + 64 * 1024;
const maxQueryPageBytes = 512 * 1024 + 1024;
const maxFrameBytes = maxTextBytes + 256;
const maxStreamBytes = 4 * 1024 * 1024;
const utf8 = new TextEncoder();
const terminalStates = new Set(["COMPLETED", "CANCELLED", "TIMED_OUT", "FAILED"]);
const runStates = new Set(["QUEUED", "INVESTIGATING", "INTERRUPTED", "WAITING_GO", "RESUME_READY", "HOLD", "REVIEWING", ...terminalStates]);
const governanceStates = new Set(["PROPOSED", "APPROVED", "QUEUED", "EFFECT_UNKNOWN", "SCHEDULED", "VERIFIED", "UNHEALTHY", "EXPIRED", "FAILED"]);
const eventTypes = new Set(["run", "checkpoint", "step", "delta", "message", "action", "terminal"]);
const threadActions = { archive: "POST", restore: "POST", delete: "DELETE" };
const responseCodes = new Set(["UNAUTHORIZED", "FORBIDDEN", "DATASET_FORBIDDEN", "NOT_FOUND", "CROSS_ORIGIN", "CURSOR_RESET", "CONFLICT", "FENCED",
  "REQUEST_TOO_LARGE", "REQUEST_TIMEOUT", "BAD_REQUEST", "UNAVAILABLE", "TOO_MANY_STREAMS"]);
const statusMessage = {
  400: "请核对 Agent 请求。", 401: "登录会话已失效。", 403: "当前会话无权执行此操作。",
  404: "当前 Agent 记录不可见或已不存在。", 409: "Agent 状态已经变化，请核对最新记录。",
  413: "输入已超过允许的大小。", 429: "Agent 请求过多，请稍后重试。",
};

export const isJarvisAgentUUID = value => typeof value === "string" && value !== nilUUID && uuidPattern.test(value);
export const isJarvisAgentTerminal = state => terminalStates.has(state);

export class JarvisAgentClientError extends Error {
  constructor(status, code, message = statusMessage[status] || "Agent 服务暂不可用。") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const record = data => !!data && typeof data === "object" && !Array.isArray(data);
const count = value => Number.isSafeInteger(value) && value >= 0;
const revision = value => count(value) && value > 0;
const stage = value => Number.isInteger(value) && value >= 1 && value <= 5;
const stableCode = value => typeof value === "string" && codePattern.test(value);
const date = value => typeof value === "string" && value.length <= 45 && Number.isFinite(Date.parse(value));
const optionalCursor = value => value === undefined || value === "" || typeof value === "string" && /^[A-Za-z0-9_-]{1,512}$/.test(value);

function plainText(value, max) {
  return typeof value === "string" && value.length <= max && utf8.encode(value).length <= max &&
    !/[\p{Cf}\u2028\u2029\ud800-\udfff]/u.test(value) && !/\p{Cc}/u.test(value.replace(/[\t\r\n]/g, ""));
}

function deviceID(value, max = 100) {
  return typeof value === "string" && value !== "." && value !== ".." && devicePattern.test(value) && utf8.encode(value).length <= max;
}

function requireInput(ok) {
  if (!ok) throw new JarvisAgentClientError(400, "BAD_REQUEST");
}

function verify(ok, code = "INVALID_RESPONSE") {
  if (!ok) throw new JarvisAgentClientError(0, code, "Agent 响应无法核验。");
}

function threadPath(id) {
  requireInput(isJarvisAgentUUID(id));
  return threadsPath + "/" + id;
}

function runPath(thread, run) {
  requireInput(isJarvisAgentUUID(run));
  return threadPath(thread) + "/runs/" + run;
}

function eventSequence(id, run) {
  if (id === "") return 0;
  if (typeof id !== "string" || !id.startsWith(run + ":")) return -1;
  const raw = id.slice(run.length + 1);
  const number = Number(raw);
  return count(number) && String(number) === raw ? number : -1;
}

function projectAccepted(value, threadId, runId) {
  verify(record(value) && value.thread_id === threadId && isJarvisAgentUUID(value.run_id) &&
    (!runId || value.run_id === runId) && runStates.has(value.state) && eventSequence(value.last_event_id, value.run_id) >= 0);
  return {thread_id: value.thread_id, run_id: value.run_id, state: value.state, last_event_id: value.last_event_id};
}

function projectRun(value, threadId, runId) {
  const accepted = projectAccepted(value, threadId, runId);
  verify(["read_only", "draft_recovery"].includes(value.intent) && stage(value.stage) && revision(value.revision) &&
    date(value.deadline) && date(value.created_at) && date(value.updated_at) &&
    (value.device_id === undefined || deviceID(value.device_id)));
  const out = {...accepted, intent: value.intent, stage: value.stage, revision: value.revision, deadline: value.deadline,
    created_at: value.created_at, updated_at: value.updated_at};
  if (value.device_id) out.device_id = value.device_id;
  if (value.checkpoint !== undefined) {
    const {checkpoint: c} = value;
    verify(record(c) && revision(c.revision) && c.revision <= value.revision && stage(c.stage) && date(c.created_at));
    out.checkpoint = {revision: c.revision, stage: c.stage, created_at: c.created_at};
  }
  if (value.governance !== undefined) {
    const g = value.governance;
    verify(record(g));
    const link = {};
    for (const name of ["incident_id", "recovery_id", "canary_id", "shadow_id"]) {
      if (g[name] === undefined) continue;
      verify(isJarvisAgentUUID(g[name]));
      link[name] = g[name];
    }
    if (g.interrupt_revision !== undefined) {
      verify(revision(g.interrupt_revision) && g.interrupt_revision <= value.revision);
      link.interrupt_revision = g.interrupt_revision;
    }
    out.governance = link;
  }
  return out;
}

const queryActions = new Set(["aggregate", "list", "lookup"]);
const queryFields = new Set(["device_id", "name", "platform", "status", "project_id", "org_node_id"]);
const queryPlatforms = new Set(["windows", "android", "linux", "macos", "unknown"]);
const queryStatuses = new Set(["online", "offline", "error", "maintenance"]);
const queryTurnKinds = new Set(["query", "clarify", "remote_select", "ops_run", "system"]);
const clarificationOptionIDs = new Set(["action:aggregate", "action:list", "action:remote", "target:any",
  "platform:windows", "platform:android", "platform:linux", "platform:macos",
  ...Array.from(queryStatuses, status => `status:${status}`)]);
const recommendationIDs = new Set(["device_list", "unknown_platform_list", "device_list_more", "device_status_summary"]);
const feedbackValues = new Set(["helpful", "not_helpful"]);
const explanationControl = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const nodeID = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const queryValue = value => plainText(value, 256) && value !== "" && value.trim() === value;
const queryProject = value => queryValue(value) && Array.from(value).length <= 64;

function projectQueryFilters(filters, conditions = false) {
  verify(Array.isArray(filters) && filters.length <= queryFields.size);
  const fields = new Set();
  const output = filters.map(filter => {
    verify(record(filter));
    const {field, op, value, origin} = filter;
    verify(queryFields.has(field) && !fields.has(field) &&
      (op === "eq" || field === "name" && op === "contains") && queryValue(value));
    if (field === "platform") verify(queryPlatforms.has(value));
    if (field === "status") verify(queryStatuses.has(value));
    if (field === "project_id") verify(queryProject(value));
    if (field === "org_node_id") verify(nodeID(value));
    fields.add(field);
    return {field, op, value, ...(conditions && ["inherited", "replaced"].includes(origin) ? {origin} : {})};
  });
  verify(!fields.has("org_node_id") || fields.has("project_id"));
  return output;
}

function projectQueryOrganization(value) {
  verify(record(value) && queryProject(value.project_id) && nodeID(value.org_node_id) &&
    (value.project_name == null || plainText(value.project_name, 256)) &&
    (value.org_path == null || Array.isArray(value.org_path) && value.org_path.length <= 64 &&
      value.org_path.every(part => queryValue(part))));
  return {project_id: value.project_id, org_node_id: value.org_node_id,
    ...(value.project_name ? {project_name: value.project_name} : {}), org_path: value.org_path?.slice() ?? []};
}

function projectQueryPlan(value) {
  verify(record(value) && queryActions.has(value.action) && value.dataset_id === "devices.current" &&
    value.dataset_version === 1 && (value.remote_selection == null || typeof value.remote_selection === "boolean"));
  return {action: value.action, dataset_id: value.dataset_id, dataset_version: value.dataset_version,
    filters: projectQueryFilters(value.filters ?? []), ...(value.remote_selection ? {remote_selection: true} : {})};
}

function projectQueryResult(value, action) {
  verify(record(value) && isJarvisAgentUUID(value.query_id) && value.dataset_id === "devices.current" &&
    value.dataset_version === 1 && value.metric_version === 1 && value.result_status === "READY" && date(value.observed_at) &&
    record(value.totals) && count(value.totals.device_count) && typeof value.has_more === "boolean" &&
    Array.isArray(value.columns) && value.columns.length <= 8 && Array.isArray(value.rows) && value.rows.length <= 100 &&
    utf8.encode(JSON.stringify(value)).length <= maxQueryResultBytes);
  const total = value.totals.device_count;
  const fields = new Set();
  const columns = value.columns.map(column => {
    verify(record(column) && (queryFields.has(column.field) || ["org_path", "device_count"].includes(column.field)) &&
      !fields.has(column.field) && plainText(column.label, 128) && (column.unit == null || plainText(column.unit, 32)));
    fields.add(column.field);
    return {field: column.field, label: column.label, ...(column.unit ? {unit: column.unit} : {})};
  });
  let rows;
  if (action === "aggregate") {
    const groups = Array.from(fields).filter(field => field !== "device_count");
    verify(fields.has("device_count") && groups.every(field => field === "platform" || field === "status") &&
      !value.has_more && (groups.length > 0 || value.rows.length === 0));
    const seen = new Set();
    let sum = 0;
    rows = value.rows.map(row => {
      verify(record(row) && count(row.device_count));
      const keys = groups.map(field => {
        const part = row[field];
        verify(field === "platform" ? queryPlatforms.has(part) : queryValue(part));
        return part;
      });
      const key = JSON.stringify(keys);
      sum += row.device_count;
      verify(!seen.has(key) && count(sum));
      seen.add(key);
      return {device_count: row.device_count, ...Object.fromEntries(groups.map((field, i) => [field, keys[i]]))};
    });
    verify(groups.length === 0 || sum === total);
  } else {
    verify(value.rows.length <= total && (value.has_more ? value.rows.length < total : value.rows.length === total));
    const ids = new Set();
    rows = value.rows.map(row => {
      verify(record(row) && queryValue(row.device_id) && !ids.has(row.device_id) && plainText(row.name, 256) &&
        queryPlatforms.has(row.platform) && queryValue(row.status) &&
        (row.project_id == null || queryProject(row.project_id)) &&
        (row.org_node_id == null || nodeID(row.org_node_id)) &&
        Array.isArray(row.org_path) && row.org_path.length <= 64 && row.org_path.every(queryValue));
      ids.add(row.device_id);
      return {device_id: row.device_id, name: row.name, platform: row.platform, status: row.status,
        project_id: row.project_id ?? null, org_node_id: row.org_node_id ?? null, org_path: row.org_path.slice()};
    });
  }
  return {query_id: value.query_id, dataset_id: value.dataset_id, dataset_version: value.dataset_version,
    metric_version: value.metric_version, result_status: value.result_status, observed_at: value.observed_at,
    filters: projectQueryFilters(value.filters), totals: {device_count: total}, columns, rows, has_more: value.has_more};
}

function projectQueryRecommendations(value) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 2) return null;
  const seen = new Set();
  const recommendations = [];
  for (const item of value) {
    if (!record(item) || Object.keys(item).length !== 2 || !recommendationIDs.has(item.id) || seen.has(item.id) ||
        !plainText(item.label, 128) || !item.label || item.label.trim() !== item.label || explanationControl.test(item.label)) {
      return null;
    }
    seen.add(item.id);
    recommendations.push({id: item.id, label: item.label});
  }
  return recommendations;
}

function projectQueryExplanation(value, out) {
  const {message, explanation} = value.display;
  if (value.turn_kind !== "query" || value.status !== "completed" || value.dataset_id !== "devices.current" ||
      value.normalized_query != null || value.result_payload != null || value.observed_at != null || value.run_id != null ||
      !record(explanation) || !revision(explanation.schema_version) || !plainText(message, 640) || !message.trim() ||
      explanationControl.test(message) || Array.from(message).length > 200) {
    return {...out, explanation_invalid: true};
  }

  // Preserve the compatible message for a schema this client does not implement.
  if (explanation.schema_version !== 1) {
    return {...out, dataset_id: value.dataset_id, display: {message}};
  }

  const {source_ordinal, recommendations} = explanation;
  const actions = projectQueryRecommendations(recommendations);
  if (Object.keys(value.display).length !== 2 || Object.keys(explanation).length !== (recommendations === undefined ? 2 : 3) ||
      !revision(source_ordinal) || source_ordinal >= value.ordinal || !actions) {
    return {...out, explanation_invalid: true};
  }

  out.dataset_id = value.dataset_id;
  out.display = {message, explanation: {schema_version: 1, source_ordinal}};
  if (recommendations !== undefined) out.display.explanation.recommendations = actions;
  if (actions.length && typeof value.recommendation_active === "boolean") out.recommendation_active = value.recommendation_active;
  if (typeof value.feedback_allowed === "boolean") out.feedback_allowed = value.feedback_allowed;
  if (out.feedback_allowed && feedbackValues.has(value.feedback_value)) out.feedback_value = value.feedback_value;
  return out;
}

function projectQueryTurn(value, { live = false } = {}) {
  verify(record(value) && isJarvisAgentUUID(value.id) && revision(value.ordinal) &&
    queryTurnKinds.has(value.turn_kind) && ["pending", "completed", "failed"].includes(value.status) &&
    date(value.created_at) && (value.completed_at == null || date(value.completed_at)) &&
    (value.parent_ordinal == null || revision(value.parent_ordinal) && value.parent_ordinal < value.ordinal));
  const out = {id: value.id, ordinal: value.ordinal, turn_kind: value.turn_kind, status: value.status,
    created_at: value.created_at, ...(value.completed_at ? {completed_at: value.completed_at} : {})};
  // A masked snapshot has no card input, conditions, links, totals or rows.
  if (value.masked === true) return {...out, masked: true};
  if (!live && (value.turn_kind === "remote_select" || value.normalized_query?.remote_selection === true)) {
    return out;
  }
  if (value.parent_ordinal != null) out.parent_ordinal = value.parent_ordinal;
  if (value.user_input != null) {
    verify(plainText(value.user_input, maxTextBytes));
    out.user_input = value.user_input;
  }
  if (record(value.display) && Object.hasOwn(value.display, "explanation")) return projectQueryExplanation(value, out);
  if (value.run_id != null) {
    verify(value.turn_kind === "ops_run" && isJarvisAgentUUID(value.run_id));
    out.run_id = value.run_id;
  }
  if (value.dataset_id != null && value.dataset_id !== "") {
    verify(value.dataset_id === "devices.current" || reportingDataset(value.dataset_id));
    out.dataset_id = value.dataset_id;
  }
  if (value.observed_at != null) {
    verify(date(value.observed_at));
    out.observed_at = value.observed_at;
  }
  if (value.normalized_query != null) {
    if (reportingDataset(out.dataset_id)) {
      verify(value.turn_kind === "query");
      out.normalized_query = projectReportingPlan(value.normalized_query);
      verify(out.normalized_query?.dataset_id === out.dataset_id);
    } else {
      out.normalized_query = projectQueryPlan(value.normalized_query);
    }
  }
  if (value.turn_kind === "ops_run" && value.result_payload != null) {
    const data = value.result_payload;
    verify(record(data) && Object.keys(data).length === 1 && value.status === "completed" &&
      ["software_release", "ota_upgrade", "config_file_deploy"].includes(data.operation_candidate_kind));
    out.result_payload = { operation_candidate_kind: data.operation_candidate_kind };
  } else if (value.result_payload != null) {
    verify(value.status === "completed" && ["query", "remote_select"].includes(value.turn_kind) && out.normalized_query);
    out.result_payload = reportingDataset(out.dataset_id)
      ? projectReportingResult(value.result_payload, out.normalized_query, out.id)
      : projectQueryResult(value.result_payload, out.normalized_query.action);
    verify(out.result_payload);
    if (value.turn_kind === "remote_select") {
      const {filters, rows} = out.result_payload;
      const usable = ["windows", "android", "linux", "macos"];
      const online = items => items.some(item => item.field === "status" && item.op === "eq" && item.value === "online");
      verify(out.normalized_query.action === "list" && rows.length <= 3 &&
        rows.every(row => usable.includes(row.platform) && row.status === "online") &&
        online(filters) && online(out.normalized_query.filters) &&
        filters.every(item => item.field !== "platform" || usable.includes(item.value)) &&
        out.normalized_query.filters.every(item => item.field !== "platform" || usable.includes(item.value)));
    }
  }
  if (value.display != null) {
    const { message, conditions, organization, options, clarify_kind, choices } = value.display;
    verify(!reportingDataset(out.dataset_id) || conditions == null && organization == null && options == null && choices == null);
    verify(record(value.display) && (message == null || plainText(message, 2048)) &&
      (options == null || Array.isArray(options) && options.length <= 24));
    if (clarify_kind === "intent") {
      verify(value.turn_kind === "clarify" && value.status === "completed" && value.normalized_query == null &&
        out.dataset_id == null && options == null && organization == null && conditions == null && message?.trim() &&
        Array.isArray(choices) && choices.length >= 1 && choices.length <= 4);
    } else if (clarify_kind === "release_task") {
      verify(value.turn_kind === "clarify" && value.status === "completed" && value.normalized_query == null &&
        options == null && organization == null && conditions == null && choices == null && message?.trim());
    } else if (clarify_kind === "organization") {
      verify(value.turn_kind === "clarify" && value.status === "completed" && out.normalized_query && options?.length > 0 &&
        choices == null);
    } else {
      verify(clarify_kind == null && choices == null && options == null);
    }
    out.display = {
      ...(message ? {message} : {}),
      ...(conditions != null ? {conditions: projectQueryFilters(conditions, true)} : {}),
      ...(organization != null ? {organization: projectQueryOrganization(organization)} : {}),
      ...(options != null ? {options: options.map(projectQueryOrganization)} : {}),
      ...(clarify_kind != null ? {clarify_kind} : {}),
    };
    if (value.turn_kind === "query" && out.dataset_id === "devices.current" && out.result_payload &&
        !out.normalized_query.remote_selection && ["aggregate", "list"].includes(out.normalized_query.action)) {
      const recommendations = projectQueryRecommendations(value.display.recommendations);
      if (recommendations?.length) {
        out.display.recommendations = recommendations;
        if (typeof value.recommendation_active === "boolean") out.recommendation_active = value.recommendation_active;
      }
    }
    if (clarify_kind === "intent") {
      const seen = new Set();
      out.display.choices = choices.map(choice => {
        verify(record(choice) && clarificationOptionIDs.has(choice.option_id) && !seen.has(choice.option_id) &&
          plainText(choice.label, 128) && choice.label !== "" && choice.label.trim() === choice.label &&
          !/\p{Cc}/u.test(choice.label) && Object.keys(choice).length === 2);
        seen.add(choice.option_id);
        return {option_id: choice.option_id, label: choice.label};
      });
    }
  }
  if (Object.hasOwn(value, "clarification_active")) {
    verify(out.display?.clarify_kind === "intent" && typeof value.clarification_active === "boolean");
    out.clarification_active = value.clarification_active;
  }
  if (live && Object.hasOwn(value, "surface")) {
    const component = verifyJarvisTurnSurface(value.surface, out);
    if (component) out.surface_component = component;
    else out.surface_invalid = true;
  }
  if (live && value.remote_interactive === true && out.status === "completed" && !out.surface_invalid &&
      (out.turn_kind === "remote_select" && out.result_payload || out.normalized_query?.remote_selection && out.display?.clarify_kind === "organization")) {
    out.remote_interactive = true;
  }
  return out;
}

function projectQueryPage(value, {before, limit}) {
  verify(record(value) && Array.isArray(value.items) && value.items.length <= limit &&
    (value.next_before == null || value.next_before === 0 || revision(value.next_before)));
  const items = value.items.map(item => projectQueryTurn(item));
  verify(items.every((item, index) => (!before || item.ordinal < before) && (!index || items[index - 1].ordinal < item.ordinal)) &&
    (!value.next_before || value.next_before === items[0]?.ordinal));
  return {items, next_before: value.next_before || 0};
}

function projectThread(value, id, limit) {
  verify(record(value) && isJarvisAgentUUID(value.id) && (!id || value.id === id) &&
    plainText(value.title, 256) && revision(value.revision) && typeof value.archived === "boolean" &&
    typeof value.manageable === "boolean" && date(value.created_at) && date(value.updated_at) && optionalCursor(value.next_cursor));
  const messages = value.messages ?? [];
  const ids = value.device_ids ?? [];
  verify(Array.isArray(messages) && messages.length <= limit && Array.isArray(ids) && ids.length <= 32 &&
    ids.every(id => deviceID(id)) && new Set(ids).size === ids.length);
  const seen = new Set();
  const projectedMessages = messages.map(item => {
    verify(record(item) && isJarvisAgentUUID(item.run_id) && revision(item.ordinal) && item.ordinal <= 32767 &&
      ["human", "assistant"].includes(item.sender) && plainText(item.body, maxTextBytes) && date(item.created_at));
    const key = item.run_id + ":" + item.ordinal;
    verify(!seen.has(key));
    seen.add(key);
    return {run_id: item.run_id, ordinal: item.ordinal, sender: item.sender, body: item.body, created_at: item.created_at};
  });
  return {id: value.id, title: value.title, revision: value.revision, archived: value.archived, manageable: value.manageable,
    created_at: value.created_at, updated_at: value.updated_at, messages: projectedMessages, device_ids: ids.slice(),
    ...(typeof value.pinned === "boolean" ? {pinned: value.pinned} : {}),
    latest_run: value.latest_run === undefined ? null : projectRun(value.latest_run, value.id), next_cursor: value.next_cursor ?? ""};
}

function projectList(value, bucket, limit) {
  verify(record(value) && Array.isArray(value.items) && value.items.length <= limit && optionalCursor(value.next_cursor) &&
    record(value.counts) && count(value.counts.active) && count(value.counts.archived) && value.counts[bucket] >= value.items.length);
  const items = value.items.map(item => projectThread(item, "", limit));
  verify(items.every(item => item.archived === (bucket === "archived")) && new Set(items.map(item => item.id)).size === items.length);
  return {items, counts: {active: value.counts.active, archived: value.counts.archived}, next_cursor: value.next_cursor ?? ""};
}

function eventPayload(type, data) {
  switch (type) {
    case "run":
    case "checkpoint": {
      const {state, stage: step, revision: rev, proposal_id, governance_state} = data;
      verify(runStates.has(state) && stage(step) && revision(rev) && (proposal_id === undefined || isJarvisAgentUUID(proposal_id)) &&
        (governance_state === undefined || type === "run" && proposal_id && governanceStates.has(governance_state)), "INVALID_EVENT");
      return {state, stage: step, revision: rev, ...(proposal_id ? {proposal_id} : {}), ...(governance_state ? {governance_state} : {})};
    }
    case "step": {
      const {tool, status, summary, stage: step} = data;
      verify(["device_status", "device_alerts", "log_summary", "governance_refs"].includes(tool) &&
        stableCode(status) && stableCode(summary) && stage(step), "INVALID_EVENT");
      return {tool, status, summary, stage: step};
    }
    case "message":
    case "delta": {
      const {text, ordinal, part, sender} = data;
      verify(plainText(text, 4096) && revision(ordinal) && ordinal <= 32767, "INVALID_EVENT");
      verify(type === "message" ? sender === "assistant" && part === undefined :
        sender === undefined && revision(part) && part <= 32767, "INVALID_EVENT");
      return type === "message" ? {text, ordinal, sender} : {text, ordinal, part};
    }
    case "action": {
      const {kind, entity_type, id, focus} = data;
      verify(kind === "open_entity" && ["incident", "recovery", "canary", "shadow", "device"].includes(entity_type) &&
        (entity_type === "device" ? deviceID(id, 256) : isJarvisAgentUUID(id)) &&
        (focus === undefined || ["detail", "proposal", "health", "evidence"].includes(focus)), "INVALID_EVENT");
      return {kind, entity_type, id, ...(focus ? {focus} : {})};
    }
    case "terminal": {
      const {state, code} = data;
      verify(isJarvisAgentTerminal(state) && stableCode(code), "INVALID_EVENT");
      return {state, code};
    }
  }
  throw new JarvisAgentClientError(0, "INVALID_EVENT");
}

function parseEvent(id, type, raw, run) {
  verify(eventTypes.has(type) && utf8.encode(raw).length <= maxTextBytes, "INVALID_EVENT");
  const seq = eventSequence(id, run);
  let data;
  try { data = JSON.parse(raw); } catch { verify(false, "INVALID_EVENT"); }
  verify(seq > 0 && record(data) && data.v === 1 && data.run_id === run && data.seq === seq, "INVALID_EVENT");
  const payload = eventPayload(type, data);
  verify(Object.keys(data).length === Object.keys(payload).length + 3, "INVALID_EVENT");
  return {id, seq, type, payload};
}

const abortError = () => new DOMException("Agent request generation ended", "AbortError");

async function readChunks(body, signal, maxBytes, chunkReader) {
  verify(body && typeof body.getReader === "function");
  const reader = body.getReader();
  const stop = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", stop, {once: true});
  let bytes = 0;
  try {
    while (true) {
      signal.throwIfAborted();
      const {done, value} = await reader.read();
      signal.throwIfAborted();
      if (done) return;
      bytes += value.byteLength;
      verify(bytes <= maxBytes, "RESPONSE_TOO_LARGE");
      if (chunkReader(value) === false) return;
    }
  } finally {
    signal.removeEventListener("abort", stop);
    stop();
    reader.releaseLock();
  }
}

async function readJSON(response, signal, bound) {
  const decoder = new TextDecoder("utf-8", {fatal: true});
  let raw = "";
  await readChunks(response.body, signal, bound, chunk => { raw += decoder.decode(chunk, {stream: true}); });
  return JSON.parse(raw + decoder.decode());
}

function mime(response, value) {
  return response.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() === value;
}

function noStore(response) {
  return response.headers.get("Cache-Control")?.toLowerCase().split(",").some(part => part.trim() === "no-store");
}

function discard(response) {
  void response.body?.cancel().catch(() => {});
}

async function responseError(response, signal) {
  let code = "";
  try {
    if (mime(response, "application/json")) code = (await readJSON(response, signal, maxTextBytes))?.error;
    else discard(response);
  } catch {
    signal.throwIfAborted();
  }
  return new JarvisAgentClientError(response.status, responseCodes.has(code) ? code : "HTTP_ERROR");
}

async function readEventStream(body, signal, runId, emit) {
  const decoder = new TextDecoder("utf-8", {fatal: true});
  let queued = "";
  let fields = new Map();
  let frameBytes = 0;
  function consume(text) {
    queued += text;
    let newline;
    while ((newline = queued.indexOf("\n")) >= 0) {
      let line = queued.slice(0, newline);
      queued = queued.slice(newline + 1);
      if (line.endsWith("\r")) line = line.slice(0, -1);
      frameBytes += utf8.encode(line).length + 1;
      verify(frameBytes <= maxFrameBytes, "INVALID_EVENT");
      if (line === "") {
        if (fields.size) {
          verify(fields.size === 3, "INVALID_EVENT");
          const event = parseEvent(fields.get("id"), fields.get("event"), fields.get("data"), runId);
          if (emit(event) === false) return false;
        }
        fields = new Map();
        frameBytes = 0;
      } else if (!line.startsWith(":")) {
        const colon = line.indexOf(": ");
        const name = line.slice(0, colon);
        verify(colon > 0 && ["id", "event", "data"].includes(name) && !fields.has(name), "INVALID_EVENT");
        fields.set(name, line.slice(colon + 2));
      }
    }
    verify(frameBytes + utf8.encode(queued).length <= maxFrameBytes, "INVALID_EVENT");
    return true;
  }
  const decode = (chunk, streaming) => {
    try { return decoder.decode(chunk, {stream: streaming}); }
    catch { throw new JarvisAgentClientError(0, "INVALID_EVENT", "Agent 事件无法核验。"); }
  };
  await readChunks(body, signal, maxStreamBytes, chunk => consume(decode(chunk, true)));
  // A partially received event has no cursor until its closing blank line.
  decode(undefined, false);
}

function queryString(values) {
  const query = new URLSearchParams(Object.entries(values).filter(([, value]) => value !== ""));
  return "?" + query;
}

function sleep(milliseconds, signal) {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const abort = () => {clearTimeout(timer); reject(signal.reason);};
    const timer = setTimeout(() => {signal.removeEventListener("abort", abort); resolve();}, milliseconds);
    signal.addEventListener("abort", abort, {once: true});
  });
}

export function createJarvisAgentClient({fetchImpl = globalThis.fetch, onAccessFailure, reconnectDelay = sleep} = {}) {
  let context = null;
  let generation = new AbortController();
  let subscribed = null;
  let observing = false;
  let pageHidden = false;

  function invalidate() {
    generation.abort(abortError());
    generation = new AbortController();
  }

  function hidePage() {
    pageHidden = true;
    invalidate();
  }

  function showPage() {
    pageHidden = false;
    invalidate();
  }

  function observeVisibility(active) {
    if (active === observing) return;
    observing = active;
    const method = active ? "addEventListener" : "removeEventListener";
    globalThis.document?.[method]?.("visibilitychange", invalidate);
    globalThis[method]?.("pagehide", hidePage);
    globalThis[method]?.("pageshow", showPage);
  }

  function setContext({sessionVersion, threadId = null, runId = null, enabled = true, canWrite = false, visible = true}) {
    requireInput(count(sessionVersion) && (threadId === null || isJarvisAgentUUID(threadId)) &&
      (runId === null || threadId && isJarvisAgentUUID(runId)));
    const next = {sessionVersion, threadId, runId, enabled: enabled === true, canWrite: canWrite === true, visible: visible === true};
    if (!context || Object.keys(next).some(key => next[key] !== context[key])) invalidate();
    context = next;
    observeVisibility(next.enabled);
  }

  function dispose() {
    observeVisibility(false);
    context = null;
    pageHidden = false;
    invalidate();
  }

  function capture({threadId, runId, write = false} = {}, signal) {
    if (!context?.enabled || !context.visible || pageHidden || globalThis.document?.visibilityState === "hidden" ||
        (threadId && context.threadId && threadId !== context.threadId) ||
        (runId && context.runId && runId !== context.runId)) throw abortError();
    if (write && !context.canWrite) throw new JarvisAgentClientError(403, "FORBIDDEN");
    const own = generation.signal;
    return signal ? AbortSignal.any([own, signal]) : own;
  }

  function authFailure(error, ticket) {
    ticket.throwIfAborted();
    if (error.status === 401 || error.status === 403) {
      context = {...context, enabled: false};
      invalidate();
      onAccessFailure?.(error.status);
    }
  }

  async function fetchLocal(path, ticket, {method = "GET", payload, headers = {}, stream = false, requestTimeout, feedback = false} = {}) {
    const timeout = AbortSignal.timeout(stream ? 125_000 : requestTimeout ?? 8_000);
    const signal = AbortSignal.any([ticket, timeout]);
    signal.throwIfAborted();
    const response = await fetchImpl(path, {method, signal, credentials: "same-origin", mode: "same-origin", redirect: "error", cache: "no-store",
      headers: {Accept: stream ? "text/event-stream" : "application/json", ...headers,
        ...(payload !== undefined ? {"Content-Type": "application/json"} : {})},
      ...(payload !== undefined ? {body: JSON.stringify(payload)} : {})});
    if (signal.aborted) {
      discard(response);
      signal.throwIfAborted();
    }
    if (!response.ok && !(feedback && response.status === 409)) {
      const error = await responseError(response, signal);
      const localForbidden = error.status === 403 && (feedback ||
        error.code === "DATASET_FORBIDDEN" && method === "POST" && path.endsWith("/queries"));
      if (!localForbidden) {
        authFailure(error, ticket);
      }
      throw error;
    }
    if (!noStore(response) || !mime(response, stream ? "text/event-stream" : "application/json")) {
      discard(response);
      verify(false);
    }
    return {response, signal};
  }

  async function request(path, ticket, options = {}) {
    const {response, signal} = await fetchLocal(path, ticket, options);
    if (![options.status ?? 200].flat().includes(response.status)) {
      discard(response);
      verify(false);
    }
    let data;
    try { data = await readJSON(response, signal, options.maxBytes ?? maxJSONBytes); }
    catch (error) {
      signal.throwIfAborted();
      if (error instanceof JarvisAgentClientError) throw error;
      verify(false);
    }
    signal.throwIfAborted();
    return options.project ? options.project(data, response.status) : data;
  }

  async function readAfterConflict(work, readback, ticket) {
    try {
      const value = await work();
      ticket.throwIfAborted();
      return value;
    }
    catch (error) {
      ticket.throwIfAborted();
      if (error.status !== 409 || !readback) throw error;
      try { error.readback = await readback(); }
      catch (failed) {
        ticket.throwIfAborted();
        if ([401, 403, 404].includes(failed.status)) throw failed;
      }
      ticket.throwIfAborted();
      throw error;
    }
  }

  async function listThreads({bucket = "active", q = "", cursor = "", limit = 20} = {}) {
    requireInput(["active", "archived"].includes(bucket) && typeof q === "string" && plainText(q.trim(), 256) &&
      typeof cursor === "string" && optionalCursor(cursor) && pages.includes(limit));
    const ticket = capture();
    const read = async cursor => projectList(await request(threadsPath + queryString({bucket, q: q.trim(), cursor, limit}), ticket), bucket, limit);
    return readAfterConflict(() => read(cursor), cursor ? () => read("") : null, ticket);
  }

  async function getThread(threadId = context?.threadId, {cursor = "", limit = 20} = {}) {
    const path = threadPath(threadId);
    requireInput(typeof cursor === "string" && optionalCursor(cursor) && pages.includes(limit));
    const ticket = capture({threadId});
    const read = async cursor => projectThread(await request(path + queryString({cursor, limit}), ticket, {maxBytes: maxPageBytes}), threadId, limit);
    return readAfterConflict(() => read(cursor), cursor ? () => read("") : null, ticket);
  }

  async function createThread({title = "", requestId} = {}) {
    const ticket = capture({write: true});
    const id = requestId ?? globalThis.crypto?.randomUUID?.();
    requireInput(plainText(title, 256) && isJarvisAgentUUID(id));
    return readAfterConflict(async () => projectThread(await request(threadsPath, ticket, {
      method: "POST", status: 201, payload: {request_id: id, title},
    }), "", 20), async () => projectList(await request(threadsPath + "?bucket=active&limit=20", ticket), "active", 20), ticket);
  }

  async function startTurn({threadId = context?.threadId, expectedRevision, text, deviceId, intent = "read_only",
    requestId} = {}) {
    const path = threadPath(threadId);
    const ticket = capture({threadId, write: true});
    const id = requestId ?? globalThis.crypto?.randomUUID?.();
    requireInput(revision(expectedRevision) && plainText(text, maxTextBytes) && text.trim() !== "" &&
      isJarvisAgentUUID(id) && ["read_only", "draft_recovery"].includes(intent) &&
      (!deviceId || deviceID(deviceId)) && (intent !== "draft_recovery" || deviceID(deviceId)));
    const payload = {request_id: id, expected_revision: expectedRevision, text, intent, ...(deviceId ? {device_id: deviceId} : {})};
    return readAfterConflict(async () => projectAccepted(await request(path + "/turns", ticket, {method: "POST", status: 202, payload}), threadId),
      async () => projectThread(await request(path, ticket, {maxBytes: maxPageBytes}), threadId, 20), ticket);
  }

  async function getTurns(threadId = context?.threadId, {before = 0, limit = 20} = {}) {
    const path = threadPath(threadId);
    requireInput(count(before) && revision(limit) && limit <= 20);
    const ticket = capture({threadId});
    const value = await request(path + "/turns" + queryString({limit, ...(before ? {before} : {})}),
      ticket, {maxBytes: maxQueryPageBytes});
    return projectQueryPage(value, { before, limit });
  }

  async function startQuery({threadId = context?.threadId, text = "", intent = "query", requestId,
    parent_ordinal, clear_field, requery, organization, option_id, recommendation_id} = {}) {
    const path = threadPath(threadId);
    const ticket = capture({threadId, write: true});
    const id = requestId ?? globalThis.crypto?.randomUUID?.();
    const actions = [clear_field, requery, organization, option_id, recommendation_id].filter(value => value !== undefined).length;
    requireInput(isJarvisAgentUUID(id) && plainText(text, maxTextBytes) &&
      ["query", "remote_select"].includes(intent) && (parent_ordinal == null || revision(parent_ordinal)) &&
      (clear_field == null || queryFields.has(clear_field)) && (requery == null || requery === true) &&
      (organization == null || record(organization) && queryProject(organization.project_id) && nodeID(organization.org_node_id)) &&
      (option_id === undefined || clarificationOptionIDs.has(option_id)) &&
      (recommendation_id === undefined || recommendationIDs.has(recommendation_id) && text === "") &&
      (actions ? actions === 1 && revision(parent_ordinal) && intent === "query" && text.trim() === "" :
        text.trim() !== "" && parent_ordinal == null));
    const payload = {intent, request_id: id, ...(option_id === undefined ? {text} : {option_id}),
      ...(parent_ordinal != null ? {parent_ordinal} : {}),
      ...(clear_field ? {clear_field} : {}),
      ...(requery ? {requery} : {}),
      ...(recommendation_id === undefined ? {} : {recommendation_id}),
      ...(organization ? {organization: {project_id: organization.project_id, org_node_id: organization.org_node_id}} : {})};
    return projectQueryTurn(await request(path + "/queries", ticket, {
      method: "POST", payload, status: [200, 202], maxBytes: maxQueryTurnBytes, requestTimeout: 30_000,
      headers: { "X-DeviceOps-Jarvis-Surface": jarvisSurfaceVersion },
    }), {live: true});
  }

  async function submitFeedback({threadId = context?.threadId, ordinal, value, signal} = {}) {
    const path = threadPath(threadId);
    requireInput(revision(ordinal) && feedbackValues.has(value));
    if (context?.threadId !== threadId) throw abortError();
    const ticket = capture({threadId, write: true}, signal);
    return request(path + "/turns/" + ordinal + "/feedback", ticket, {
      method: "PUT", payload: {value}, feedback: true, status: [200, 409], maxBytes: 512,
      project(data, status) {
        verify(record(data) && (status === 409 ? Object.keys(data).length === 2 && data.error === "CONFLICT" &&
          feedbackValues.has(data.value) && data.value !== value : Object.keys(data).length === 1 && data.value === value));
        return data.value;
      },
    });
  }

  async function changeThread(action, {threadId = context?.threadId, expectedRevision} = {}) {
    const path = threadPath(threadId);
    requireInput(revision(expectedRevision));
    const ticket = capture({threadId, write: true});
    const method = threadActions[action];
    const payload = {expected_revision: expectedRevision};
    return readAfterConflict(async () => projectThread(await request(action === "delete" ? path : path + "/" + action, ticket,
      {method, payload}), threadId, 20), async () => projectThread(await request(path, ticket, {maxBytes: maxPageBytes}), threadId, 20), ticket);
  }

  async function getRun(threadId = context?.threadId, runId = context?.runId) {
    const path = runPath(threadId, runId);
    const ticket = capture({threadId, runId});
    const value = await request(path, ticket);
    ticket.throwIfAborted();
    return projectRun(value, threadId, runId);
  }

  async function cancelRun({threadId = context?.threadId, runId = context?.runId, expectedRevision} = {}) {
    const path = runPath(threadId, runId);
    requireInput(revision(expectedRevision));
    const ticket = capture({threadId, runId, write: true});
    const payload = {expected_revision: expectedRevision};
    return readAfterConflict(async () => projectRun(await request(path + "/cancel", ticket, {method: "POST", payload}), threadId, runId),
      async () => projectRun(await request(path, ticket), threadId, runId), ticket);
  }

  async function watchRun({threadId = context?.threadId, runId = context?.runId, lastEventId = "",
    onEvent, onReadback, onError, signal} = {}) {
    const path = runPath(threadId, runId);
    const scope = capture({threadId, runId}, signal);
    let cursor = eventSequence(lastEventId, runId);
    requireInput(cursor >= 0);
    subscribed?.abort(abortError());
    const subscription = new AbortController();
    subscribed = subscription;
    const ticket = AbortSignal.any([scope, subscription.signal]);
    let retries = 0;
    let resetCursor = false;
    let needReadback = false;
    try {
      while (!ticket.aborted) {
        const before = cursor;
        let openedAt = Infinity;
        try {
          if (needReadback) {
            const snapshot = projectRun(await request(path, ticket), threadId, runId);
            ticket.throwIfAborted();
            const watermark = eventSequence(snapshot.last_event_id, runId);
            if (resetCursor) cursor = watermark;
            onReadback?.(snapshot, {resetCursor});
            ticket.throwIfAborted();
            needReadback = false;
            resetCursor = false;
            if (isJarvisAgentTerminal(snapshot.state) && cursor >= watermark) return;
          }
          const headers = cursor ? {"Last-Event-ID": runId + ":" + cursor} : {};
          const {response, signal: streamSignal} = await fetchLocal(path + "/stream", ticket, {stream: true, headers});
          openedAt = performance.now();
          await readEventStream(response.body, streamSignal, runId, event => {
            ticket.throwIfAborted();
            if (event.seq <= cursor) return true;
            verify(event.seq === cursor + 1, "EVENT_GAP");
            cursor = event.seq;
            onEvent?.(event);
            return event.type !== "terminal";
          });
        } catch (error) {
          if (ticket.aborted) return;
          resetCursor = resetCursor || error.status === 409 && error.code === "CURSOR_RESET";
          if (!resetCursor && error instanceof JarvisAgentClientError &&
              error.code !== "EVENT_GAP" && ![408, 429, 500, 502, 503, 504].includes(error.status)) throw error;
        }
        needReadback = true;
        retries = cursor > before || performance.now() - openedAt >= 15_000 ? 0 : retries + 1;
        if (retries >= 6) throw new JarvisAgentClientError(503, "STREAM_UNAVAILABLE");
        await reconnectDelay(Math.min(250 * 2 ** retries, 4_000), ticket);
      }
    } catch (error) {
      if (!ticket.aborted) onError?.(error instanceof JarvisAgentClientError ? error : new JarvisAgentClientError(503, "STREAM_UNAVAILABLE"));
    } finally {
      if (subscribed === subscription) subscribed = null;
      subscription.abort(abortError());
    }
  }

  return {setContext, dispose, listThreads, getThread, createThread, startTurn, getTurns, startQuery, submitFeedback,
    archiveThread: input => changeThread("archive", input), restoreThread: input => changeThread("restore", input),
    deleteThread: input => changeThread("delete", input), getRun, cancelRun, watchRun};
}
