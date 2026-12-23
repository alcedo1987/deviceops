export const catalogId = "deviceops:jarvis.readonly.v1";
export const phaseNames = ["故障立案", "提案", "人工批准", "领取", "执行回执", "独立健康"];
export const states = ["PROPOSED", "APPROVED", "DISPATCHED", "HEALTHY", "HOLD", "EXPIRED"];
export const validEvent = value => typeof value === "string" && /^[a-z0-9-]{1,64}$/.test(value);
export const validDigest = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const text = (value, max) => typeof value === "string" && value.length <= max &&
  !/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(value);
const optionalText = (value, max) => value == null || text(value, max);
const optionalTime = value => value == null || text(value, 64) && Number.isFinite(Date.parse(value));
// Go permits multiline proposal text and caps it at 550 UTF-8 runes.
const proposalText = value => value == null || typeof value === "string" && Array.from(value).length <= 550;

const children = ["timeline", "proposal", "evidence"];
const component = (name, properties, parents) => ({
  type: "object", properties: { component: { const: name }, ...properties },
  required: ["component", ...Object.keys(properties)], allowedParents: parents,
});
const binding = value => ({ type: "object", properties: { "@path": { const: value } }, required: ["@path"], additionalProperties: false });
const components = {
  RecoveryStack: { ...component("RecoveryStack", { children: { const: children } }, ["Surface"]),
    allowedChildren: ["RecoveryTimeline", "ProposalSummary", "EvidenceTable"] },
  RecoveryTimeline: component("RecoveryTimeline", { items: binding("/phases") }, ["RecoveryStack"]),
  ProposalSummary: component("ProposalSummary", { summary: binding("/summary") }, ["RecoveryStack"]),
  EvidenceTable: component("EvidenceTable", { rows: binding("/evidence") }, ["RecoveryStack"]),
};
export const catalog = {
  $schema: "https://json-schema.org/draft/2020-12/schema", $id: catalogId, catalogId, protocolVersion: "1.0",
  title: "DeviceOps Jarvis read-only catalog", components, functions: {},
  $defs: { anyComponent: { oneOf: Object.keys(components).map(name => ({ $ref: "#/components/" + name })) }, anyFunction: false },
};

export function recoveryView(job, expected = job?.id) {
  const timeline = job?.timeline;
  if (!validEvent(job?.id) || job.id !== expected || !validDigest(job.proposal_sha) ||
      !timeline || timeline.event_id !== job.id || timeline.version !== job.proposal_sha ||
      !states.includes(timeline.state) || !text(timeline.message, 256) ||
      !Array.isArray(timeline.phases) || timeline.phases.length !== phaseNames.length ||
      !timeline.phases.every((phase, i) => phase?.label === phaseNames[i] && text(phase.status, 256) && optionalTime(phase.at)) ||
      !text(job.device_id, 128) || !optionalText(job.recommendation, 96) || !proposalText(job.diagnosis) ||
      (job.target_generation != null && (!Number.isSafeInteger(job.target_generation) || job.target_generation < 1)) ||
      !proposalText(job.rationale) || !optionalText(job.proposal_state, 64) ||
      !optionalTime(job.expires) || !optionalTime(job.dispatch_expires) || !optionalTime(job.health_at) ||
      ![job.receipt_sha, job.health_sha].every(hash => !hash || validDigest(hash))) {
    throw new Error("恢复 API 返回了无法验证的数据");
  }
  const refs = job.evidenceRefs ?? [];
  if (!Array.isArray(refs) || refs.length > 32 || !refs.every(ref => text(ref, 180))) {
    throw new Error("恢复 API 返回了无法验证的数据");
  }
  return {
    id: job.id, target: job.device_id, targetGeneration: job.target_generation, version: timeline.version, state: timeline.state,
    message: timeline.message, phases: timeline.phases.map(({ label, status, at }) => ({ label, status, at })),
    title: job.diagnosis || "恢复事件", rationale: job.rationale || "", recommendation: job.recommendation || "",
    proposalState: job.proposal_state || "", refs, expires: job.expires, dispatchExpires: job.dispatch_expires,
    receipt: job.receipt_sha || "", health: job.health_sha || "", healthAt: job.health_at,
  };
}

export function surfaceFor(view) {
  return { version: "1.0", createSurface: {
    surfaceId: "recovery-" + view.id, catalogId: catalog.catalogId, sendDataModel: false,
    components: [
      { id: "root", component: "RecoveryStack", children },
      { id: "timeline", component: "RecoveryTimeline", items: { "@path": "/phases" } },
      { id: "proposal", component: "ProposalSummary", summary: { "@path": "/summary" } },
      { id: "evidence", component: "EvidenceTable", rows: { "@path": "/evidence" } },
    ],
    dataModel: {
      phases: view.phases,
      summary: { title: view.title, rationale: view.rationale, recommendation: view.recommendation, proposalState: view.proposalState },
      evidence: [
        { label: "提案证据引用", value: view.refs.join(" · ") },
        { label: "执行回执 SHA-256", value: view.receipt },
        { label: "独立健康 SHA-256", value: view.health, at: view.healthAt },
      ],
    },
  } };
}
