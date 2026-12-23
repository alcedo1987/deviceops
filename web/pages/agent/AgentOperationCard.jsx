import React from "react";
import { OperationAction } from "../../operations/OperationAction.jsx";
import { operationCandidateFromTurn, operationDraftAction } from "../../operations/operation-intents.mjs";
import { hasAction } from "../../shell/capabilities.mjs";
import { useConsoleSession } from "../../shell/SessionProvider.jsx";

const labels = {
  software_release: "软件发布操作",
  ota_upgrade: "OTA 操作",
  config_file_deploy: "配置文件下发",
};

export function AgentOperationCard({ turn, threadID, archived }) {
  const session = useConsoleSession();
  const candidate = operationCandidateFromTurn(turn, threadID);
  if (!candidate || archived || !hasAction(session.identity, operationDraftAction(candidate.kind)) ||
      !hasAction(session.identity, "agent.action_draft.create") || !hasAction(session.identity, "agent.action_draft.confirm")) return null;
  return <section className="agent-query-card" data-testid="agent-operation-card" aria-label={labels[candidate.kind]}>
    <h3>{labels[candidate.kind]}</h3>
    <OperationAction candidate={candidate} idempotencyKey={turn.id}/>
  </section>;
}
