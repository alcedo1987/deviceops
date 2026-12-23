const toolNames = {
  device_status: "设备状态", device_alerts: "设备告警", log_summary: "日志摘要", governance_refs: "治理记录",
};

export function agentToolName(tool) {
  return Object.hasOwn(toolNames, tool) ? toolNames[tool] : tool;
}

const messageKey = message => message ? message.run_id + ":" + message.ordinal : null;

export function updateConversationScroll(region, previous, threadId, turnCount, messages) {
  const last = messages.at(-1);
  const next = {threadId, turnCount, length: messages.length, first: messageKey(messages[0]), last: messageKey(last),
    lastBody: last?.body, lastSender: last?.sender, height: region.scrollHeight};
  if (!previous || previous.threadId !== threadId || turnCount > previous.turnCount ||
      next.last !== previous.last || next.lastBody !== previous.lastBody || next.lastSender !== previous.lastSender) {
    region.scrollTop = next.height;
  } else {
    const added = next.length - previous.length;
    if (added > 0 && previous.first && next.first !== previous.first && messageKey(messages[added]) === previous.first) {
      region.scrollTop += next.height - previous.height;
    }
  }
  return next;
}
