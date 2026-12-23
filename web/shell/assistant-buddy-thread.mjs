export async function resolveBuddyThread(client, threadID, scope, onThread) {
  const { signal } = scope.controller;
  let thread;
  let missing = false;
  if (threadID) {
    try {
      thread = await client.getThread(threadID);
    } catch (error) {
      signal.throwIfAborted();
      if (error?.status !== 404 || error.name === "AbortError") throw error;
      missing = true;
    }
  }
  signal.throwIfAborted();
  if (thread && !thread.archived) return thread;
  try {
    thread = await client.createThread({ title: "智能伙伴调查" });
  } catch (error) {
    signal.throwIfAborted();
    if (missing && error?.name !== "AbortError") onThread(null);
    throw error;
  }
  signal.throwIfAborted();
  // Clear the stale binding and publish its replacement together. Clearing it
  // before awaiting creation would abort that request when the thread changes.
  if (missing) onThread(null);
  signal.throwIfAborted();
  client.setContext({ ...scope, threadId: thread.id, runId: null });
  onThread(thread.id);
  return thread;
}
