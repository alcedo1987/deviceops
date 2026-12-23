import { useCallback, useEffect, useRef, useState } from "react";
import { PAGE_SIZES, collectionIdentity, normalizePage, startCollectionRequest } from "./pagination.mjs";

const rememberedPageSizes = new Map();

/**
 * source({ page, pageSize, filters, tab, targetId }, signal) must be a stable function
 * returning { items, total?, hasNext?, capped?, … }. Filters are JSON data.
 */
export function usePagedCollection({ listKey, source, scopeGeneration, filters, tab, targetId, enabled = true }) {
  const identity = collectionIdentity({ listKey, scopeGeneration, filters, tab, targetId });
  const [position, setPosition] = useState(() => ({
    identity, page: 1, pageSize: rememberedPageSizes.get(listKey) ?? PAGE_SIZES[0], listKey, source, enabled, version: 0,
  }));
  const [result, setResult] = useState(null);
  const activeRequest = useRef(null);
  if (position.identity !== identity || position.source !== source || position.enabled !== enabled) {
    setPosition({
      identity, page: 1, pageSize: listKey === position.listKey ? position.pageSize : rememberedPageSizes.get(listKey) ?? PAGE_SIZES[0],
      listKey, source, enabled, version: position.version + 1,
    });
  }
  const { page, pageSize, version } = position;

  const read = useCallback((signal, silent = false) => {
    if (!enabled || activeRequest.current || signal?.aborted) return;
    const [, , parsedFilters, parsedTab, parsedTarget] = JSON.parse(identity);
    const cancel = startCollectionRequest(source, {
      page, pageSize, filters: parsedFilters, tab: parsedTab, targetId: parsedTarget,
    }, outcome => {
      finished();
      // Keep the last good page through transient poll failures. Authorization
      // changes and removed records must still clear old data immediately.
      if (!silent || !outcome.error || [401, 403, 404].includes(outcome.error.status)) {
        setResult({ ...outcome, version });
      }
    });
    function finished() {
      activeRequest.current = null;
      signal?.removeEventListener("abort", abort);
    }
    function abort() {
      cancel();
      finished();
    }
    activeRequest.current = abort;
    signal?.addEventListener("abort", abort, { once: true });
  }, [enabled, identity, page, pageSize, source, version]);

  useEffect(() => {
    read();
    return () => activeRequest.current?.();
  }, [read]);
  const refreshSilent = useCallback(signal => read(signal, true), [read]);

  const current = enabled && result?.version === version ? result : null;
  const { data, error } = current || {};

  function changePage(nextPosition) {
    const next = normalizePage(nextPosition);
    if (listKey !== undefined) rememberedPageSizes.set(listKey, next.pageSize);
    setPosition(previous => ({ ...previous, page: next.pageSize === previous.pageSize ? next.page : 1,
      pageSize: next.pageSize, version: previous.version + 1 }));
  }

  return {
    page, pageSize, data, error,
    items: data?.items ?? [], total: data?.total, hasNext: data?.hasNext, capped: data?.capped,
    loading: enabled && !current,
    changePage, refreshSilent,
    retry: () => setPosition(previous => ({ ...previous, version: previous.version + 1 })),
  };
}
