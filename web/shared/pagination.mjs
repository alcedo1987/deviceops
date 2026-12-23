export const PAGE_SIZES = Object.freeze([10, 20, 50]);

export function normalizePage({ page, pageSize } = {}) {
  return {
    page: Number.isSafeInteger(page) && page > 0 ? page : 1,
    pageSize: PAGE_SIZES.includes(pageSize) ? pageSize : PAGE_SIZES[0],
  };
}

export function pageWindow({ page, pageSize, total, hasNext }) {
  const { page: current, pageSize: size } = normalizePage({ page, pageSize });
  const known = Number.isSafeInteger(total) && total >= 0;
  const pages = known ? Math.max(1, Math.ceil(total / size)) : undefined;
  return {
    previous: current > 1,
    next: current < Number.MAX_SAFE_INTEGER && (known ? current < pages : hasNext === true),
    pages,
  };
}

export function pageNumbers(page, pages) {
  if (pages <= 7) return Array.from({ length: pages }, (_, index) => index + 1);
  const start = Math.max(2, Math.min(page - 1, pages - 4));
  const end = Math.min(pages - 1, start + 3);
  const middle = Array.from({ length: end - start + 1 }, (_, index) => start + index);
  return [1, ...(start > 2 ? [null] : []), ...middle, ...(end < pages - 1 ? [null] : []), pages];
}

function stableFilter(value) {
  if (Array.isArray(value)) return value.map(stableFilter);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, stableFilter(value[key])]));
}

export function collectionIdentity({ listKey, scopeGeneration, filters, tab, targetId }) {
  return JSON.stringify([listKey, scopeGeneration, stableFilter(filters), tab, targetId]);
}

export function startCollectionRequest(source, query, onResult) {
  const controller = new AbortController();
  Promise.resolve().then(() => {
    if (!controller.signal.aborted) return source(query, controller.signal);
  }).then(data => {
    if (!controller.signal.aborted) onResult({ data });
  }, error => {
    if (!controller.signal.aborted) onResult({ error });
  });
  return () => controller.abort();
}

/** Page through a bounded API using fixed-size offset windows, with or without total. */
export function createOffsetPageSource(loadWindow, { windowSize = 100, maxOffset = 10000 } = {}) {
  return async ({ page, pageSize, filters, tab, targetId }, signal) => {
    const start = (page - 1) * pageSize;
    if (start >= maxOffset) return { items: [], hasNext: false, capped: true };
    const offset = Math.floor(start / windowSize) * windowSize;
    const end = Math.min(start + pageSize, maxOffset);
    const first = await loadWindow({ offset, filters, tab, targetId }, signal);
    signal.throwIfAborted();
    const firstEnd = offset + first.items.length;
    let shown = first.items.slice(start - offset, end - offset);
    let last = first;
    if (end > firstEnd && first.items.length === windowSize && first.hasNext !== false && firstEnd < maxOffset) {
      last = await loadWindow({ offset: firstEnd, filters, tab, targetId }, signal);
      signal.throwIfAborted();
      shown = shown.concat(last.items.slice(0, end - firstEnd));
    }
    const total = Number.isSafeInteger(last.total) ? last.total : first.total;
    const length = shown.length;
    const capped = total > maxOffset || (start + length >= maxOffset && last.hasNext !== false && total === undefined);
    const hasNext = start + length < maxOffset && (total === undefined ?
      end < firstEnd || last.items !== first.items && end < firstEnd + last.items.length ||
      length === pageSize && (last.hasNext ?? last.items.length === windowSize) :
      start + length < total);
    return { items: shown, total: total === undefined ? undefined : Math.min(total, maxOffset), hasNext, capped };
  };
}
