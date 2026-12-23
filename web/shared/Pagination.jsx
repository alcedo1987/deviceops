import React from "react";
import { RoundSelect } from "./RoundSelect.jsx";
import { PAGE_SIZES, pageNumbers, pageWindow } from "./pagination.mjs";
import "./shared.css";

const sizes = PAGE_SIZES.map(size => ({ value: String(size), label: `${size} 条/页` }));

export function Pagination({ listKey, page, pageSize, total, hasNext, onChange, compact = false, disabled = false, capped = false, numbered = false }) {
  const { previous, next, pages } = pageWindow({ page, pageSize, total, hasNext });
  const showNumbers = numbered && pages !== undefined;
  const pageLabel = pages === undefined ? `第 ${page} 页` : `第 ${page} / ${pages} 页`;
  const sizeSelect = !compact && <RoundSelect label="每页条数" value={String(pageSize)} options={sizes}
    disabled={disabled} onChange={value => onChange({ page: 1, pageSize: Number(value) })}/>;
  const changePage = number => onChange({ page: number, pageSize });
  const first = total ? (page - 1) * pageSize + 1 : 0;
  const last = Math.min(total, page * pageSize);
  return <nav aria-label={listKey ? `${listKey}分页` : "分页"} className={`shared-pagination${compact ? " shared-pagination--compact" : ""}${showNumbers ? " shared-pagination--numbered" : ""}`}>
    <div className="shared-page-summary">
      <span className="shared-pagination-count" aria-live="polite">
        {showNumbers ? <>共 {total} 条<span className="shared-page-range"> · 显示 {first}–{last} 条</span></> :
          pages === undefined ? pageLabel : `${pageLabel} · 共 ${total} 条`}
      </span>
      {showNumbers && sizeSelect}
    </div>
    <div className="shared-page-controls">
      {!showNumbers && sizeSelect}
      <button type="button" disabled={disabled || !previous} onClick={() => changePage(page - 1)}>上一页</button>
      {showNumbers && <>
        <span className="shared-page-current" aria-live="polite">{pageLabel}</span>
        <span className="shared-page-numbers">{pageNumbers(page, pages).map((number, index) => number === null ?
          <span key={`gap-${index}`} aria-hidden="true">…</span> : <button key={number} type="button" aria-label={`第 ${number} 页`}
            aria-current={number === page ? "page" : undefined} disabled={disabled}
            onClick={() => { if (number !== page) changePage(number); }}>{number}</button>)}</span>
      </>}
      <button type="button" disabled={disabled || !next} onClick={() => changePage(page + 1)}>下一页</button>
    </div>
    {capped && <p className="shared-pagination-limit">已达查询上限，请缩小筛选范围。</p>}
  </nav>;
}
