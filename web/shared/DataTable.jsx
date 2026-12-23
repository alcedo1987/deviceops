import React from "react";
import "./shared.css";

export function DataTable({ name, rows = [], columns, idKey = "id", selectedKey, loading, error, onRetry, empty, showEmptyTable = false, onRowClick }) {
  if (loading) return <p className="shared-notice" role="status">正在加载{name}…</p>;
  if (error) return <div className="shared-notice shared-notice--error" role="alert">
    <span>{error.message || `${name}暂不可用。`}</span>
    {onRetry && <button type="button" onClick={onRetry}>重试</button>}
  </div>;
  const emptyMessage = empty ?? `当前范围暂无${name}。`;
  if (!rows.length && !showEmptyTable) return <p className="shared-notice" role="status">{emptyMessage}</p>;
  return <div className="shared-table" role="region" aria-label={name} tabIndex={0}>
    <table role="table" aria-label={name}>
      <thead role="rowgroup"><tr role="row">{columns.map(column =>
        <th key={column.key} role="columnheader" scope="col">{column.header}</th>)}</tr></thead>
      <tbody role="rowgroup">
        {rows.length === 0 && <tr role="row" className="shared-table-empty-row">
          <td role="cell" colSpan={columns.length}><p role="status">{emptyMessage}</p></td>
        </tr>}
        {rows.map(row => {
          const id = row[idKey];
          return <tr role="row" key={id} data-selected={selectedKey !== undefined && id === selectedKey || undefined}
            onClick={onRowClick && (event => {
              if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey ||
                  event.target.closest?.("a, button, input, select, textarea, label")) return;
              onRowClick(row);
            })}>
            {columns.map(column => <td role="cell" key={column.key} data-label={column.header}
              className={column.atomic ? "shared-table-atomic" : undefined}>
              {column.renderCell ? column.renderCell(row) : row[column.key] ?? "—"}
            </td>)}
          </tr>;
        })}
      </tbody>
    </table>
  </div>;
}
