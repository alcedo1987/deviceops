import React, { useState } from "react";
import { DataTable } from "../shared/DataTable.jsx";
import { Pagination } from "../shared/Pagination.jsx";

export function DistributionTable({ name, items, columns, idKey, empty }) {
  const [position, setPosition] = useState({ page: 1, pageSize: 10 });
  const { pageSize } = position;
  const page = Math.min(position.page, Math.max(1, Math.ceil(items.length / pageSize)));
  return <>
    <DataTable name={name} rows={items.slice((page - 1) * pageSize, page * pageSize)} {...{ columns, idKey, empty }}/>
    {items.length > 0 && <Pagination numbered listKey={name} {...{ page, pageSize }} total={items.length} onChange={setPosition}/>}
  </>;
}
