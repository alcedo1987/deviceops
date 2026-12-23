import React, { useRef, useState } from "react";
import { OrganizationTree } from "../shared/OrganizationTree.jsx";
import { Overlay } from "../shared/OverlayHost.jsx";
import "./enrollment.css";

export function OrganizationSelectionDialog({ target, close, confirm, common, title = "选择目标设备组织", selectable, allowProjectRoot = true }) {
  const [pending, setPending] = useState(target);
  const [query, setQuery] = useState("");
  const search = useRef(null);
  const path = pending?.path.map(item => item.value).join(" / ") || pending?.name;
  return <Overlay open title={title} subtitle="选择设备组织树中的项目、机构或站点。"
    initialFocusRef={search} onClose={close} className="en-fast-dialog en-fast-org-dialog">
    <div className="en-fast-org-form">
      <label className="en-fast-org-search"><span>搜索设备组织</span>
        <input type="search" ref={search} placeholder="搜索项目、机构、城市或站点" maxLength={120}
          value={query} onChange={event => setQuery(event.target.value)}/>
      </label>
      <div className="en-fast-org-tree">
        <OrganizationTree {...common} value={pending} onChange={setPending} searchValue={query}
          {...{ selectable, allowProjectRoot }} presentation="compact" showSearch={false} showSelectionSummary={false}/>
      </div>
      <p className="en-fast-org-selection" role="status">
        {pending ? "已选 · " + path : "请选择目标设备组织"}
      </p>
    </div>
    <footer className="en-fast-footer">
      <button type="button" onClick={close}>取消</button>
      <button type="button" className="en-fast-primary" disabled={!pending}
        onClick={() => { if (pending) confirm(pending); }}>确定选择</button>
    </footer>
  </Overlay>;
}
