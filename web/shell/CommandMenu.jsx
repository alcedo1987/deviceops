import React, { useMemo, useRef, useState } from "react";
import { ArrowLeft, ArrowUpRight, Monitor, Search } from "lucide-react";
import { Overlay } from "../shared/OverlayHost.jsx";

export function CommandMenu({ open, onClose, items, onNavigate, deviceSearch }) {
  const [query, setQuery] = useState("");
  const [searchDevices, setSearchDevices] = useState(false);
  const input = useRef(null);
  const matches = useMemo(() => {
    const term = query.trim().toLocaleLowerCase("zh-CN");
    return items.filter(item => (item.label + " " + (item.section || "")).toLocaleLowerCase("zh-CN").includes(term));
  }, [items, query]);
  const showDevice = !!deviceSearch && (!query.trim() || "查找设备".includes(query.trim()));

  function close() {
    setQuery("");
    setSearchDevices(false);
    onClose();
  }
  function go(href) {
    close();
    onNavigate(href);
  }

  return <Overlay open={open} onClose={close} title="命令面板" initialFocusRef={input} className="ops-command-menu">
    {searchDevices ? <>
      <button type="button" className="ops-quiet-button" onClick={() => setSearchDevices(false)}>
        <ArrowLeft size={16} aria-hidden="true"/>返回模块
      </button>
      {deviceSearch(go)}
    </> : <>
      <label className="ops-command-query">
        <Search size={17} aria-hidden="true"/>
        <input ref={input} aria-label="搜索模块与页签" placeholder="搜索模块与页签" value={query}
          onChange={event => setQuery(event.target.value)} onKeyDown={event => {
            if (event.key === "Enter" && matches.length === 1) {
              event.preventDefault();
              go(matches[0].href);
            }
          }}/>
      </label>
      <ul className="ops-command-results" aria-label="搜索结果">
        {showDevice && <li><button type="button" onClick={() => setSearchDevices(true)}>
          <Monitor size={16} aria-hidden="true"/><strong>查找设备</strong>
        </button></li>}
        {matches.map(item => <li key={item.href}><button type="button" onClick={() => go(item.href)}>
          <span><strong>{item.label}</strong>{item.section && <small>{item.section}</small>}</span>
          <ArrowUpRight size={15} aria-hidden="true"/>
        </button></li>)}
      </ul>
      {!matches.length && !showDevice && <p role="status">没有匹配的入口。</p>}
    </>}
  </Overlay>;
}
