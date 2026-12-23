import React from "react";
import { consoleTabs } from "../shell/navigation.mjs";
import "./file-library.css";

const subtitles = {
  published: "按组织分区管理装机套件、软件、配置文件与系统固件。",
  pulls: "受控终端文件拉取记录与短期暂存。",
};
const directions = { published: "服务端 → 终端", pulls: "终端 → 服务端" };

export function FileLibraryHeader({ tab, session, children }) {
  const tabs = consoleTabs("files", session);
  return <>
    <header className="file-library-heading">
      <div><h1 id="artifact-files-title">文件库</h1><p>{subtitles[tab]}</p></div>
      {children}
    </header>
    {tabs.length > 1 && <nav className="file-library-tabs" aria-label="文件库页签">
      {tabs.map(item => <a key={item.tab} href={item.href} aria-current={item.tab === tab ? "page" : undefined}>
        {item.label}<span>（{directions[item.tab]}）</span>
      </a>)}
    </nav>}
  </>;
}
