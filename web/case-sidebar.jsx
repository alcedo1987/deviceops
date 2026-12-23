import React from "react";
import { BookOpen, ChevronDown, ClipboardList, RefreshCw, Search, ShieldAlert } from "lucide-react";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { validateCaseSurface } from "./case-catalog.mjs";

const evidenceLabels = { "isolated-loop": "隔离闭环", fixture: "合成回归" };
const invalidated = {
  withdrawn: ["案例已撤回或失效", "已移除先前可见的案例及其详情。下方仅展示本次重新核对后可读取的案例。"],
  "access-lost": ["当前会话无法读取案例", "案例读取授权不可用，旧卡片和详情已清空。仍可在事件详情核对恢复时间线和证据。"],
  "version-changed": ["案例所引用的事件版本已变化", "旧版本的卡片与详情已清空。请刷新当前事件以重新匹配案例。"],
};

const Glyph = ({ of: Icon, size = 16 }) => <Icon size={size} strokeWidth={1.8} aria-hidden="true"/>;

function CaseCard({ row, inspect }) {
  const applies = row.status === "applicable";
  return <article className={"case-card " + row.status} aria-label={row.title}>
    <div className="case-card-labels">
      <Badge label={applies ? "适用" : "仅供排查"} variant={applies ? "success" : "warning"}/>
      <span className="case-rank">相似排序 <strong>#{row.rank}</strong></span>
    </div>
    <h3>{row.title}</h3>
    <div className="case-caution">
      <dl>
        <div><dt>限制条件</dt><dd>{row.limitation}</dd></div>
        <div><dt>已知反证</dt><dd>{row.counterexample}</dd></div>
      </dl>
    </div>
    <div className="case-evidence">
      <Glyph of={ClipboardList} size={13}/><span>证据等级 <strong>{evidenceLabels[row.evidence]}</strong></span>
    </div>
    <details className="case-conditions">
      <summary><span>查看条件对比</span><Glyph of={ChevronDown} size={16}/></summary>
      <p className="case-basis"><strong>案例依据</strong> {row.basis}</p>
      <div className="case-compare">{row.conditions.map(condition => <section className="case-compare-row" key={condition.name}>
        <div className="case-compare-heading"><h4>{condition.name}</h4><span data-match={condition.matches}>{condition.matches ? "一致" : "有差异"}</span></div>
        <dl data-match={condition.matches}>
          <div><dt>当前观察</dt><dd>{condition.current}</dd></div>
          <div><dt>案例预期</dt><dd>{condition.expected}</dd></div>
        </dl>
      </section>)}</div>
    </details>
    {!applies && <div className="case-card-action">
      <p>可核对当前事件的观测与缺项。</p>
      <button className="case-inspect" type="button" onClick={inspect}><Glyph of={Search}/> 打开 inspect</button>
    </div>}
  </article>;
}

export function CaseSidebar({ message, unavailable, refresh, inspect, openCurrent }) {
  let cards = [];
  let notice = "none";
  if (message) {
    const surface = validateCaseSurface(message);
    const [, suggestions] = surface.components;
    const bind = ref => surface.dataModel[ref["@path"].slice(1)];
    cards = bind(suggestions.cards);
    notice = bind(suggestions.notice);
  }
  const loading = !message && !unavailable;
  const noticeCopy = invalidated[notice];
  return <aside id="case-suggestions" className="panel case-panel" aria-labelledby="case-title" tabIndex={-1}>
    <div className="case-heading">
      <span className="case-heading-icon"><Glyph of={BookOpen} size={18}/></span>
      <div><h2 id="case-title">案例建议</h2><p>核对当前观察与历史条件</p></div>
      <Button variant="ghost" label="刷新案例" isIconOnly icon={<Glyph of={RefreshCw}/>} isDisabled={loading} onClick={refresh}/>
    </div>
    <div className="case-list">
      {loading && <p className="case-feedback" role="status">正在核对案例范围与事件版本…</p>}
      {unavailable && <div className="case-invalidated" role="status">
        <Glyph of={ShieldAlert}/><div><strong>案例暂不可用</strong><p>可使用「刷新案例」重试，或在事件详情核对当前证据。</p></div>
      </div>}
      {noticeCopy && <div className="case-invalidated" role="status">
        <Glyph of={ShieldAlert}/><div><strong>{noticeCopy[0]}</strong><p>{noticeCopy[1]}</p>
          {notice === "version-changed" && <button className="case-inspect" type="button" onClick={openCurrent}>刷新当前事件</button>}
        </div>
      </div>}
      {message && notice === "none" && cards.length === 0 && <div className="case-empty">
        <span className="case-heading-icon"><Glyph of={BookOpen}/></span>
        <h3>暂无合格案例</h3>
        <p>在当前事件版本和授权范围内，没有符合条件的已审案例。</p>
        <p>先查看已记录的证据与缺项，再判断需要补核的内容。</p>
        <button className="case-inspect" type="button" onClick={inspect}><Glyph of={Search}/> 查看当前证据</button>
      </div>}
      {cards.map(row => <CaseCard key={row.rank + ":" + row.title} row={row} inspect={inspect}/>)}
      {cards.length > 0 && <p className="case-footer">案例用于排查，执行须独立批准。</p>}
    </div>
  </aside>;
}
