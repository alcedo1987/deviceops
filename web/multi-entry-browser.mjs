import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { chromium } from "playwright-core";
import {kinds,linkFor} from "./multi-entry-client.mjs";

const {P202_LOOPBACK:origin,P202_COOKIE:cookie,P202_BROWSER_FIXTURE:fixture,DEVICEOPS_P202_CHROME_OUT:out}=process.env;
const fullFixture=process.env.P202_STAGE10==="1";
if (!origin || new URL(origin).hostname !== "127.0.0.1" || !fixture || !out) throw Error("private loopback fixture required");
await mkdir(out,{recursive:true});
const browser=await chromium.launch({
  executablePath:process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args:["--disable-background-networking","--disable-sync","--disable-component-update","--no-first-run","--no-proxy-server",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1","--disable-domain-reliability"],
});
const viewports=[];
try {
  for(const [width,height] of [[1440,960],[390,844]]) {
    const context=await browser.newContext({viewport:{width,height},serviceWorkers:"block"});
    await context.addCookies([{name:cookie,value:fixture,url:origin,httpOnly:true}]);
    await context.addInitScript(()=>{
      const request=fetch;
      window.fetch=(input,options)=>{
        const code=window.__p202SyntheticStatus;
        if(code && new URL(input,location.href).pathname==="/api/v1/ops/incidents"){
          return Promise.resolve(new Response(null,{status:code,headers:{"Cache-Control":"no-store"}}));
        }
        return request(input,options);
      };
    });
    const page=await context.newPage();
    const logs={external:[],writes:[],pageErrors:[],consoleErrors:[],sockets:[]};
    const expectedHTTP=[];
    let expectedInvalid="";
    let incidentReads=0;
    let injection="", remembered;
    await page.route("**/*",async route=>{
      const req=route.request();
      if (!["GET","HEAD"].includes(req.method())){logs.writes.push(req.method());return route.abort();}
      const url=new URL(req.url());
      if (url.origin!==origin){logs.external.push(req.url());return route.abort();}
      if(url.pathname!=="/api/v1/ops/incidents")return route.continue();
      incidentReads++;
      const response=await route.fetch({maxRedirects:0});
      const data=await response.json();
      if(injection==="old"){
        data.view_revision--;
        for(const source of data.sources)source.view_revision--;
        data.dashboard_path=linkFor(data.event_id,data.view_revision,"terminal");
      }else if(injection==="conflict")data.digest="a".repeat(64);
      else if(injection==="role")data.access_epoch="b".repeat(64);
      else if(injection==="scope"||injection==="authority"){
        const key=injection==="scope"?"scope_epoch":"authority_epoch";
        data[key]="d".repeat(64);
        for(const source of data.sources)source[key]=data[key];
      }else if(injection==="partial"){
        data.view_revision++;
        data.digest="c".repeat(64);
        data.dashboard_path=linkFor(data.event_id,data.view_revision,"terminal");
        for(const source of data.sources){
          source.view_revision=data.view_revision;
          if(["cases","canary","shadow"].includes(source.kind)){
            source.state="UNAVAILABLE";
            for(const field of ["source_id","source_digest","source_revision","frozen","healthy"])delete source[field];
          }
        }
      }
      else remembered=data;
      return route.fulfill({response,json:data});
    });
    page.on("pageerror",err=>logs.pageErrors.push(err.message));
    page.on("console",msg=>{
      if(msg.type()!=="error")return;
      const expected=expectedInvalid && msg.location().url===expectedInvalid &&
        msg.text().startsWith("Failed to load resource:") && msg.text().includes("404");
      (expected?expectedHTTP:logs.consoleErrors).push(msg.text());
    });
    page.on("websocket",ws=>logs.sockets.push(ws.url()));
    const heading=name=>page.getByRole("heading",{name,exact:true});
    const checkLayout=()=>page.evaluate(()=>Math.max(document.documentElement.scrollWidth,document.body.scrollWidth)<=innerWidth &&
      [...document.querySelectorAll(".multi-card,.multi-page button,.multi-page code,.multi-source a")].every(node=>{
        const rect=node.getBoundingClientRect();
        return rect.left>=-1 && rect.right<=innerWidth+.1 && node.scrollWidth<=node.clientWidth+1;
      }));
    let checks=0;
    const layout=async()=>{assert.equal(await checkLayout(),true);checks++;};
    const api=()=>page.waitForResponse(resp=>new URL(resp.url()).pathname==="/api/v1/ops/incidents");
    const inject=async how=>{injection=how;const pending=api();await page.evaluate(()=>dispatchEvent(new Event("focus")));await pending;};
    const original=page.getByRole("region",{name:"当前事件"});
    await page.goto(origin+"/dashboard/recovery-preview");
    await page.getByRole("navigation",{name:"Jarvis 工作台导航"}).getByRole("link",{name:"多入口事件中心",exact:true}).click();
    await page.waitForURL(origin+"/dashboard/incidents");
    await original.waitFor();
    assert.equal(await page.getByRole("list",{name:"恢复六阶段"}).getByRole("listitem").count(),6);
    await layout();
    await page.screenshot({path:join(out,"p202-"+width+".png"),animations:"disabled"});
    const names=["恢复","案例","Canary","影子值守","TS 追踪"];
    for(const [i,name] of names.entries()){
      await page.getByRole("button",{name,exact:true}).click();
      assert.equal(await page.locator(".multi-source a").getAttribute("href"),linkFor(remembered.event_id,remembered.view_revision,kinds[i]));
      assert.match(await page.locator(".multi-source").innerText(),new RegExp("r"+remembered.view_revision));
      await layout();
    }
    if(fullFixture){
      assert.equal(remembered.event_id.length,64);
      assert.equal(remembered.sources.filter(source=>source.state==="UNAVAILABLE").length,0);
      await inject("partial");
      await page.getByRole("button",{name:"案例",exact:true}).click();
      await page.getByText("当前投影未提供此来源。可切换到其他入口继续核对。",{exact:true}).waitFor();
      assert.equal(await page.locator(".multi-tab-state[data-unavailable=true]").count(),3);
      await layout();
      injection="";
      await page.goto(origin+"/dashboard/incidents");
      await original.waitFor();
    }
    await inject("old");
    assert.match(await original.innerText(),new RegExp("r"+remembered.view_revision));
    await inject("conflict");
    await heading("同版本摘要冲突").waitFor();
    await original.waitFor({state:"detached"});
    await layout();
    injection="";
    await page.getByRole("button",{name:"重新核对"}).click();
    await original.waitFor();
    for(const drift of ["role","scope","authority"]){
      await page.goto(origin+linkFor(remembered.event_id,remembered.view_revision,"terminal"));
      await original.waitFor();
      await inject(drift);
      await heading("授权或权威版本已切换").waitFor();
      await original.waitFor({state:"detached"});
      assert.equal(new URL(page.url()).search,"");
      assert.equal(await page.locator(".multi-source").count(),0);
      await layout();
      injection="";
      await page.getByRole("button",{name:"重新核对",exact:true}).click();
      await original.waitFor();
    }
    await page.goto(origin+linkFor(remembered.event_id,remembered.view_revision-1,"terminal"));
    await heading("深链版本已过期").waitFor();
    assert.equal(await original.count(),0);
    await layout();
    await page.getByRole("button",{name:"查看当前版本"}).click();
    await original.waitFor();
    assert.equal(new URL(page.url()).search,"");
    for(let cycle=0;cycle<2;cycle++){
      await page.evaluate(()=>dispatchEvent(new PageTransitionEvent("pagehide",{persisted:true})));
      assert.equal(await original.count(),0);
      assert.equal(await page.locator(".multi-source").count(),0);
      await page.evaluate(()=>dispatchEvent(new PageTransitionEvent("pageshow",{persisted:true})));
      await original.waitFor();
    }
    for(const invalid of [
      origin+"/dashboard/incidents?entry=terminal&event_id="+remembered.event_id+"&view_revision=07",
      origin+linkFor("outside-event",remembered.view_revision,"terminal"),
    ]){
      const before=incidentReads;
      expectedInvalid=invalid;
      const invalidResponse=await page.goto(invalid);
      assert.equal(invalidResponse.status(),404);
      assert.equal(invalidResponse.headers()["cache-control"],"no-store");
      assert.match(invalidResponse.headers()["content-security-policy"],/connect-src 'self'/);
      await heading("事件引用无效").waitFor();
      assert.equal(incidentReads,before);
      assert.equal(await original.count(),0);
      await page.getByRole("button",{name:"查看当前版本",exact:true}).click();
      await original.waitFor();
      assert.equal(new URL(page.url()).search,"");
      expectedInvalid="";
    }
    await page.evaluate(()=>{window.__p202SyntheticStatus=503;dispatchEvent(new Event("focus"));});
    await heading("Dashboard 数据不可用").waitFor();
    assert.equal(await page.getByText("如需停派，使用独立值守通道。当前页面无法确认 Stop。").count(),1);
    assert.equal(await page.getByRole("button",{name:/stop/i}).count(),0);
    await layout();
    await page.screenshot({path:join(out,"p202-offline-"+width+".png"),animations:"disabled"});
    for(const code of [401,403,404]){
      await page.goto(origin+linkFor(remembered.event_id,remembered.view_revision,"terminal"));
      await original.waitFor();
      await page.evaluate(status=>{window.__p202SyntheticStatus=status;dispatchEvent(new Event("focus"));},code);
      await heading("当前事件不可见").waitFor();
      assert.equal(await original.count(),0);
      assert.equal(await page.locator(".multi-source").count(),0);
      assert.equal(new URL(page.url()).search,"");
      await layout();
    }
    assert.deepEqual(await page.evaluate(()=>[localStorage.length,sessionStorage.length]),[0,0]);
    assert.deepEqual(logs,{external:[],writes:[],pageErrors:[],consoleErrors:[],sockets:[]});
    viewports.push({width,height,layoutChecks:checks,externalRequests:0,writeRequests:0,consoleErrors:0,pageErrors:0,webSockets:0,
      horizontalOverflows:0,expected404Navigations:expectedHTTP.length,
      states:["six phases","five aligned sources","old response","digest conflict","scope/authority/access drift","invalid and stale links",
        "pagehide and pageshow","503 advice","401/403/404 revocation",...(fullFixture?["maximum-length event ID","unavailable sources"]:[])]});
    await context.close();
  }
  const result={status:"PASS", chrome:browser.version(), mode:"loopback-only synthetic authority",
    notes:["Response status faults injected at fetch; invalid links exercised on the actual Go route"],viewports};
  await writeFile(join(out,"render-check.json"),JSON.stringify(result,null,2)+"\n");
  console.log(JSON.stringify(result));
}finally{await browser.close();}
