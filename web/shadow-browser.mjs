import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { chromium } from "playwright-core";

const [origin,out]=process.argv.slice(2);
const fullFixture=process.env.P201_STAGE7==="1";
const endpoint="/api/v1/ops/shadow-oncall";
const host=new URL(origin);
assert.equal(host.protocol,"http:");
assert.equal(host.hostname,"127.0.0.1");
assert.ok(host.port && host.pathname==="/" && !host.username && !host.password && out);
const browser=await chromium.launch({
  executablePath:process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args:["--disable-background-networking","--disable-component-update","--disable-sync","--no-proxy-server","--metrics-recording-only",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
const contexts=[];
const checks=[];
const monitor=createInterface({input:process.stdin});
try{
  for(const [width,height] of [[1440,960],[390,844]]){
    const context=await browser.newContext({viewport:{width,height},serviceWorkers:"block"});
    await context.addCookies([{name:"dashboard_auth_token_v1",value:process.env.P201_BROWSER_COOKIE,url:origin,httpOnly:true}]);
    const page=await context.newPage();
    const external=[],writes=[],sockets=[],errors=[],expectedHTTP=[];
    const allowedDenials=new Set();
    page.on("pageerror",e=>errors.push(e.message));
    page.on("console",message=>{
      if(message.type()!=="error")return;
      const text=message.text(), location=message.location().url;
      if(location.startsWith(origin+endpoint)&&text.startsWith("Failed to load resource:")&&
          [...allowedDenials].some(status=>text.includes(String(status))))expectedHTTP.push(text);
      else errors.push(text);
    });
    page.on("websocket",socket=>sockets.push(socket.url()));
    page.on("request",request=>{
      if(request.method()!=="GET")writes.push(request.method());
    });
    let releaseBoard;
    const firstBoard=new Promise(resolve=>{releaseBoard=resolve;});
    let boardGate;
    await context.route("**/*",async route=>{
      const request=new URL(route.request().url());
      if(request.origin!==origin){
        external.push(request.href);
        return route.abort();
      }
      if(request.pathname===endpoint){
        await firstBoard;
        if(boardGate)await boardGate;
      }
      return route.continue();
    });
    if(fullFixture){
      await page.addInitScript(prefix=>{
        const request=fetch;
        window.fetch=(input,options)=>{
          const fault=window.shadowReadFault;
          const path=new URL(input,location.href).pathname;
          if(fault&&(fault.detail?path.startsWith(prefix+"/"):path===prefix)){
            return Promise.resolve(new Response(null,{status:fault.status,headers:{"Cache-Control":"no-store"}}));
          }
          return request(input,options);
        };
      },endpoint);
    }
    const shadowURL=origin+"/dashboard/recovery-preview?view=shadow";
    const evidence=page.locator("#evidence");
    const evidenceInView=()=>page.waitForFunction(()=>{
      const panel=document.activeElement;
      if(panel?.id!=="evidence")return false;
      const {top}=panel.getBoundingClientRect();
      return top>=-1&&top<innerHeight;
    });
    try{
      await page.goto(shadowURL+"#evidence");
      await evidence.getByText("正在读取影子值守…",{exact:true}).waitFor();
      await evidenceInView();
    }finally{releaseBoard();}
    await evidence.getByText("独立只读来源记录失败",{exact:true}).waitFor();
    await evidenceInView();
    await page.getByRole("heading",{name:"影子值守",exact:true}).waitFor();
    const menu=page.getByRole("navigation",{name:"Jarvis 工作台导航"});
    const toggle=menu.locator("button[aria-controls=jarvis-shadow-submenu]");
    const evidenceLink=menu.getByRole("link",{name:"告警证据",exact:true});
    assert.equal(await toggle.getAttribute("aria-expanded"),"true");
    await toggle.click();
    assert.equal(await toggle.getAttribute("aria-expanded"),"false");
    assert.equal(await evidenceLink.isVisible(),false);
    await toggle.click();
    await evidenceLink.click();
    await page.waitForURL(shadowURL+"#evidence");
    await evidenceInView();
    await evidenceLink.click();
    await evidenceInView();
    await menu.getByRole("link",{name:"告警队列",exact:true}).click();
    await page.waitForURL(shadowURL+"#alerts");
    await page.waitForFunction(()=>document.activeElement.id==="alerts");
    const incident=page.getByRole("button",{name:/外设错误持续出现/});
    await incident.click();
    await page.getByText("独立只读来源记录失败",{exact:true}).waitFor();
    await page.getByRole("button",{name:"触发规则与去重"}).click();
    await page.getByRole("heading",{name:"告警聚合"}).waitFor();
    await page.getByRole("button",{name:"证据时间线"}).click();
    await page.getByText("独立只读来源记录失败",{exact:true}).waitFor();
    const measure=()=>page.evaluate(()=>({
      viewport:innerWidth,body:document.body.scrollWidth,document:document.documentElement.scrollWidth,
      outliers:[...document.querySelectorAll(".shadow-page .panel,.shadow-page button,.shadow-page select,.shadow-page code")].filter(e=>{
        if(!e.getClientRects().length)return false;
        const b=e.getBoundingClientRect();
        return b.left < -1 || b.right>innerWidth+1 || e.clientWidth && e.scrollWidth>e.clientWidth+1;
      }).length,
    }));
    const size=await measure();
    assert.equal(size.viewport,width);
    assert.equal(await page.locator(".shadow-page .detail-head").evaluate(e=>getComputedStyle(e).display),"block");
    assert.ok(size.body<=width && size.document<=width && size.outliers===0,JSON.stringify(size));
    await page.evaluate(()=>scrollTo(0,0));
    await page.screenshot({path:join(out,"phase2-shadow-"+width+".png"),fullPage:true,animations:"disabled"});
    const scopePicker=page.getByRole("combobox",{name:"观察范围"});
    const rows=page.locator(".alert-row");
    const clearCheck=async()=>{
      assert.equal(await rows.count(),0);
      assert.equal(await evidence.locator(".detail-meta").count(),0);
      assert.equal(await page.locator(".shadow-page .stats").count(),0);
    };
    let releaseSwitch;
    boardGate=new Promise(resolve=>{releaseSwitch=resolve;});
    try{
      await scopePicker.selectOption("west");
      await page.getByText("正在切换观察范围",{exact:true}).waitFor();
      await clearCheck();
    }finally{
      boardGate=undefined;
      releaseSwitch();
    }
    await page.locator(".alert-row").filter({hasText:"west-agent"}).first().waitFor();
    assert.equal(await page.locator(".alert-row").filter({hasText:"north-agent"}).count(),0);
    assert.equal(await page.getByText("独立只读来源记录失败",{exact:true}).count(),0);
    await scopePicker.selectOption("north");
    await incident.click();
    await page.getByText("独立只读来源记录失败",{exact:true}).waitFor();
    if(fullFixture){
      const stats=page.getByRole("group",{name:"当前范围摘要"});
      assert.deepEqual(await stats.locator(".stat strong").allTextContents(),["1","1","3 / 4","0"]);
      const filters=page.getByRole("group",{name:"告警状态筛选"});
      await filters.getByRole("button",{name:/^待补证/}).click();
      assert.equal(await rows.count(),1);
      const longTarget="n"+"e".repeat(31), longID="obs-"+"c".repeat(24);
      await rows.getByText(longTarget,{exact:true}).click();
      await evidence.getByText(longTarget,{exact:true}).waitFor();
      await evidence.getByText(longID,{exact:true}).waitFor();
      assert.equal((await measure()).outliers,0);
      for(const [filter,heading] of [[/^待研判/,"外设错误持续出现"],[/^未知/,"心跳连续缺测"],[/^已解除/,"观测源已恢复"]]){
        await filters.getByRole("button",{name:filter}).click();
        assert.equal(await rows.count(),1);
        await evidence.getByRole("heading",{name:heading,exact:true}).waitFor();
      }
      await filters.getByRole("button",{name:/^全部/}).click();
      assert.equal(await rows.count(),4);
      await scopePicker.selectOption("quiet");
      await page.locator("#alerts").getByText(/当前观察范围暂无告警/).waitFor();
      assert.equal(await rows.count(),0);
      await scopePicker.selectOption("west");
      await rows.filter({hasText:"west-agent"}).first().waitFor();
      await filters.getByRole("button",{name:/^待补证/}).click();
      await page.locator("#alerts").getByText(/该范围暂无此状态的告警/).waitFor();
      assert.equal(await rows.count(),0);
      await scopePicker.selectOption("north");
      await evidence.getByText("独立只读来源记录失败",{exact:true}).waitFor();
      for(const fault of [{status:503},{status:401},{status:403,detail:true},{status:404}]){
        await page.evaluate(info=>{
          window.shadowReadFault=info;
          dispatchEvent(new Event("focus"));
        },fault);
        await page.getByRole("button",{name:"重试读取",exact:true}).waitFor();
        await clearCheck();
        await page.evaluate(()=>{delete window.shadowReadFault;});
        await page.getByRole("button",{name:"重试读取",exact:true}).click();
        await evidence.getByText("独立只读来源记录失败",{exact:true}).waitFor();
      }
      await page.evaluate(()=>dispatchEvent(new PageTransitionEvent("pagehide",{persisted:true})));
      await clearCheck();
      await page.evaluate(()=>dispatchEvent(new PageTransitionEvent("pageshow",{persisted:true})));
      await evidence.getByText("独立只读来源记录失败",{exact:true}).waitFor();
      assert.deepEqual(await page.evaluate(()=>[localStorage.length,sessionStorage.length]),[0,0]);
    }
    contexts.push({page,external,writes,sockets,errors,expectedHTTP,allowedDenials,width,height,size});
  }
  const revoke=new Promise(resolve=>monitor.once("line",resolve));
  console.log(JSON.stringify({kind:"revoke"}));
  assert.equal(await revoke,"revoked");
  for(const t of contexts){
    t.allowedDenials.add(404);
    await t.page.evaluate(()=>dispatchEvent(new Event("focus")));
    await t.page.getByText(/已清空当前数据|已清空数据/).waitFor();
    assert.equal(await t.page.locator(".alert-row").count(),0);
    assert.equal(await t.page.getByRole("combobox",{name:"观察范围"}).count(),0);
    assert.equal(await t.page.getByText("独立只读来源记录失败",{exact:true}).count(),0);
    assert.deepEqual([t.external,t.writes,t.sockets,t.errors],[[],[],[],[]]);
    checks.push({width:t.width,height:t.height,layout:t.size,external_requests:0,http_writes:0,websockets:0,page_errors:0,
      expected_http_denials:t.expectedHTTP.length,scope_clear:true,revocation_clear:true,full_fixture:fullFixture});
  }
  const result={chrome:browser.version(),checks,screenshots:checks.map(x=>"phase2-shadow-"+x.width+".png")};
  await writeFile(join(out,"phase2-chrome.json"),JSON.stringify(result,null,2)+"\n");
  console.log(JSON.stringify(result));
}finally{
  monitor.close();
  await browser.close();
}
