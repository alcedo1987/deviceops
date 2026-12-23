import assert from "node:assert/strict";

const enrollmentAPI = "/api/v1/ops/enrollments";
const credentialsAPI = "/api/v1/ops/enrollment-keys";
const button = (scope, name) => scope.getByRole("button", { name, exact: true });

export async function checkEnrollmentBrowserFlow({ page, checkViewport, origin, preview }) {
  const credentials = preview + "?view=enrollment&tab=credentials";
  await page.goto(origin + credentials);
  await page.getByRole("heading", { name: "自动化装机密钥", exact: true }).waitFor();
  await button(page, "创建装机密钥").click();
  const form = page.getByRole("dialog", { name: "创建装机密钥", exact: true });
  const keyId = `p1m3-browser-${page.viewportSize().width}`;
  await form.locator('input[name="id"]').fill(keyId);
  await form.locator('input[name="batch_label"]').fill("P1-M3 合成批次");
  await button(form, "选择目标设备组织").click();
  const organization = page.getByRole("dialog", { name: "选择装机密钥的目标设备组织", exact: true });
  const confirmOrganization = button(organization, "确定选择");
  assert.equal(await confirmOrganization.isDisabled(), true);
  const project = organization.getByRole("treeitem", { name: /^浏览器合成组织 · / });
  await button(project, "A").click();
  await confirmOrganization.click();
  await organization.waitFor({ state: "hidden" });
  const create = page.waitForResponse(response => new URL(response.url()).pathname === credentialsAPI && response.request().method() === "POST");
  await button(form, "确认创建").click();
  const created = await create;
  assert.equal(created.status(), 201, "synthetic installer key creation");
  const payload = created.request().postDataJSON();
  assert.equal(payload.label_key, "file-acl-partition");
  assert.equal(payload.label_value, "A");
  assert.equal(Object.hasOwn(payload, "org_node_id"), false);
  const receipt = page.getByRole("dialog", { name: "一次性装机密钥回执", exact: true });
  const output = receipt.getByLabel("密钥交付内容", { exact: true });
  await output.waitFor();
  assert.equal(await receipt.evaluate(node => node.matches(":modal")), true);
  assert.equal(await output.innerText(), "••••••••••••••••");
  assert.ok(/^0[12]:[0-5]\d$/.test(await receipt.getByLabel("回执剩余时间", { exact: true }).innerText()));

  await button(receipt, "显示明文").click();
  assert.ok(/^[a-f0-9]{64}$/.test(await output.innerText()), "new key is revealed only on request");
  assert.equal(await output.evaluate(element => [location.href, JSON.stringify(localStorage), JSON.stringify(sessionStorage)]
    .some(value => value.includes(element.innerText))), false, "one-time key must remain in dialog memory");
  await checkViewport();

  await button(receipt, "config.json 片段").click();
  assert.equal(await output.innerText(), "••••••••••••••••");
  await button(receipt, "显示明文").click();
  const validConfig = await output.evaluate((element, id) => {
    const config = JSON.parse(element.innerText);
    return config.installer_key_id === id && /^[a-f0-9]{64}$/.test(config.installer_key) &&
      typeof config.enrollment_token_file === "string" && !Object.hasOwn(config, "enrollment_token");
  }, keyId);
  assert.ok(validConfig, "config receipt must distinguish installer key and device credentials");
  await checkViewport();

  await button(receipt, "无头单行命令").click();
  assert.equal(await output.innerText(), "••••••••••••••••");
  await button(receipt, "显示明文").click();
  assert.equal(await output.innerText(), "./device-agent -c './config.json'");
  await button(receipt, "Windows / PowerShell").click();
  await button(receipt, "显示明文").click();
  assert.equal(await output.innerText(), "& '.\\device-agent.exe' -c '.\\config.json'");
  await checkViewport();
  await button(receipt, "关闭回执").click();
  await receipt.waitFor({ state: "detached" });
  await page.getByRole("table", { name: "装机密钥", exact: true }).getByText(keyId, { exact: true }).waitFor();
  assert.equal(await page.getByLabel("密钥交付内容", { exact: true }).count(), 0);

  const registration = page.waitForResponse(response => new URL(response.url()).pathname === enrollmentAPI && response.ok());
  await page.getByRole("navigation", { name: "终端入网页签", exact: true }).getByRole("link", { name: "注册审批", exact: true }).click();
  await page.getByRole("heading", { name: "注册申请", exact: true }).waitFor();
  await registration;
  const counts = page.getByRole("navigation", { name: "注册状态筛选", exact: true });
  for (const name of ["待审批", "已生效", "已拒绝", "已吊销"]) {
    await counts.getByRole("link", { name: new RegExp(`^${name}\\s*[0-9,]+$`) }).waitFor();
  }
  await checkViewport();
}
