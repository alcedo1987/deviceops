import assert from "node:assert/strict";

const api = "/api/v1/ops/rbac";
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const heading = (scope, name) => scope.getByRole("heading", { name, exact: true });

export async function checkPeopleBrowserFlow({ page, origin, preview, checkViewport }) {
  const superadmin = {
    id: "10000000-0000-4000-8000-000000000001", name: "管理员", description: "", builtin_key: "superadmin",
    revision: "1", binding_count: 1, active_member_count: 1, actions: ["role.manage"],
  };
  const template = {
    id: "10000000-0000-4000-8000-000000000002", name: "操作员", description: "", builtin_key: "",
    revision: "1", binding_count: 0, active_member_count: 0, actions: ["device.read"],
  };
  const member = { user_id: "fixture-member", username: "合成成员", revision: "1", org_name: "",
    org_unit_id: "", disabled: false, protected: false };
  const definitions = [
    { action: "agent.action_draft.approve", resource_kind: "agent", reserved: true, custom_assignable: false },
    { action: "device.read", resource_kind: "device", reserved: false, custom_assignable: true },
    { action: "role.manage", resource_kind: "global", reserved: false, custom_assignable: false },
  ].map(item => ({ ...item, side_effect_kind: "read", requires_global: item.resource_kind === "global" }));
  const entries = new Map([
    ["/org-units", []], ["/members", [member]], ["/actions", definitions], ["/roles", [superadmin, template]],
    ["/roles/" + superadmin.id, superadmin], ["/roles/" + template.id, template],
  ]);
  const pattern = origin + api + "/**";
  async function servePeopleFixture(route) {
    const url = new URL(route.request().url());
    assert.equal(route.request().method(), "GET");
    const data = entries.get(url.pathname.slice(api.length));
    assert.ok(data, url.pathname);
    const json = Array.isArray(data) ? { page: Number(url.searchParams.get("page")), page_size: Number(url.searchParams.get("page_size")),
      total: data.length, items: data } : data;
    await route.fulfill({ json, headers: { "Cache-Control": "no-store" } });
  }
  await page.route(pattern, servePeopleFixture);
  try {
    await page.goto(origin + preview + "?view=people&tab=members");
    await heading(page, "全部成员").waitFor();
    const row = page.getByRole("row", { name: /合成成员/ });
    await button(row, "角色与范围").waitFor();
    assert.equal(await button(row, "添加标签授权").count(), 0);
    await checkViewport();

    const tabs = page.getByRole("navigation", { name: "人员组织与权限页签", exact: true });
    await tabs.getByRole("link", { name: "角色与权限管理", exact: true }).click();
    const roleList = page.getByRole("region", { name: "角色列表", exact: true });
    await roleList.getByRole("button", { name: /管理员.*superadmin/ }).click();
    const detail = page.getByRole("region", { name: "角色详情", exact: true });
    await heading(detail, "管理员").waitFor();
    assert.equal(await button(detail, "编辑角色").count(), 0);
    assert.equal(await button(detail, "退役角色").count(), 0);
    assert.equal(await detail.getByRole("checkbox", { name: "role.manage", exact: true }).isChecked(), true);
    assert.equal(await detail.getByRole("checkbox", { name: "role.manage", exact: true }).isDisabled(), true);
    await checkViewport();

    if (page.viewportSize().width < 768) await button(detail, "返回角色列表").click();
    await button(roleList, "操作员").click();
    await heading(detail, "操作员").waitFor();
    await button(detail, "编辑角色").click();
    const edit = page.getByRole("dialog", { name: "编辑角色", exact: true });
    assert.equal(await edit.getByRole("checkbox", { name: "device.read", exact: true }).isEnabled(), true);
    assert.equal(await edit.getByRole("checkbox", { name: "agent.action_draft.approve", exact: true }).isDisabled(), true);
    await edit.getByText("保留/暂未开放 · Step 5", { exact: true }).waitFor();
    await checkViewport();
    await button(edit, "取消").click();
  } finally {
    await page.unroute(pattern, servePeopleFixture);
  }
}
