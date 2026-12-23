import assert from "node:assert/strict";

export async function chooseRoundOption(control, option) {
  control = control.and(control.page().getByRole("combobox"));
  await control.waitFor();
  if (await control.evaluate(node => node.tagName === "SELECT")) return control.selectOption(option);
  const list = await openRoundList(control);
  const choice = typeof option === "object" ? list.getByRole("option", { name: option.label, exact: true }) :
    list.locator(`[role="option"][data-value=${JSON.stringify(option)}]`);
  await choice.click();
}

export async function openRoundList(control) {
  control = control.and(control.page().getByRole("combobox"));
  if (await control.getAttribute("aria-expanded") !== "true") await control.click();
  const listID = await control.getAttribute("aria-controls");
  assert.ok(listID, "rounded combobox must open a listbox");
  return control.page().locator(`[id=${JSON.stringify(listID)}]`);
}

export const roundValue = control => control.and(control.page().getByRole("combobox")).evaluate(node => node.dataset.value ?? node.value);
