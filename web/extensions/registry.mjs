import { builtin } from "./builtin.mjs";
import { installed } from "./installed.mjs";

export { installed };

export function registry(entries) {
  const seen = new Set();
  for (const entry of entries) {
    if (!/^[a-z][a-z0-9-]*$/.test(entry.id) || seen.has(entry.id) ||
        !entry.label || !entry.permission || !Array.isArray(entry.tabs) ||
        !entry.dependencies?.includes("unified") || typeof entry.experimental !== "boolean") {
      throw new Error("invalid or duplicate extension");
    }
    seen.add(entry.id);
  }
  return Object.freeze(entries.map(entry => Object.freeze(entry)));
}

export const extensions = registry([...builtin, ...installed]);
export const extensionRoutes = Object.fromEntries(extensions.map(({ id, tabs }) => [id, tabs]));
