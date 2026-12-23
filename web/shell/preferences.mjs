import { consoleRoutes, firstConsoleRoute, resolveConsoleRoot } from "./route.mjs";

export const defaultConsolePreferences = Object.freeze({
  collapsed: false, homeView: "overview", coreExpanded: true, jarvisExpanded: true, systemExpanded: false,
  compactTables: false, replyBubbles: true,
});

function keyFor(userID, access) {
  if (typeof userID !== "string" || userID === "" || userID.length > 256 || access?.identity?.user_id !== userID) return null;
  return "deviceops.console.preferences.v1." + encodeURIComponent(userID);
}

function sanitize(preferences, access) {
  const candidate = preferences?.homeView;
  const validHome = typeof candidate === "string" && Object.hasOwn(consoleRoutes, candidate) &&
    firstConsoleRoute(candidate, access) !== null;
  return {
    collapsed: preferences?.collapsed === true,
    homeView: validHome ? candidate : access?.identity ? resolveConsoleRoot(access).view : defaultConsolePreferences.homeView,
    coreExpanded: preferences?.coreExpanded !== false,
    jarvisExpanded: preferences?.jarvisExpanded !== false,
    systemExpanded: preferences?.systemExpanded === true,
    compactTables: preferences?.compactTables === true,
    replyBubbles: preferences?.replyBubbles !== false,
  };
}

export function readConsolePreferences(storage, userID, access) {
  try {
    const key = keyFor(userID, access);
    return key ? sanitize(JSON.parse(storage.getItem(key) || "{}"), access) : { ...defaultConsolePreferences };
  } catch {
    return sanitize(null, access);
  }
}

export function writeConsolePreferences(storage, userID, next, access) {
  const value = sanitize(next, access);
  try {
    const key = keyFor(userID, access);
    if (key) storage.setItem(key, JSON.stringify(value));
  } catch {
    // The current shell can still use the preferences when local storage is unavailable.
  }
  return value;
}
