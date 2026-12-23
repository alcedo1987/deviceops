export function startDesktopHandoff(confirm, browser = window) {
  const controller = new AbortController();
  let tab = null;

  function closeBlankTab() {
    if (tab && !tab.closed) tab.close();
    tab = null;
  }

  try {
    tab = browser.open("", "_blank");
    if (tab) tab.opener = null;
  } catch {
    closeBlankTab();
  }

  controller.signal.addEventListener("abort", closeBlankTab, { once: true });
  async function complete() {
    try {
      const href = await confirm(controller.signal);
      if (controller.signal.aborted) return null;
      if (tab && !tab.closed) {
        try {
          tab.location.replace(new URL(href, browser.location.origin).href);
          tab = null;
          return { opened: true };
        } catch {
          // Keep the verified link available if the browser rejects popup navigation.
        }
      }
      return { href };
    } finally {
      closeBlankTab();
    }
  }

  return { abort: () => controller.abort(), signal: controller.signal, completion: complete() };
}
