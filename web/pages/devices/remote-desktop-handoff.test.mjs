import assert from "node:assert/strict";
import test from "node:test";
import { startDesktopHandoff } from "./remote-desktop-handoff.mjs";

const href = "/remote-desktop/connect?grant=" + "a".repeat(64);
const origin = "https://console.example.test";

function browserFixture({ blocked = false, rejectNavigation = false } = {}) {
  const events = [];
  const tab = {
    opener: {},
    closed: false,
    location: {
      replace(url) {
        if (rejectNavigation) throw new Error("navigation blocked");
        events.push(["navigate", url]);
      },
    },
    close() {
      events.push(["close"]);
      this.closed = true;
    },
  };
  return {
    browser: {
      location: { origin },
      open(target, name) {
        events.push(["open", target, name]);
        return blocked ? null : tab;
      },
    },
    events,
    tab,
  };
}

test("opens a blank tab before confirmation, drops its opener and navigates only that tab", async () => {
  const { browser, events, tab } = browserFixture();
  const handoff = startDesktopHandoff(async () => {
    assert.deepEqual(events, [["open", "", "_blank"]]);
    assert.equal(tab.opener, null);
    return href;
  }, browser);
  assert.deepEqual(await handoff.completion, { opened: true });
  handoff.abort(); // Closing the dialog after success leaves the remote desktop open.
  assert.deepEqual(events, [["open", "", "_blank"], ["navigate", origin + href]]);
  assert.equal(tab.closed, false);
});

test("failed confirmation closes the preopened tab and preserves the error", async () => {
  const { browser, events, tab } = browserFixture();
  const failure = new Error("CHALLENGE_INVALID");
  const handoff = startDesktopHandoff(async () => { throw failure; }, browser);
  await assert.rejects(handoff.completion, { message: failure.message });
  assert.equal(tab.closed, true);
  assert.deepEqual(events, [["open", "", "_blank"], ["close"]]);
});

test("cancel closes the blank tab immediately and ignores a delayed confirmation", async () => {
  const { browser, events } = browserFixture();
  let finishConfirmation;
  const handoff = startDesktopHandoff(() => new Promise(resolve => { finishConfirmation = resolve; }), browser);
  handoff.abort();
  assert.equal(handoff.signal.aborted, true);
  assert.deepEqual(events, [["open", "", "_blank"], ["close"]]);
  finishConfirmation(href);
  assert.equal(await handoff.completion, null);
  assert.deepEqual(events, [["open", "", "_blank"], ["close"]]);
});

test("blocked popup leaves the verified link available for an explicit click", async () => {
  const { browser, events } = browserFixture({ blocked: true });
  const handoff = startDesktopHandoff(async () => href, browser);
  assert.deepEqual(await handoff.completion, { href });
  assert.deepEqual(events, [["open", "", "_blank"]]);
});

test("popup navigation failure closes the blank tab and returns the verified link", async () => {
  const { browser, events } = browserFixture({ rejectNavigation: true });
  const handoff = startDesktopHandoff(async () => href, browser);
  assert.deepEqual(await handoff.completion, { href });
  assert.deepEqual(events, [["open", "", "_blank"], ["close"]]);
});
