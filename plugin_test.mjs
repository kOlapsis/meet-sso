import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

function host() {
  const table = new Map(), hooks = [], calls = { success: 0, error: [], alert: 0 };
  let cursor = 0, serial = 0, props = {}, onPost = () => {};
  const react = {
    createElement: (type, p, ...children) => ({ type, props: p || {}, children }),
    useState: (initial) => { const i = cursor++; if (!(i in hooks)) hooks[i] = initial; return [hooks[i], (v) => { hooks[i] = v; }]; },
    useRef: (initial) => { const i = cursor++; if (!(i in hooks)) hooks[i] = { current: initial }; return hooks[i]; },
  };
  const api = {
    i18n: { t: (key) => key },
    toast: { success: () => calls.success++, error: (m) => calls.error.push(m) },
    ui: { alert: async () => { calls.alert++; } },
    http: { post: async () => { await onPost(); return { ok: true, data: { url: "https://meet.example/room" } }; } },
  };
  const modules = { react, "@plugin-host": api, "@plugin-host/ui": { Button: "Button", Row: "Row" } };
  const exports = {};
  new Function("require", "exports", readFileSync(new URL("bulwark/index.js", import.meta.url), "utf8"))((name) => modules[name], exports);
  const component = exports.slots["calendar-event-actions"].component;

  const h = {
    calls, link: null,
    update() { // what Bulwark does on each props update: revoke the previous callbacks, hand out new ones
      table.clear();
      const id = `cb${++serial}`;
      table.set(id, (url) => { h.link = url; });
      props = { eventData: { title: "t" }, setVirtualLocation: async (url) => { const fn = table.get(id); if (!fn) throw new Error(`unknown callback ${id}`); return fn(url); } };
    },
    render() { cursor = 0; const el = component(props); return el.type === "Button" ? el : el.children[0]; },
    set onPost(fn) { onPost = fn; },
  };
  h.update();
  return h;
}

test("the link reaches the event when Bulwark renews the callbacks during the request", async () => {
  const h = host();
  h.onPost = () => { h.update(); h.render(); };
  await h.render().props.onClick();
  assert.equal(h.link, "https://meet.example/room");
  assert.deepEqual(h.calls, { success: 1, error: [], alert: 0 });
});

test("the link reaches the event when the renewed props arrive after the answer", async () => {
  const h = host();
  h.onPost = () => { h.update(); setTimeout(() => h.render(), 120); };
  await h.render().props.onClick();
  assert.equal(h.link, "https://meet.example/room");
  assert.deepEqual(h.calls, { success: 1, error: [], alert: 0 });
});
