"use strict";

const { createElement: h, useRef, useState } = require("react");
const api = require("@plugin-host");
const { Button, Row } = require("@plugin-host/ui");

const hostedRoom = /(^|-)[0-9a-f]{8}-[0-9a-f]{16}$/;

const t = (key, vars) => api.i18n.t(key, vars);

const reason = (err) => (err && err.message ? err.message : String(err));

async function ask(body) {
  const res = await api.http.post("/api/jitsi", body);
  const url = res && res.data && res.data.url;
  if (!res || !res.ok || !url) {
    throw new Error((res && res.data && res.data.error) || "HTTP " + (res ? res.status : "error"));
  }
  return url;
}

function isHostedRoom(link) {
  try {
    const u = new URL(link);
    return (u.protocol === "https:" || u.protocol === "http:") && hostedRoom.test(u.pathname.split("/").pop() || "");
  } catch {
    return false;
  }
}

function escapeHTML(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function EventButtons(props) {
  const [adding, setAdding] = useState(false);
  const [joining, setJoining] = useState(false);
  const event = (props && props.eventData) || {};
  const link = String(event.virtualLocation || "").trim();
  const latest = useRef(null);
  latest.current = props && props.setVirtualLocation;

  // Bulwark revokes the callbacks of the previous props on each update: always call the latest one.
  async function setLink(url) {
    for (let tries = 0; tries < 20; tries++) {
      if (typeof latest.current !== "function") return false;
      try {
        return (await latest.current(url)) !== false;
      } catch (err) {
        if (!reason(err).includes("unknown callback")) throw err;
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    }
    return false;
  }

  async function add() {
    if (adding) return;
    setAdding(true);
    try {
      const url = await ask({ eventTitle: event.title || "" });
      if (await setLink(url)) {
        api.toast.success(t("added"));
      } else {
        await api.ui.alert({ title: t("compose"), message: url });
      }
    } catch (err) {
      api.toast.error(t("failed", { error: reason(err) }));
    } finally {
      setAdding(false);
    }
  }

  async function join() {
    if (joining) return;
    setJoining(true);
    try {
      await api.ui.openExternalUrl(await ask({ action: "join", url: link }));
    } catch (err) {
      api.toast.error(t("joinFailed", { error: reason(err) }));
    } finally {
      setJoining(false);
    }
  }

  const addButton = h(Button, { variant: "secondary", size: "sm", icon: "video", busy: adding, onClick: add }, t("add"));
  if (!isHostedRoom(link)) return addButton;
  return h(Row, null, addButton,
    h(Button, { variant: "secondary", size: "sm", icon: "external-link", busy: joining, onClick: join }, t("join")));
}

exports.slots = {
  "calendar-event-actions": { component: EventButtons, order: 10 },
};

exports.hooks = {
  async onAction({ surface, actionId, context }) {
    if (surface !== "composer-toolbar-actions" || actionId !== "meeting") return;
    const composer = context && context.composerId;
    try {
      const draft = await api.composer.getSnapshot(composer);
      const url = await ask({ eventTitle: (draft && draft.subject) || "" });
      const link = escapeHTML(url);
      const html = "<p>" + escapeHTML(t("invite")) + ' <a href="' + link + '">' + link + "</a></p>";
      if ((await api.composer.replaceSelection(composer, { html }, { below: true })) === false) {
        await api.ui.alert({ title: t("compose"), message: url });
        return;
      }
      api.toast.success(t("inserted"));
    } catch (err) {
      api.toast.error(t("failed", { error: reason(err) }));
    }
  },
};

exports.activate = async function activate(pluginApi) {
  await pluginApi.ui.setActions("composer-toolbar-actions", [{ id: "meeting", label: pluginApi.i18n.t("compose"), icon: "video" }]);
};
