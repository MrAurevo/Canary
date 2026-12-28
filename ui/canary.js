/**
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Mr-Aurevo-X
 * Author: Mr-Aurevo-X · https://github.com/Mr-Aurevo-X
 */
/* Canary main window: Status, Traps, Journal, Settings tabs.
   Strings come from SUITE_I18N (i18n.js); the backend is reached through window.pywebview.api. */
(function (global) {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const I18N = global.SUITE_I18N || { fr: {}, en: {} };
  let api = null;
  let data = null;

  const lang = () => (document.documentElement.lang === "en" ? "en" : "fr");
  function t(key) {
    const pack = I18N[lang()] || I18N.fr;
    return pack[key] != null ? pack[key] : I18N.fr[key] != null ? I18N.fr[key] : key;
  }
  function fmt(key, vars) {
    return String(t(key)).replace(/\{(\w+)\}/g, (m, k) => (vars && vars[k] != null ? String(vars[k]) : m));
  }
  const locale = () => (lang() === "en" ? "en-US" : "fr-FR");
  const when = (ms) => (ms ? new Date(ms).toLocaleString(locale(), { dateStyle: "short", timeStyle: "short" }) : "—");
  const hour = (ms) => new Date(ms).toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit" });
  const base = (p) => String(p || "").split(/[\\/]/).filter(Boolean).pop() || String(p || "");

  /** Small DOM builder: h("div", { class: "x", text: "…", onclick }, [children]). */
  function h(tag, props, kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === "text") el.textContent = v;
      else if (k === "class") el.className = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const c of kids || []) if (c) el.append(c);
    return el;
  }

  async function call(name, ...args) {
    if (!api || typeof api[name] !== "function") return { ok: false, error: "no_api" };
    try {
      return (await api[name](...args)) || { ok: false };
    } catch (e) {
      return { ok: false, error: String(e) };
    }
  }

  function toast(text) {
    const el = $("status");
    if (el) el.textContent = text || "";
  }

  /* ---------- tabs ---------- */

  function showTab(name) {
    document.querySelectorAll(".cy-tab").forEach((b) => {
      const on = b.dataset.tab === name;
      b.classList.toggle("is-active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    document.querySelectorAll(".cy-page").forEach((p) => (p.hidden = p.id !== "page-" + name));
    if (name === "journal") renderJournal();
  }

  /* ---------- status ---------- */

  const STATE_KEY = { intact: "stateIntact", missing: "stateMissing", modified: "stateModified" };
  const FOLDER_KEY = { ok: "folderOk", partial: "folderPartial", blocked: "folderBlocked", unavailable: "folderUnavailable" };

  function renderStatus() {
    const box = $("cyState");
    if (!box || !data) return;
    const st = data.status;
    const intact = st.traps.filter((x) => x.state === "intact").length;
    const whole = intact === st.traps.length && st.folders.every((f) => f.state === "ok") && st.watching !== false;
    let cls = "ok", title = t("stOk");
    if (!intact) { cls = "warn"; title = t("stNoTrap"); }
    else if (!whole) { cls = "warn"; title = t("stPartial"); }
    if (data.alertOpen) { cls = "alert"; title = t("stAlert"); }
    else if (st.paused) { cls = "paused"; title = st.paused_until ? fmt("stPausedUntil", { time: hour(st.paused_until) }) : t("stPaused"); }
    box.className = "panel cy-state cy-" + cls;
    $("cyStateTitle").textContent = title;
    $("cyStateTraps").textContent = fmt("stTraps", { n: intact, total: st.traps.length });
    $("cyStateFolders").textContent = fmt("stFolders", { n: st.folders.filter((f) => f.state === "ok" || f.state === "partial").length })
      + (st.watching === false ? " · " + t("stSlow") : "");
    $("cyStateCheck").textContent = fmt("stLastCheck", { when: when(st.last_check) });
    $("btnPause").textContent = st.paused ? t("btnResume") : t("btnPause");
    $("btnShowAlert").hidden = !data.alertOpen;

    const warn = $("cyBlocked");
    const blocked = st.folders.filter((f) => f.state === "blocked");
    warn.hidden = blocked.length === 0;
    $("cyBlockedList").textContent = blocked.map((f) => f.path).join(" · ");
  }

  /* ---------- traps ---------- */

  function renderTraps() {
    const list = $("cyFolders");
    if (!list || !data) return;
    list.replaceChildren();
    const st = data.status;
    if (!st.folders.length) list.append(h("p", { class: "cy-empty", text: t("trapsEmpty") }));
    for (const f of st.folders) {
      const traps = st.traps.filter((x) => String(x.folder).toLowerCase() === String(f.path).toLowerCase());
      const head = h("div", { class: "cy-folder-head" }, [
        h("strong", { text: f.path, title: f.path }),
        h("span", { class: "cy-badge cy-f-" + f.state, text: t(FOLDER_KEY[f.state] || "folderOk") }),
        h("button", {
          type: "button", class: "btn ghost", text: t("btnRemoveFolder"),
          onclick: async () => {
            if (!confirm(fmt("confirmRemoveFolder", { path: f.path }))) return;
            await call("canary_remove_folder", String(f.path));
            refresh();
          },
        }),
      ]);
      const rows = traps.map((x) =>
        h("li", { class: "cy-trap" }, [
          h("span", { class: "cy-trap-name", text: base(x.path), title: x.path }),
          h("span", { class: "cy-badge cy-t-" + x.state, text: t(STATE_KEY[x.state] || "stateIntact") }),
          h("button", {
            type: "button", class: "btn ghost", text: t("btnRemoveTrap"),
            onclick: async () => {
              if (!confirm(fmt("confirmRemoveTrap", { name: base(x.path) }))) return;
              await call("canary_remove_trap", x.id);
              refresh();
            },
          }),
        ])
      );
      list.append(h("section", { class: "cy-folder" }, [head, h("ul", { class: "cy-trap-list" }, rows)]));
    }
  }

  /* ---------- journal ---------- */

  const TYPE_KEY = { "canary.tripped": "evTripped", "canary.synced": "evSynced", "canary.paused_resync": "evResync" };
  const CHANGE_KEY = { modified: "chModified", renamed: "chRenamed", deleted: "chDeleted" };
  const ACTION_KEY = { block: "actBlock", pass: "actPass", none: "actNone" };
  const RESULT_KEY = { ok: "resOk", denied: "resDenied", gone: "resGone", notallowed: "resNotAllowed" };

  async function renderJournal() {
    const list = $("cyJournal");
    if (!list) return;
    const res = await call("canary_journal", 200);
    const events = (res && res.ok && res.events) || [];
    list.replaceChildren();
    if (!events.length) return list.append(h("p", { class: "cy-empty", text: t("journalEmpty") }));
    for (const ev of events) {
      const traps = (ev.traps || []).map((x) => base(x.path) + " (" + t(CHANGE_KEY[x.change && x.change.kind] || "chModified") + ")");
      let who = t("whoUnknown");
      if (ev.verdict === "explorer") who = t("whoExplorer");
      else if (ev.verdict === "synconly") who = t("whoSync");
      if (ev.suspect && ev.suspect.name) who = ev.suspect.name;
      let act = t(ACTION_KEY[ev.action] || "actNone");
      if (ev.block_result) act += " — " + t(RESULT_KEY[ev.block_result] || "resOk");
      list.append(
        h("li", { class: "cy-ev cy-ev-" + String(ev.type || "").replace("canary.", "") }, [
          h("div", { class: "cy-ev-head" }, [
            h("strong", { text: t(TYPE_KEY[ev.type] || "evTripped") }),
            h("span", { class: "cy-ev-time", text: when(ev.ts) }),
          ]),
          h("div", { class: "cy-ev-body", text: traps.join(", ") }),
          ev.type === "canary.tripped" ? h("div", { class: "cy-ev-meta", text: fmt("evMeta", { who, action: act }) }) : null,
        ])
      );
    }
  }

  /* ---------- settings ---------- */

  function renderSettings() {
    if (!data) return;
    for (const key of ["sound", "hidden", "autostart"]) {
      const box = $("set-" + key);
      if (box) box.checked = !!data.settings[key];
    }
  }

  /* ---------- wiring ---------- */

  async function refresh() {
    const res = await call("canary_status");
    if (!res || !res.ok) {
      // Never leave an old "Watching" on screen when Canary's engine does not answer.
      $("cyState").className = "panel cy-state cy-warn";
      $("cyStateTitle").textContent = t("stUnknown");
      return;
    }
    data = res;
    renderStatus();
    renderTraps();
    renderSettings();
    if ($("page-journal") && !$("page-journal").hidden) renderJournal();
  }

  function render() {
    renderStatus();
    renderTraps();
    renderSettings();
    if ($("page-journal") && !$("page-journal").hidden) renderJournal();
  }

  function wire() {
    document.querySelectorAll(".cy-tab").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
    $("btnCheckNow")?.addEventListener("click", async () => {
      await call("canary_check_now");
      toast(t("checkStarted"));
      setTimeout(refresh, 1500);
    });
    $("btnPause")?.addEventListener("click", async () => {
      await call("canary_pause", data && data.status.paused ? 0 : 60);
      refresh();
    });
    $("btnShowAlert")?.addEventListener("click", () => call("canary_show_alert"));
    $("btnCfa")?.addEventListener("click", () => call("canary_open_cfa_settings"));
    $("btnAddFolder")?.addEventListener("click", async () => {
      const pick = await call("canary_pick_folder");
      if (!pick.ok) return;
      const res = await call("canary_add_folder", pick.path);
      if (!res.ok) toast(res.error === "already" ? t("folderAlready") : t("folderAddFail"));
      refresh();
    });
    $("btnReplant")?.addEventListener("click", async () => {
      if (!confirm(t("confirmReplant"))) return;
      await call("canary_replant");
      refresh();
    });
    $("btnJournalRefresh")?.addEventListener("click", renderJournal);
    for (const key of ["sound", "hidden", "autostart"]) {
      $("set-" + key)?.addEventListener("change", async (ev) => {
        const res = await call("canary_set_setting", key, ev.target.checked);
        if (!res.ok) { toast(t("settingFail")); ev.target.checked = !ev.target.checked; }
      });
    }
  }

  global.CanaryApp = {
    init(theApi) {
      api = theApi;
      wire();
      showTab("status");
      refresh();
      if (api && typeof api.on_event === "function") api.on_event("canary-changed", refresh);
      setInterval(refresh, 30000);
    },
    render,
  };
})(typeof window !== "undefined" ? window : globalThis);
