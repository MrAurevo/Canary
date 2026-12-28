/**
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Mr-Aurevo-X
 * Author: Mr-Aurevo-X · https://github.com/Mr-Aurevo-X
 */
/* Canary alert window: who touched which traps, then Block or Pass. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const I18N = window.SUITE_I18N || { fr: {}, en: {} };
  let lang = "fr";
  let api = null;

  function t(key) {
    const pack = I18N[lang] || I18N.fr;
    return pack[key] != null ? pack[key] : I18N.fr[key] != null ? I18N.fr[key] : key;
  }
  function fmt(key, vars) {
    return String(t(key)).replace(/\{(\w+)\}/g, (m, k) => (vars && vars[k] != null ? String(vars[k]) : m));
  }
  const base = (p) => String(p || "").split(/[\\/]/).filter(Boolean).pop() || String(p || "");
  const CHANGE_KEY = { modified: "chModified", renamed: "chRenamed", deleted: "chDeleted" };
  const RESULT_KEY = { ok: "alResOk", denied: "alResDenied", gone: "alResGone", notallowed: "alResNotAllowed" };
  const ELEVATED_KEY = { ok: "alResOk", gone: "alResGone", notallowed: "alResNotAllowed", cancelled: "alElevateCancelled", failed: "alElevateFailed" };

  function applyStatic() {
    document.documentElement.lang = lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => (el.textContent = t(el.getAttribute("data-i18n"))));
  }

  function setWho(strongText, rest) {
    const who = $("alWho");
    who.replaceChildren();
    const s = document.createElement("strong");
    s.textContent = strongText;
    who.append(s);
    if (rest) who.append(document.createTextNode(" " + rest));
  }

  async function load() {
    const res = api ? await api.canary_alert_data() : null;
    const alert = res && res.ok && res.alert;
    if (!alert) return;
    const inc = alert.incident;
    const r = inc.ranking || {};
    // A new alert after a decision: back to the question screen.
    $("alActions").hidden = false;
    $("alHint").hidden = false;
    $("alResult").hidden = true;
    $("alAfter").hidden = true;
    $("btnElevate").hidden = true;
    $("btnPass").disabled = false;
    $("alTitle").textContent = inc.while_closed ? t("alTitleClosed") : t("alTitle");
    const top = r.verdict === "explorer" ? null : r.top;
    if (r.verdict === "explorer") {
      setWho(t("whoExplorer"), t("alExplorerNote"));
      $("alExe").textContent = "";
    } else if (top) {
      setWho(top.name, top.publisher ? fmt("alBy", { publisher: top.publisher }) : t("alNoPublisher"));
      $("alExe").textContent = top.exe || "";
      $("alExe").title = top.exe || "";
    } else if (r.verdict === "synconly") {
      setWho(t("whoSync"), t("alSyncNote"));
      $("alExe").textContent = "";
    } else {
      setWho(inc.while_closed ? t("alWhileClosed") : t("whoUnknown"), "");
      $("alExe").textContent = "";
    }
    $("btnBlock").disabled = !top;
    // The biggest writer is a guess: say so, and name the other programs that were writing.
    // Also when Explorer wrote the most: a big copy must not hide a smaller, real attack.
    const others = (r.others || []).map((x) => x.name);
    const guess = [];
    if (top) guess.push(t("alGuess"));
    if (others.length) guess.push(fmt("alOthers", { names: others.join(", ") }));
    $("alGuess").hidden = !guess.length;
    $("alGuess").textContent = guess.join(" ");
    const list = $("alTraps");
    list.replaceChildren();
    const hits = inc.hits || [];
    hits.slice(0, 3).forEach((hit) => {
      const li = document.createElement("li");
      li.textContent = base(hit.path) + " — " + t(CHANGE_KEY[hit.change && hit.change.kind] || "chModified");
      li.title = hit.path;
      list.append(li);
    });
    if (hits.length > 3) {
      const li = document.createElement("li");
      li.textContent = fmt("alMore", { n: hits.length - 3 });
      list.append(li);
    }
  }

  async function decide(action) {
    $("btnBlock").disabled = $("btnPass").disabled = true;
    const res = api ? await api.canary_alert_decide(action) : null;
    const result = res && res.ok ? res.result : null;
    if (action !== "block" || !result) return api.window_hide();
    $("alActions").hidden = true;
    $("alHint").hidden = true;
    $("alGuess").hidden = true;
    $("alResult").hidden = false;
    $("alResult").textContent = t(RESULT_KEY[result] || "alResOk");
    $("alAfter").hidden = false;
    $("btnElevate").hidden = result !== "denied";
  }

  $("btnBlock").addEventListener("click", () => decide("block"));
  $("btnPass").addEventListener("click", () => decide("pass"));
  $("btnClose").addEventListener("click", () => api && api.window_hide());
  $("btnElevate").addEventListener("click", async () => {
    $("btnElevate").disabled = true;
    const res = await api.canary_elevate_kill();
    const result = (res && res.ok && res.result) || "failed";
    $("btnElevate").disabled = false;
    $("alResult").textContent = t(ELEVATED_KEY[result] || "alElevateFailed");
    $("btnElevate").hidden = result !== "cancelled" && result !== "failed";
  });

  async function boot() {
    api = window.pywebview && window.pywebview.api;
    if (api && api.get_suite_language) {
      const r = await api.get_suite_language();
      lang = r && r.language === "en" ? "en" : "fr";
    }
    applyStatic();
    await load();
    if (api && api.on_event) api.on_event("alert-updated", load);
  }
  if (window.pywebview) boot();
  else window.addEventListener("pywebviewready", boot, { once: true });
})();
