/**
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Mr-Aurevo-X
 * Author: Mr-Aurevo-X · https://github.com/Mr-Aurevo-X
 */
/* Canary UI: language (FR | EN), About (version, update toggle, repo, local paths, legal),
   optional GitHub Latest check. Talks to `window.pywebview.api` (pywebview host, or
   tauri-bridge.js for Tauri builds). App logic goes in its own section below. */
(() => {
  "use strict";

  const SUITE_I18N = window.SUITE_I18N || { fr: {}, en: {} };
  const $ = (id) => document.getElementById(id);
  let suiteLang = "fr";
  let pendingRemoteVersion = null;

  function t(key) {
    const pack = SUITE_I18N[suiteLang] || SUITE_I18N.fr;
    if (pack[key] != null) return pack[key];
    return SUITE_I18N.fr[key] != null ? SUITE_I18N.fr[key] : key;
  }

  /** Resolves once window.pywebview.api exists (pywebview injects it after load). */
  function apiReady(timeoutMs = 4000) {
    return new Promise((resolve) => {
      const now = () => window.pywebview && window.pywebview.api;
      if (now()) return resolve(now());
      const done = () => resolve(now() || null);
      window.addEventListener("pywebviewready", done, { once: true });
      setTimeout(done, timeoutMs);
    });
  }

  function setStatus(text) {
    const el = $("status");
    if (el) el.textContent = text || "";
  }

  async function copyToClipboard(text, input) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {}
    try {
      const api = await apiReady(500);
      if (api && api.copy_text) {
        const r = await api.copy_text(text);
        if (r && r.ok) return true;
      }
    } catch (_) {}
    if (input) {
      input.focus();
      input.select();
      try { return document.execCommand("copy"); } catch (_) {}
    }
    return false;
  }

  function flash(el, text) {
    if (!el) return;
    el.hidden = false;
    el.textContent = text;
    setTimeout(() => { el.hidden = true; }, 1600);
  }

  /* ---------- language ---------- */

  function applyStrings() {
    const suite = window.MrAurevoXSuite;
    if (suite && typeof suite.applyI18n === "function") suite.applyI18n(suiteLang, SUITE_I18N);
    document.documentElement.lang = suiteLang;
    const ready = String(($("status") && $("status").textContent) || "").trim();
    if (!ready || ready === SUITE_I18N.fr.ready || ready === SUITE_I18N.en.ready) setStatus(t("ready"));
  }

  function syncLangSwitch(lang) {
    const root = $("langSwitch");
    if (!root) return;
    root.querySelectorAll(".hub-lang-seg").forEach((btn) => {
      const on = btn.getAttribute("data-lang") === lang;
      btn.classList.toggle("is-active", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }

  async function setAppLanguage(lang) {
    suiteLang = lang === "en" ? "en" : "fr";
    const api = await apiReady(500);
    try {
      if (api && api.set_suite_language) await api.set_suite_language(suiteLang);
    } catch (_) {}
    syncLangSwitch(suiteLang);
    const legalBody = $("aboutLegalBody");
    if (legalBody) { legalBody.hidden = true; legalBody.textContent = ""; }
    applyStrings();
    if (window.CanaryApp) window.CanaryApp.render();
    await refreshAbout(api);
  }

  /* ---------- About ---------- */

  async function refreshAboutVersion(api) {
    const el = $("aboutVersion");
    if (!el) return;
    let ver = "?";
    try {
      if (api && api.get_version) {
        const r = await api.get_version();
        if (r && r.version) ver = r.version;
      }
    } catch (_) {}
    el.textContent = t("aboutVersion").replace("{ver}", ver);
  }

  async function refreshUpdateToggle(api) {
    const chk = $("chkGithubUpdates");
    if (!chk) return;
    let enabled = true;
    try {
      if (api && api.get_update_prefs) {
        const prefs = await api.get_update_prefs();
        if (prefs && prefs.ok) enabled = prefs.checkGithubUpdates !== false;
        if (prefs && prefs.repoUrl && $("aboutRepoUrl")) $("aboutRepoUrl").value = prefs.repoUrl;
      }
    } catch (_) {}
    chk.checked = enabled;
    const hint = $("aboutUpdateHint");
    if (hint) hint.textContent = enabled ? t("aboutHintOn") : t("aboutHintOff");
  }

  async function refreshAboutLocalPaths(api) {
    const list = $("aboutPathsList");
    if (!list) return;
    list.replaceChildren();
    let paths = [];
    try {
      if (api && api.get_about_local_paths) {
        const r = await api.get_about_local_paths();
        if (r && Array.isArray(r.paths)) paths = r.paths;
      }
    } catch (_) {}
    const en = suiteLang === "en";
    for (const entry of paths) {
      if (!entry || !entry.path) continue;
      const item = document.createElement("div");
      item.className = "about-path-item";
      const label = document.createElement("div");
      label.className = "about-path-label";
      label.textContent = (en && entry.labelEn) ? entry.labelEn : (entry.label || entry.id || "");
      const hint = document.createElement("div");
      hint.className = "about-path-hint";
      hint.textContent = (en && entry.hintEn) ? entry.hintEn : (entry.hint || "");
      const row = document.createElement("div");
      row.className = "about-repo-row";
      const input = document.createElement("input");
      input.type = "text";
      input.className = "about-repo-input";
      input.readOnly = true;
      input.spellcheck = false;
      input.value = entry.path;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn accent";
      btn.textContent = t("btnCopyPath");
      btn.addEventListener("click", async (ev) => {
        ev.preventDefault();
        if (await copyToClipboard(entry.path, input)) flash($("aboutPathCopyHint"), t("aboutPathCopied"));
      });
      row.append(input, btn);
      item.append(label);
      if (hint.textContent) item.append(hint);
      item.append(row);
      list.append(item);
    }
  }

  async function refreshAbout(api) {
    await refreshAboutVersion(api);
    await refreshUpdateToggle(api);
    await refreshAboutLocalPaths(api);
  }

  function wireAbout() {
    const chk = $("chkGithubUpdates");
    chk?.addEventListener("change", async () => {
      const api = await apiReady(500);
      const enabled = !!chk.checked;
      try {
        if (api && api.set_check_updates) await api.set_check_updates(enabled);
      } catch (_) {}
      const hint = $("aboutUpdateHint");
      if (hint) hint.textContent = enabled ? t("aboutHintOn") : t("aboutHintOff");
    });
    $("btnCopyRepo")?.addEventListener("click", async (ev) => {
      ev.preventDefault();
      const input = $("aboutRepoUrl");
      const url = ((input && input.value) || "").trim();
      if (url && (await copyToClipboard(url, input))) flash($("aboutCopyHint"), t("aboutCopied"));
    });
    document.querySelectorAll("[data-legal]").forEach((btn) => {
      btn.addEventListener("click", async (ev) => {
        ev.preventDefault();
        const body = $("aboutLegalBody");
        const kind = btn.getAttribute("data-legal");
        if (!kind || !body) return;
        const file = `${kind}.${suiteLang === "en" ? "en" : "fr"}.md`;
        try {
          const res = await fetch(`legal/${file}`, { cache: "no-store" });
          body.textContent = res.ok ? await res.text() : t("legalLoadFail").replace("{file}", file);
        } catch (_) {
          body.textContent = t("legalLoadFail").replace("{file}", file);
        }
        body.hidden = false;
      });
    });
    $("btnAbout")?.addEventListener("click", async () => {
      await refreshAbout(await apiReady(500));
      const d = $("aboutDialog");
      if (d && d.showModal) d.showModal();
    });
  }

  /* ---------- optional update check (GitHub Latest, read-only) ---------- */

  async function runUpdateCheck(api) {
    if (!api || !api.check_for_update) return;
    try {
      const info = await api.check_for_update();
      if (!info || !info.ok || !info.updateAvailable) return;
      pendingRemoteVersion = info.remote || null;
      window.__pendingReleaseUrl = info.htmlUrl || "";
      $("updateDetail").textContent = t("updateDetail")
        .replace("{local}", info.local || "?")
        .replace("{remote}", info.remote || "?");
      $("updateBanner").hidden = false;
    } catch (_) {}
  }

  function wireUpdateBanner() {
    $("btnOpenRelease")?.addEventListener("click", async () => {
      const api = await apiReady(500);
      try {
        if (api && api.open_release_page) await api.open_release_page(window.__pendingReleaseUrl || "");
      } catch (_) {}
    });
    $("btnUpdateLater")?.addEventListener("click", async () => {
      $("updateBanner").hidden = true;
      const api = await apiReady(500);
      try {
        if (api && api.dismiss_update) await api.dismiss_update(pendingRemoteVersion || "");
      } catch (_) {}
    });
  }

  /* ---------- app logic (Canary) ---------- */

  function initApp(api) {
    if (window.CanaryApp) window.CanaryApp.init(api);
  }

  /* ---------- boot ---------- */

  $("langSwitch")?.addEventListener("click", (ev) => {
    const seg = ev.target.closest(".hub-lang-seg");
    if (seg) setAppLanguage(seg.getAttribute("data-lang"));
  });
  wireAbout();
  wireUpdateBanner();

  (async () => {
    const api = await apiReady();
    const suite = window.MrAurevoXSuite;
    if (suite && typeof suite.loadSuiteSettings === "function") {
      const s = await suite.loadSuiteSettings(api);
      suiteLang = s.language === "en" ? "en" : "fr";
      suite.applyAccent(s.accent);
    }
    syncLangSwitch(suiteLang);
    applyStrings();
    setStatus(t("ready"));
    initApp(api);
    setTimeout(() => runUpdateCheck(api), 900);
  })();
})();
