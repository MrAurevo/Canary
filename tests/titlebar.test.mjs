// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X
// Title bar: app name then its version, no MX logo, no publisher name.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const ui = (f) => readFileSync(new URL(`../ui/${f}`, import.meta.url), "utf8");

test("title bar shows the name and a version slot", () => {
  const bar = ui("index.html").match(/<header class="pcd-nav" id="hubTitlebar">[\s\S]*?<\/header>/)[0];
  assert.match(bar, /<strong class="hub-tool-name">Canary<\/strong>\s*<span class="hub-tool-version" id="hubVersion"><\/span>/);
  assert.doesNotMatch(bar, /Mr-Aurevo-X|\bMX\b/);
  assert.match(ui("hub-chrome.js"), /api\.get_version\(\)/);
});
