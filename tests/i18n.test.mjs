// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X
// French / English parity: every dictionary has the same keys in both
// languages, and every key the page or the scripts use exists in both.
// Run: node --test tests/

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const ui = (f) => readFileSync(join(root, "ui", f), "utf8");

// Returns the object literal assigned to `const <name> = { ... }` in `src`.
function literal(src, name) {
  const start = src.indexOf(`const ${name} = {`);
  assert.ok(start >= 0, `const ${name} not found`);
  let i = src.indexOf("{", start);
  const from = i;
  let depth = 0;
  let quote = null;
  for (; i < src.length; i++) {
    const c = src[i];
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") quote = c;
    else if (c === "{") depth++;
    else if (c === "}" && --depth === 0) break;
  }
  return new Function(`return (${src.slice(from, i + 1)});`)();
}

const DICTS = {
  SUITE_I18N: literal(ui("i18n.js"), "SUITE_I18N"),
  "support-crypto I18N": literal(ui("support-crypto.js"), "I18N"),
  NOTE_LABELS: literal(ui("support-crypto.js"), "NOTE_LABELS"),
};

const keys = (o) => Object.keys(o).sort();
const all = (lang) => new Set(Object.values(DICTS).flatMap((d) => Object.keys(d[lang])));

test("each dictionary has the same keys in fr and en", () => {
  for (const [name, d] of Object.entries(DICTS)) {
    assert.deepEqual(keys(d), ["en", "fr"], `${name}: languages`);
    assert.deepEqual(keys(d.en), keys(d.fr), `${name}: fr/en keys differ`);
    for (const lang of ["fr", "en"]) {
      for (const [k, v] of Object.entries(d[lang])) {
        assert.ok(typeof v === "string" && v.trim() !== "", `${name}.${lang}.${k} is empty`);
      }
    }
  }
});

for (const page of ["index.html", "alert.html"]) {
  test(`every key used in ${page} exists in both languages`, () => {
    const html = ui(page);
    const used = [...html.matchAll(/data-i18n(?:-placeholder|-title|-aria|-alt)?="([^"]+)"/g)].map((m) => m[1]);
    assert.ok(used.length > 5);
    for (const lang of ["fr", "en"]) {
      const have = all(lang);
      const missing = [...new Set(used)].filter((k) => !have.has(k));
      assert.deepEqual(missing, [], `${page} keys missing in ${lang}`);
    }
  });
}

test("every t()/fmt() key used by a script exists in its dictionary", () => {
  const files = {
    "app.js": DICTS.SUITE_I18N,
    "canary.js": DICTS.SUITE_I18N,
    "alert.js": DICTS.SUITE_I18N,
    "support-crypto.js": DICTS["support-crypto I18N"],
  };
  for (const [file, d] of Object.entries(files)) {
    const used = [...ui(file).matchAll(/\b(?:t|fmt)\(\s*"([A-Za-z0-9_]+)"/g)].map((m) => m[1]);
    for (const lang of ["fr", "en"]) {
      const missing = [...new Set(used)].filter((k) => !(k in d[lang]));
      assert.deepEqual(missing, [], `${file}: keys missing in ${lang}`);
    }
  }
});

test("legal documents exist in both languages", () => {
  for (const doc of ["terms", "privacy", "mentions", "notices"]) {
    for (const lang of ["fr", "en"]) {
      assert.ok(existsSync(join(root, "ui", "legal", `${doc}.${lang}.md`)), `${doc}.${lang}.md`);
    }
  }
});

test("keys reached through *_KEY maps exist in both languages", () => {
  for (const file of ["canary.js", "alert.js"]) {
    const used = [...ui(file).matchAll(/const \w+_KEY = \{([^}]*)\}/g)].flatMap((m) =>
      [...m[1].matchAll(/:\s*"([A-Za-z0-9_]+)"/g)].map((x) => x[1])
    );
    assert.ok(used.length > 5, file);
    for (const lang of ["fr", "en"]) {
      const missing = [...new Set(used)].filter((k) => !(k in DICTS.SUITE_I18N[lang]));
      assert.deepEqual(missing, [], `${file}: map keys missing in ${lang}`);
    }
  }
});
