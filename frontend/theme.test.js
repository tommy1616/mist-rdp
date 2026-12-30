'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const theme = require('./theme.js');

function createFakeEnv({ initialStored = null, systemDark = false } = {}) {
  const store = new Map();
  if (initialStored !== null) store.set(theme.STORAGE_KEY, initialStored);

  const storage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => { store.set(k, String(v)); },
    removeItem: (k) => { store.delete(k); },
  };

  let darkMatches = systemDark;
  const mediaListeners = new Set();
  const mql = {
    get matches() { return darkMatches; },
    addEventListener(type, fn) {
      if (type === 'change') mediaListeners.add(fn);
    },
    removeEventListener(type, fn) {
      if (type === 'change') mediaListeners.delete(fn);
    },
  };

  const selectListeners = new Set();
  const select = {
    value: 'system',
    addEventListener(type, fn) {
      if (type === 'change') selectListeners.add(fn);
    },
    removeEventListener(type, fn) {
      if (type === 'change') selectListeners.delete(fn);
    },
  };

  const brandImg = {
    _src: theme.ICON_LIGHT,
    getAttribute(name) { return name === 'src' ? this._src : null; },
    setAttribute(name, val) { if (name === 'src') this._src = val; },
  };

  const document = {
    documentElement: { dataset: {}, style: {} },
    getElementById(id) { return id === 'themeSelect' ? select : null; },
    querySelectorAll(sel) { return sel === '.brand-icon-img' ? [brandImg] : []; },
  };

  const calls = [];
  const invoke = (cmd, payload) => {
    calls.push({ cmd, payload });
    return Promise.resolve();
  };

  const controller = theme.createThemeController({
    storage,
    matchMedia: (query) => {
      assert.equal(query, theme.MEDIA_QUERY);
      return mql;
    },
    document,
    invoke,
  });

  return {
    store,
    select,
    brandImg,
    document,
    calls,
    controller,
    setSystemDark(nextDark) {
      darkMatches = nextDark;
      for (const fn of mediaListeners) fn({ matches: nextDark });
    },
    pickSelect(nextValue) {
      select.value = nextValue;
      for (const fn of selectListeners) fn({ target: select });
    },
  };
}

test('preference normalization and theme resolution handle system, light, dark, and invalid inputs', () => {
  assert.equal(theme.normalizePreference(null), 'system');
  assert.equal(theme.normalizePreference(''), 'system');
  assert.equal(theme.normalizePreference('neon'), 'system');
  assert.equal(theme.normalizePreference(' DARK '), 'dark');
  assert.equal(theme.normalizePreference('light'), 'light');

  assert.equal(theme.resolveTheme('system', false), 'light');
  assert.equal(theme.resolveTheme('system', true), 'dark');
  assert.equal(theme.resolveTheme('light', true), 'light');
  assert.equal(theme.resolveTheme('dark', false), 'dark');
  assert.equal(theme.resolveTheme('unknown', true), 'dark');

  assert.equal(theme.brandIconForTheme('light'), 'brand-icon-light.svg');
  assert.equal(theme.brandIconForTheme('dark'), 'brand-icon-dark.svg');
});

test('early anti-flash apply sets data-theme without native IPC, then bindDom syncs icon and backend', () => {
  const env = createFakeEnv({ initialStored: 'dark', systemDark: false });

  const early = env.controller.apply({ syncNative: false });
  assert.equal(early.theme, 'dark');
  assert.equal(env.document.documentElement.dataset.theme, 'dark');
  assert.equal(env.document.documentElement.style.colorScheme, 'dark');
  assert.equal(env.calls.length, 0);

  env.controller.bindDom();
  assert.equal(env.select.value, 'dark');
  assert.equal(env.brandImg._src, 'brand-icon-dark.svg');
  assert.deepEqual(env.calls, [{ cmd: 'set_app_theme', payload: { theme: 'dark' } }]);
});

test('switching theme via select persists to localStorage, swaps F3/F1 icons, and notifies backend', () => {
  const env = createFakeEnv({ initialStored: null, systemDark: false });
  env.controller.bindDom();

  assert.equal(env.document.documentElement.dataset.theme, 'light');
  assert.equal(env.brandImg._src, 'brand-icon-light.svg');
  assert.equal(env.select.value, 'system');
  assert.deepEqual(env.calls, [{ cmd: 'set_app_theme', payload: { theme: 'light' } }]);

  env.pickSelect('dark');
  assert.equal(env.store.get(theme.STORAGE_KEY), 'dark');
  assert.equal(env.document.documentElement.dataset.theme, 'dark');
  assert.equal(env.brandImg._src, 'brand-icon-dark.svg');
  assert.deepEqual(env.calls.at(-1), { cmd: 'set_app_theme', payload: { theme: 'dark' } });

  env.pickSelect('light');
  assert.equal(env.store.get(theme.STORAGE_KEY), 'light');
  assert.equal(env.document.documentElement.dataset.theme, 'light');
  assert.equal(env.brandImg._src, 'brand-icon-light.svg');
  assert.deepEqual(env.calls.at(-1), { cmd: 'set_app_theme', payload: { theme: 'light' } });
});

test('system theme change updates live only when preference is system', () => {
  const env = createFakeEnv({ initialStored: 'system', systemDark: false });
  env.controller.bindDom();

  assert.equal(env.document.documentElement.dataset.theme, 'light');
  assert.equal(env.brandImg._src, 'brand-icon-light.svg');

  env.setSystemDark(true);
  assert.equal(env.document.documentElement.dataset.theme, 'dark');
  assert.equal(env.brandImg._src, 'brand-icon-dark.svg');
  assert.deepEqual(env.calls.at(-1), { cmd: 'set_app_theme', payload: { theme: 'dark' } });

  // Pin to light: system changes must not override user selection.
  env.controller.setPreference('light');
  assert.equal(env.document.documentElement.dataset.theme, 'light');
  assert.equal(env.brandImg._src, 'brand-icon-light.svg');
  const countBefore = env.calls.length;

  env.setSystemDark(false);
  env.setSystemDark(true);
  assert.equal(env.document.documentElement.dataset.theme, 'light');
  assert.equal(env.brandImg._src, 'brand-icon-light.svg');
  assert.equal(env.calls.length, countBefore);

  // Switch back to system: immediately follows current dark system state.
  env.controller.setPreference('system');
  assert.equal(env.document.documentElement.dataset.theme, 'dark');
  assert.equal(env.brandImg._src, 'brand-icon-dark.svg');
  assert.deepEqual(env.calls.at(-1), { cmd: 'set_app_theme', payload: { theme: 'dark' } });

  env.controller.dispose();
});

test('index.html loads theme.js synchronously in head for CSP-safe anti-flash startup', () => {
  const html = readFileSync(join(__dirname, 'index.html'), 'utf8');
  const head = html.slice(html.indexOf('<head>'), html.indexOf('</head>'));
  assert.match(head, /<link rel="stylesheet" href="style\.css">[\s\S]*<script src="theme\.js"><\/script>/);
  assert.doesNotMatch(head, /<script(?![^>]*\bsrc=)[^>]*>/);
  assert.match(html, /<select id="themeSelect">[\s\S]*value="system"[\s\S]*value="light"[\s\S]*value="dark"[\s\S]*<\/select>/);
});
