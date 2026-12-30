'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');

const ui = readFileSync(join(__dirname, 'mist-ui.js'), 'utf8');

function startUi() {
  const calls = [];
  const listeners = { window: {}, document: {} };
  let now = 1000;
  let nextTimer = 1;
  const timers = new Map();
  const doc = {
    body: {},
    activeElement: null,
    querySelector: () => null,
    addEventListener(type, fn) { listeners.document[type] = fn; },
  };
  doc.activeElement = doc.body;
  const context = vm.createContext({
    window: {
      addEventListener(type, fn) { listeners.window[type] = fn; },
      __TAURI__: { core: { invoke: (name, args) => { calls.push({ name, args }); return Promise.resolve(true); } } },
    },
    document: doc,
    state: { platform: 'windows', activeTabId: 'ms', tabs: [{ id: 'ms', type: 'mist_stream' }], modalOpen: false, gateVisible: false },
    appGate: { locked: false },
    invoke: (name, args) => { calls.push({ name, args }); return Promise.resolve(true); },
    tr: (key) => key,
    notify() {},
    Date: { now: () => now },
    setTimeout: (fn) => { const id = nextTimer += 1; timers.set(id, fn); return id; },
    clearTimeout: (id) => timers.delete(id),
    localStorage: { getItem: () => null },
  });
  vm.runInContext(ui, context);
  vm.runInContext("mistState.sessions.set('ms', { state: 'connected' });", context);
  return {
    context, calls, listeners, doc,
    advance(ms) { now += ms; },
    runTimer() {
      const entries = [...timers.entries()];
      timers.clear();
      for (const [, fn] of entries) fn();
    },
    pending: () => timers.size,
  };
}

test('focus hand-back runs only after geometry is quiet and calls the active MS viewer', () => {
  const { context, calls, listeners, advance, runTimer, pending } = startUi();
  vm.runInContext('installMistViewerFocusGuards(); requestActiveMistViewerFocus();', context);
  assert.equal(pending(), 1);
  listeners.window.resize();
  advance(50);
  runTimer();
  // Recent geometry change: wait for more quiet time instead of pulling focus mid-drag.
  assert.equal(calls.length, 0);
  assert.equal(pending(), 1);
  advance(200);
  runTimer();
  // Args are created inside the vm realm, so compare by value rather than by prototype.
  assert.equal(JSON.stringify(calls), JSON.stringify([{ name: 'mist_focus_active_viewer', args: { sessionId: 'ms' } }]));
});

test('a titlebar/tab/HUD click around the focus event suppresses MS focus hand-back', () => {
  const { context, calls, listeners, runTimer } = startUi();
  vm.runInContext('installMistViewerFocusGuards();', context);
  listeners.document.pointerdown({ target: {} });
  vm.runInContext('requestActiveMistViewerFocus();', context);
  runTimer();
  assert.equal(calls.length, 0);
});

test('modal, lock, or a non-connected active MS session blocks focus hand-back', () => {
  const { context, calls, runTimer } = startUi();
  vm.runInContext('requestActiveMistViewerFocus();', context);
  runTimer();
  assert.equal(calls.length, 1);
  calls.length = 0;

  vm.runInContext("appGate.locked = true; requestActiveMistViewerFocus();", context);
  runTimer();
  assert.equal(calls.length, 0);

  vm.runInContext("appGate.locked = false; state.modalOpen = true; requestActiveMistViewerFocus();", context);
  runTimer();
  assert.equal(calls.length, 0);

  vm.runInContext("state.modalOpen = false; mistState.sessions.get('ms').state = 'connecting'; requestActiveMistViewerFocus();", context);
  runTimer();
  assert.equal(calls.length, 0);
});
