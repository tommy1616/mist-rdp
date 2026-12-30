'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');

const app = readFileSync(join(__dirname, 'app.js'), 'utf8')
  .replace('bootstrap().catch(error => notify(String(error),true));', '');

function makeClassList(initial = []) {
  const set = new Set(initial);
  return {
    contains: (name) => set.has(name),
    add: (name) => set.add(name),
    remove: (name) => set.delete(name),
    toggle: (name, on) => (on ? set.add(name) : set.delete(name)),
  };
}

function makeCanvas(doc, initialClasses = ['rdp-canvas']) {
  const listeners = new Map();
  return {
    classList: makeClassList(initialClasses),
    tabIndex: 0,
    width: 0,
    height: 0,
    focused: 0,
    blurred: 0,
    addEventListener(type, fn) {
      const list = listeners.get(type) || [];
      list.push(fn);
      listeners.set(type, list);
    },
    dispatch(type, event = {}) {
      for (const fn of listeners.get(type) || []) {
        fn({ preventDefault() {}, isComposing: false, ...event });
      }
    },
    focus() {
      this.focused += 1;
      doc.activeElement = this;
      this.dispatch('focus');
    },
    blur() {
      this.blurred += 1;
      if (doc.activeElement === this) doc.activeElement = doc.body;
      this.dispatch('blur');
    },
  };
}

function startApp() {
  const calls = [];
  const doc = {
    hidden: false,
    body: {},
    activeElement: null,
    blocking: false,
    getElementById: () => null,
    querySelector: (selector) => (
      selector === 'dialog[open], .modal-backdrop.open' && doc.blocking ? {} : null
    ),
  };
  doc.activeElement = doc.body;
  class WebSocket {
    static OPEN = 1;
  }
  const context = vm.createContext({
    window: { addEventListener() {}, __TAURI__: { core: { invoke: (name, args) => calls.push({ name, args }) } } },
    localStorage: { getItem: () => null },
    document: doc,
    tr: (key) => key,
    LOCAL_VAULT: 'local',
    TextDecoder, TextEncoder, ArrayBuffer, Uint8Array, Uint8ClampedArray, DataView,
    WebSocket,
    ImageData: class {},
    requestAnimationFrame: () => 1,
    cancelAnimationFrame() {},
    appGate: { locked: false },
  });
  vm.runInContext(app, context);
  const sent = [];
  context.testWs = { readyState: WebSocket.OPEN, send: (frame) => sent.push(frame) };
  vm.runInContext("state.ws = testWs; state.platform = 'windows';", context);
  return { context, calls, doc, canvas: (classes) => makeCanvas(doc, classes), sent };
}

function setupTwoTabs({ context, canvas }) {
  const a = canvas(['rdp-canvas']);
  const b = canvas(['rdp-canvas', 'active']);
  context.canvasA = a;
  context.canvasB = b;
  vm.runInContext(`
    state.tabs = [{ id: 'a', type: 'rdp' }, { id: 'b', type: 'rdp' }];
    state.sessions.set('a', { id: 'a', canvas: canvasA });
    state.sessions.set('b', { id: 'b', canvas: canvasB });
    state.activeTabId = 'b';
    bindCanvasInput(canvasA, 'a');
    bindCanvasInput(canvasB, 'b');
  `, context);
  return { a, b };
}

test('an old RDP canvas cannot report focus or accept keys after another tab is selected', () => {
  const { context, calls, doc, canvas, sent } = startApp();
  const { a, b } = setupTwoTabs({ context, canvas });
  // Simulate WebView restoring DOM focus to the hidden old canvas after window restore.
  doc.activeElement = a;
  a.dispatch('focus');
  assert.equal(doc.activeElement, doc.body);
  assert.equal(a.blurred, 1);
  assert.equal(calls.some((call) => call.name === 'set_canvas_focused' && call.args.focused === true), false);

  a.dispatch('keydown', { code: 'KeyA', key: 'a' });
  a.dispatch('keyup', { code: 'KeyA', key: 'a' });
  a.dispatch('compositionend', { data: 'a' });
  assert.equal(sent.length, 0);
  assert.equal(calls.some((call) => call.name === 'rdp_key' || call.name === 'rdp_unicode'), false);

  // The selected canvas still works normally.
  b.focus();
  assert.equal(doc.activeElement, b);
  assert.equal(calls.some((call) => call.name === 'set_canvas_focused' && call.args.focused === true), true);
  b.dispatch('keydown', { code: 'KeyA', key: 'a' });
  assert.equal(sent.length, 1);
});

test('delayed focus helper re-checks the active tab and blocking overlays', () => {
  const { context, doc, canvas } = startApp();
  const { a } = setupTwoTabs({ context, canvas });
  vm.runInContext("state.activeTabId = 'a'; canvasA.classList.add('active'); canvasB.classList.remove('active');", context);
  assert.equal(vm.runInContext("focusRdpCanvas(state.sessions.get('a'))", context), true);
  assert.equal(doc.activeElement, a);

  vm.runInContext("state.activeTabId = 'b'; canvasA.classList.remove('active');", context);
  const focusedBefore = a.focused;
  assert.equal(vm.runInContext("focusRdpCanvas(state.sessions.get('a'))", context), false);
  assert.equal(a.focused, focusedBefore);

  vm.runInContext("state.activeTabId = 'a'; canvasA.classList.add('active');", context);
  doc.blocking = true;
  assert.equal(vm.runInContext("focusRdpCanvas(state.sessions.get('a'))", context), false);
  doc.blocking = false;
  assert.equal(vm.runInContext("focusRdpCanvas(state.sessions.get('a'))", context), true);
});

test('blurInactiveRdpCanvases releases stale DOM focus without touching the active tab', () => {
  const { context, doc, canvas } = startApp();
  const { a, b } = setupTwoTabs({ context, canvas });
  doc.activeElement = a;
  const blurredBefore = b.blurred;
  assert.equal(vm.runInContext('blurInactiveRdpCanvases()', context), true);
  assert.equal(a.blurred, 1);
  assert.equal(doc.activeElement, doc.body);
  assert.equal(b.blurred, blurredBefore);
});
