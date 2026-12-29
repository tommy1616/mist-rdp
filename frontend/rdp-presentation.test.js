'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');

const app = readFileSync(join(__dirname, 'app.js'), 'utf8')
  .replace('bootstrap().catch(error => notify(String(error),true));', '');

function startApp(invoke) {
  const calls = [];
  const document = { hidden: false, getElementById: () => null };
  let raf;
  class WebSocket {
    static OPEN = 1;
    readyState = 1;
    send(frame) { calls.push([...frame]); }
  }
  const context = vm.createContext({
    window: { addEventListener() {}, __TAURI__: { core: { invoke } } },
    localStorage: { getItem: () => null },
    document,
    tr: (key) => key,
    LOCAL_VAULT: 'local',
    TextDecoder, TextEncoder, ArrayBuffer, Uint8Array, Uint8ClampedArray, DataView,
    WebSocket,
    ImageData: class {},
    requestAnimationFrame(callback) { raf = callback; return 1; },
    cancelAnimationFrame() { raf = undefined; },
  });
  vm.runInContext(app, context);
  return { context, calls, document, paint: () => raf() };
}

test('RDP frame acknowledgement follows presentation even when the document is hidden', () => {
  const { context, calls, document, paint } = startApp();
  let frames = 0;
  context.session = {
    backCanvas: { width: 1, height: 1 },
    canvas: { width: 1, height: 1 },
    backCtx: { putImageData() {} },
    ctx: { drawImage() { frames += 1; } },
    fbW: 1, fbH: 1, presentRaf: 0,
  };
  const socket = vm.runInContext("state.sessions.set('s', session); connectStreamWs(); state.ws", context);
  const packet = (id) => Uint8Array.from([
    2, 1, 0, 115, 1, 0, 1, 0, 1, 0, id, 0, 0, 0,
    0, 0, 0, 0, 1, 0, 1, 0, 10, 20, 30, 255,
  ]).buffer;
  socket.onmessage({ data: packet(1) });
  assert.equal(frames, 0);
  assert.equal(calls.length, 0);
  paint();
  assert.equal(frames, 1);
  assert.deepEqual(calls[0], [0x13, 1, 0, 115, 1, 0, 0, 0]);

  socket.onmessage({ data: packet(2) });
  assert.equal(frames, 1);
  document.hidden = true;
  context.presentHiddenRdpFrames();
  assert.equal(frames, 2);
  assert.deepEqual(calls[1], [0x13, 1, 0, 115, 2, 0, 0, 0]);

  socket.onmessage({ data: packet(3) });
  assert.equal(frames, 3);
  assert.deepEqual(calls[2], [0x13, 1, 0, 115, 3, 0, 0, 0]);

  // Two frames may arrive before one paint; the newest acknowledgement covers both.
  document.hidden = false;
  socket.onmessage({ data: packet(4) });
  socket.onmessage({ data: packet(5) });
  paint();
  assert.equal(frames, 4);
  assert.deepEqual(calls.slice(3), [[0x13, 1, 0, 115, 5, 0, 0, 0]]);
});

test('rapid quality toggles serialize negotiation and skip a superseded reconnect', async () => {
  const requests = [];
  const { context } = startApp((name, args) => {
    assert.equal(name, 'rdp_set_quality');
    return new Promise((resolve) => requests.push({ lossless: args.lossless, resolve }));
  });
  vm.runInContext(`
    state.activeTabId = 's';
    state.sessions.set('s', { id: 's', losslessQuality: true, params: {} });
    notify = () => {};
    getVault = () => null;
    reconnectSessionInPlace = () => { throw new Error('superseded request reconnected'); };
  `, context);
  const switching = context.toggleActiveLosslessMode();
  await context.toggleActiveLosslessMode();
  assert.deepEqual(requests.map((request) => request.lossless), [false]);
  requests[0].resolve(false);
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(requests.map((request) => request.lossless), [false, true]);
  requests[1].resolve(true);
  await switching;
  assert.equal(vm.runInContext("state.sessions.get('s').losslessQuality", context), true);
});
