// Run with: node --test frontend/quick-protocol.test.js
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const qp = require('./quick-protocol.js');

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

test('plain IPv4/IPv6 with optional port requests auto-detection', () => {
  assert.deepEqual(qp.parseQuickAddress('192.0.2.20'), {
    protocol: 'rdp', address: '192.0.2.20', port: null, detect: true,
  });
  assert.deepEqual(qp.parseQuickAddress(' 198.51.100.5:3390 '), {
    protocol: 'rdp', address: '198.51.100.5', port: 3390, detect: true,
  });
  assert.deepEqual(qp.parseQuickAddress('::1'), {
    protocol: 'rdp', address: '::1', port: null, detect: true,
  });
  assert.deepEqual(qp.parseQuickAddress('[::1]'), {
    protocol: 'rdp', address: '::1', port: null, detect: true,
  });
  assert.deepEqual(qp.parseQuickAddress('[2001:db8::5]:13389'), {
    protocol: 'rdp', address: '2001:db8::5', port: 13389, detect: true,
  });
});

test('scheme prefixes, device IDs and host names never request detection', () => {
  const cases = [
    ['rdp://192.0.2.20', { protocol: 'rdp', address: '192.0.2.20', port: null }],
    ['rdp://[::1]:3390', { protocol: 'rdp', address: '::1', port: 3390 }],
    ['ms://192.0.2.20', { protocol: 'mist_stream', address: '192.0.2.20' }],
    ['ms://[::1]:7700', { protocol: 'mist_stream', address: '[::1]:7700' }],
    ['mist://198.51.100.5:8000', { protocol: 'mist_stream', address: '198.51.100.5:8000' }],
    ['123456', { protocol: 'mist_stream', address: '123456' }],
    ['1234 5678', { protocol: 'mist_stream', address: '12345678' }],
    ['desktop.home.lan', { protocol: 'rdp', address: 'desktop.home.lan', port: null }],
    ['desktop.home.lan:13389', { protocol: 'rdp', address: 'desktop.home.lan', port: 13389 }],
  ];
  for (const [input, expected] of cases) {
    const parsed = qp.parseQuickAddress(input);
    assert.deepEqual(parsed, expected, input);
    assert.equal(qp.detectionTargets(parsed, 3389), null, input);
  }
});

test('invalid inputs stay invalid', () => {
  for (const input of ['', '   ', '999.1.1.1', '1.2.3.4:0', '198.51.100.5:65536', '1.2.3.4:abc',
    '[::1', 'rdp://', 'ms://host.lan', 'bad host name', '1.2.3', 'rdp://1234.5.6.7']) {
    assert.equal(qp.parseQuickAddress(input), null, input);
  }
});

test('detection ports follow explicit port or per-protocol defaults', () => {
  const ip = qp.parseQuickAddress('192.0.2.20');
  assert.deepEqual(qp.detectionTargets(ip, 13389), { host: '192.0.2.20', rdpPort: 13389, mistPort: 7700 });
  assert.deepEqual(qp.detectionTargets(ip, undefined), { host: '192.0.2.20', rdpPort: 3389, mistPort: 7700 });
  const custom = qp.parseQuickAddress('192.0.2.20:4000');
  assert.deepEqual(qp.detectionTargets(custom, 13389), { host: '192.0.2.20', rdpPort: 4000, mistPort: 4000 });
  const v6 = qp.parseQuickAddress('[::1]:4000');
  assert.deepEqual(qp.detectionTargets(v6, 13389), { host: '::1', rdpPort: 4000, mistPort: 4000 });
});

test('detection results map to connect or chooser', () => {
  assert.deepEqual(qp.classifyDetection({ rdp: true, mist_stream: false }), { action: 'connect', protocol: 'rdp' });
  assert.deepEqual(qp.classifyDetection({ rdp: false, mist_stream: true }), { action: 'connect', protocol: 'mist_stream' });
  assert.deepEqual(qp.classifyDetection({ rdp: true, mist_stream: true }), { action: 'choose', both: true, none: false });
  assert.deepEqual(qp.classifyDetection({ rdp: false, mist_stream: false }), { action: 'choose', both: false, none: true });
  assert.deepEqual(qp.classifyDetection(null), { action: 'choose', both: false, none: true });
});

test('MistStream address carries an explicit port (IPv4 and IPv6)', () => {
  const v4 = qp.parseQuickAddress('198.51.100.5:4000');
  assert.equal(qp.addressForProtocol(v4, 'mist_stream'), '198.51.100.5:4000');
  assert.equal(qp.addressForProtocol(v4, 'rdp'), '198.51.100.5');
  const v6 = qp.parseQuickAddress('[::1]:4000');
  assert.equal(qp.addressForProtocol(v6, 'mist_stream'), '[::1]:4000');
  const plain = qp.parseQuickAddress('198.51.100.5');
  assert.equal(qp.addressForProtocol(plain, 'mist_stream'), '198.51.100.5');
});

test('only the newest detection result is delivered; stale results are discarded', async () => {
  const pending = [];
  const invoke = (cmd, args) => {
    const d = deferred();
    pending.push({ cmd, args, d });
    return d.promise;
  };
  const events = [];
  const detector = qp.createQuickDetector({
    invoke,
    onResolved: (request, outcome) => events.push({ request, outcome }),
  });
  const a = qp.detectionTargets(qp.parseQuickAddress('192.0.2.1'), 3389);
  const b = qp.detectionTargets(qp.parseQuickAddress('192.0.2.2'), 3389);
  const runA = detector.run(a);
  assert.equal(detector.isBusy(), true);
  const runB = detector.run(b);
  assert.equal(pending.length, 2);
  assert.deepEqual(pending[0], { cmd: 'detect_remote_protocols', args: { host: '192.0.2.1', rdpPort: 3389, mistPort: 7700 }, d: pending[0].d });
  assert.deepEqual(pending[1].args, { host: '192.0.2.2', rdpPort: 3389, mistPort: 7700 });

  // First (old) probe resolves late: must not connect or open a dialog.
  pending[0].d.resolve({ rdp: true, mist_stream: false });
  assert.equal(await runA, null);
  assert.equal(events.length, 0);
  assert.equal(detector.isBusy(), true);

  pending[1].d.resolve({ rdp: false, mist_stream: true });
  assert.deepEqual(await runB, { action: 'connect', protocol: 'mist_stream' });
  assert.equal(events.length, 1);
  assert.equal(events[0].request, b);
  assert.equal(detector.isBusy(), false);
});

test('newer result arriving first also suppresses the older one', async () => {
  const pending = [];
  const detector = qp.createQuickDetector({
    invoke: (cmd, args) => {
      const d = deferred();
      pending.push(d);
      return d.promise;
    },
    onResolved: (request, outcome) => events.push({ request, outcome }),
  });
  const events = [];
  const a = { host: '192.0.2.1', rdpPort: 3389, mistPort: 7700 };
  const b = { host: '192.0.2.2', rdpPort: 3389, mistPort: 7700 };
  const runA = detector.run(a);
  const runB = detector.run(b);
  pending[1].resolve({ rdp: true, mist_stream: true });
  assert.deepEqual(await runB, { action: 'choose', both: true, none: false });
  pending[0].resolve({ rdp: true, mist_stream: false });
  assert.equal(await runA, null);
  assert.equal(events.length, 1);
  assert.equal(events[0].request, b);
});

test('repeated Enter / duplicate submit launches at most once', async () => {
  const resolvers = [];
  const launches = [];
  const detector = qp.createQuickDetector({
    invoke: () => new Promise((res) => { resolvers.push(res); }),
    onResolved: () => launches.push(Date.now()),
  });
  const req = { host: '192.0.2.9', rdpPort: 3389, mistPort: 7700 };
  const first = detector.run(req);
  const second = detector.run(req);
  const third = detector.run(req);
  assert.equal(resolvers.length, 3);
  for (const resolveInvoke of resolvers) resolveInvoke({ rdp: true, mist_stream: false });
  const results = await Promise.all([first, second, third]);
  assert.deepEqual(results, [null, null, { action: 'connect', protocol: 'rdp' }]);
  assert.equal(launches.length, 1);
});

test('cancel invalidates an in-flight detection and returns to idle', async () => {
  let resolveInvoke;
  let idle = 0;
  const events = [];
  const detector = qp.createQuickDetector({
    invoke: () => new Promise((res) => { resolveInvoke = res; }),
    onResolved: (request, outcome) => events.push({ request, outcome }),
    onIdle: () => { idle += 1; },
  });
  const pending = detector.run({ host: '192.0.2.3', rdpPort: 3389, mistPort: 7700 });
  assert.equal(detector.isBusy(), true);
  assert.equal(detector.cancel(), true);
  assert.equal(detector.isBusy(), false);
  assert.equal(idle, 1);
  resolveInvoke({ rdp: false, mist_stream: true });
  assert.equal(await pending, null);
  assert.equal(events.length, 0);
  assert.equal(detector.cancel(), false);
  assert.equal(idle, 1);
});

test('backend errors fall back to the manual chooser', async () => {
  const events = [];
  const detector = qp.createQuickDetector({
    invoke: async () => { throw new Error('ipc failed'); },
    onResolved: (request, outcome) => events.push(outcome),
  });
  const outcome = await detector.run({ host: '192.0.2.4', rdpPort: 3389, mistPort: 7700 });
  assert.deepEqual(outcome, { action: 'choose', both: false, none: true });
  assert.equal(events.length, 1);
});
