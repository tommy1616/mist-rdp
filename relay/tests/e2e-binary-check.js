// Cross-platform end-to-end verification script for a compiled mist-relay binary.
// Usage: node tests/e2e-binary-check.js <path-to-mist-relay-binary>
const { spawn } = require('child_process');
const crypto = require('crypto');
const dgram = require('dgram');
const fs = require('fs');
const path = require('path');
const os = require('os');
const assert = require('assert');
const http = require('http');

const binPath = path.resolve(process.argv[2] || 'target/release/mist-relay');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mist-relay-e2e-'));
const tmpOwners = path.join(tmpDir, 'owners.json');
const port = 17721;
const webPort = 17722;

const proc = spawn(
  binPath,
  ['--headless', '--port', String(port), '--web-port', String(webPort), '--data-dir', tmpDir, '--owners', tmpOwners],
  { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true }
);

function httpReq(method, urlPath, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: webPort, method, path: urlPath, headers }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function mkSock() {
  return new Promise((resolve) => {
    const s = dgram.createSocket('udp4');
    const q = [];
    const waiters = [];
    s.on('message', (m) => {
      if (waiters.length) waiters.shift()(m);
      else q.push(m);
    });
    s.recv = (ms = 2000) =>
      new Promise((res, rej) => {
        if (q.length) return res(q.shift());
        const t = setTimeout(() => rej(new Error('timeout')), ms);
        waiters.push((m) => {
          clearTimeout(t);
          res(m);
        });
      });
    s.expectNoMsg = (ms = 150) =>
      new Promise((res, rej) => {
        if (q.length) return rej(new Error('unexpected: ' + q.shift().toString('hex')));
        const onMsg = (m) => {
          clearTimeout(t);
          rej(new Error('unexpected: ' + m.toString('hex')));
        };
        const t = setTimeout(() => {
          const idx = waiters.indexOf(onMsg);
          if (idx >= 0) waiters.splice(idx, 1);
          res();
        }, ms);
        waiters.push(onMsg);
      });
    s.bind(0, '127.0.0.1', () => resolve(s));
  });
}

function hbMac(sec, id6, nonce) {
  return crypto.createHmac('sha256', sec).update('mist-hb:' + id6).update(nonce).digest().subarray(0, 16);
}

(async () => {
  let healthy = false;
  for (let i = 0; i < 40; i++) {
    try {
      const h = await httpReq('GET', '/api/health');
      if (h.status === 200 && h.body.includes('MistRelay')) {
        healthy = true;
        break;
      }
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 100));
  }
  assert(healthy, 'MistRelay health endpoint did not become ready');

  // 1. Web UI & Favicon & Security headers
  const page = await httpReq('GET', '/');
  assert.strictEqual(page.status, 200);
  assert(page.body.includes('MistRelay') && page.body.includes('三步驟快速部署'));
  assert.strictEqual(page.headers['x-content-type-options'], 'nosniff');
  assert.strictEqual(page.headers['x-frame-options'], 'DENY');
  const fav = await httpReq('GET', '/favicon.png');
  assert.strictEqual(fav.status, 200);

  // 2. Status + Built-in Self-test API
  const st = await httpReq('GET', '/api/status');
  assert.strictEqual(st.status, 200);
  const stJson = JSON.parse(st.body);
  assert.strictEqual(stJson.relay.running, true);
  assert.strictEqual(stJson.relay.udp_port, port);

  const selfTest = await httpReq('POST', '/api/selftest', { 'X-Mist-Requested': '1' });
  assert.strictEqual(selfTest.status, 200);
  const selfJson = JSON.parse(selfTest.body);
  assert.strictEqual(selfJson.ok, true, 'selftest failed: ' + selfTest.body);
  assert.strictEqual(selfJson.steps.length, 4);

  // 3. Full Relay v1 + v2.1 protocol compatibility (all 9 checks from test-relay.js)
  const socks = [];
  try {
    const h1 = await mkSock(), v1 = await mkSock();
    socks.push(h1, v1);
    h1.send(Buffer.from('h127.0.0.1:1111'), port, '127.0.0.1');
    await new Promise((r) => setTimeout(r, 40));
    v1.send(Buffer.from('v127.0.0.1:2222'), port, '127.0.0.1');
    assert((await v1.recv()).toString().startsWith('P127.0.0.1:'));
    v1.send(Buffer.from('Vhello-v1'), port, '127.0.0.1');
    assert.strictEqual((await h1.recv()).toString(), 'Dhello-v1');

    const v2a = await mkSock();
    socks.push(v2a);
    const vhello = Buffer.alloc(10);
    vhello.write('Rv482917', 0, 'ascii');
    vhello.writeUInt16LE(101, 8);
    v2a.send(vhello, port, '127.0.0.1');
    assert.strictEqual((await v2a.recv()).toString(), 'QO');

    const h2 = await mkSock(), hBad = await mkSock();
    socks.push(h2, hBad);
    const secA = Buffer.alloc(16, 0xaa), secB = Buffer.alloc(16, 0xbb);
    h2.send(Buffer.concat([Buffer.from('Rh482917'), secA, Buffer.from('192.168.1.10:5000')]), port, '127.0.0.1');
    const qk1 = await h2.recv();
    assert.strictEqual(qk1.subarray(0, 2).toString(), 'QK');
    assert.strictEqual(qk1.length, 10);
    const nonce1 = qk1.subarray(2, 10);

    hBad.send(Buffer.concat([Buffer.from('Rh482917'), secB]), port, '127.0.0.1');
    assert.strictEqual((await hBad.recv()).toString(), 'QEID_IN_USE');

    hBad.send(Buffer.concat([Buffer.from('Ra482917'), nonce1, Buffer.alloc(16, 0x11)]), port, '127.0.0.1');
    await hBad.expectNoMsg(150);

    h2.send(Buffer.concat([Buffer.from('Ra482917'), nonce1, hbMac(secA, '482917', nonce1)]), port, '127.0.0.1');
    const qk2 = await h2.recv();
    assert.strictEqual(qk2.subarray(0, 2).toString(), 'QK');
    assert(!qk2.subarray(2, 10).equals(nonce1));

    const stale = Buffer.alloc(8, 0xfe);
    h2.send(Buffer.concat([Buffer.from('Ra482917'), stale, hbMac(secA, '482917', stale)]), port, '127.0.0.1');
    assert.strictEqual((await h2.recv()).toString(), 'QN');

    v2a.send(Buffer.concat([vhello, Buffer.from('192.168.1.20:6001')]), port, '127.0.0.1');
    assert.strictEqual((await v2a.recv()).subarray(0, 2).toString(), 'QP');
    assert.strictEqual((await h2.recv()).subarray(0, 2).toString(), 'QP');

    const vAttacker = await mkSock();
    socks.push(vAttacker);
    vAttacker.send(vhello, port, '127.0.0.1');
    await vAttacker.expectNoMsg(150);

    const xdA = Buffer.alloc(15);
    xdA.write('XV482917', 0);
    xdA.writeUInt16LE(101, 8);
    xdA.write('fromA', 10);
    v2a.send(xdA, port, '127.0.0.1');
    const m1 = await h2.recv();
    assert.strictEqual(m1.readUInt16LE(2), 101);
    assert.strictEqual(m1.subarray(4).toString(), 'fromA');

    const rhA = Buffer.alloc(13);
    rhA.write('XH482917', 0);
    rhA.writeUInt16LE(101, 8);
    rhA.write('toA', 10);
    h2.send(rhA, port, '127.0.0.1');
    assert.strictEqual((await v2a.recv()).toString(), 'DtoA');
    await vAttacker.expectNoMsg(120);

    // Verify /api/owners hides secret
    const ownersResp = await httpReq('GET', '/api/owners');
    assert.strictEqual(ownersResp.status, 200);
    assert(ownersResp.body.includes('482917'));
    assert(!ownersResp.body.includes('aaaaaaaaaaaa'));

    // Per-IP rate limit
    const hSpam = await mkSock();
    socks.push(hSpam);
    let limited = false;
    for (let i = 0; i < 12; i++) {
      hSpam.send(Buffer.concat([Buffer.from('Rh' + (700000 + i)), secA]), port, '127.0.0.1');
      if ((await hSpam.recv()).toString() === 'QERATE_LIMITED') {
        limited = true;
        break;
      }
    }
    assert(limited, 'expected QERATE_LIMITED');

    // Malformed / oversized packets
    hSpam.send(Buffer.alloc(1, 0x52), port, '127.0.0.1');
    hSpam.send(Buffer.alloc(64500, 0x48), port, '127.0.0.1');
    await new Promise((r) => setTimeout(r, 60));
    v2a.send(vhello, port, '127.0.0.1');
    assert.strictEqual((await v2a.recv()).subarray(0, 2).toString(), 'QP');

    // Graceful shutdown via API flushes owners.json
    const sd = await httpReq('POST', '/api/app/shutdown', { 'X-Mist-Requested': '1' });
    assert.strictEqual(sd.status, 200);
    await new Promise((res) => proc.once('exit', res));
    assert(fs.existsSync(tmpOwners), 'owners.json should be flushed on shutdown');

    console.log(
      'E2E_BINARY_ALL_PASSED',
      'bin=' + path.basename(binPath),
      'size=' + fs.statSync(binPath).size,
      'selftest_rtt_ms=' + selfJson.rtt_ms
    );
  } finally {
    socks.forEach((x) => x.close());
    try { proc.kill(); } catch (_) {}
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  try { proc.kill(); } catch (_) {}
  fs.rmSync(tmpDir, { recursive: true, force: true });
  process.exit(1);
});
