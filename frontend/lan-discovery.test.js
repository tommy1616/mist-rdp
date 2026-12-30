'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');
const lan = require('./lan-discovery.js');

const SAMPLE_HOSTS = [
  {
    device_id: '77358427',
    formatted_device_id: '7735 8427',
    name: 'XYZ-PVE-WIN',
    addr: '192.168.1.49:7700',
    ip: '192.168.1.49',
    port: 7700,
  },
  {
    device_id: '48291763',
    formatted_device_id: '4829 1763',
    name: '客廳工作站',
    addr: '192.168.1.88:7700',
    ip: '192.168.1.88',
    port: 7700,
  },
  {
    device_id: '91046251',
    formatted_device_id: '9104 6251',
    name: 'SHXJ-LAPTOP',
    addr: '192.168.1.112:7701',
    ip: '192.168.1.112',
    port: 7701,
  },
];

test('normalizes device IDs and matches saved vault hosts by 8-digit ID (with spaces/hyphens), IP:port, and IP', () => {
  assert.equal(lan.normalizeDeviceId('7735 8427'), '77358427');
  assert.equal(lan.normalizeDeviceId('7735-8427'), '77358427');
  assert.equal(lan.formatDeviceId('77358427'), '7735 8427');
  assert.equal(lan.formatDeviceId('123456'), '123 456');

  const vaults = [
    {
      id: 'local',
      name: '本機',
      data: {
        hosts: [
          { id: 'h-id-space', name: 'Saved Space ID', protocol: 'mist_stream', address: '7735 8427', alternate_address: '' },
          { id: 'h-alt-hyphen', name: 'Dual Proto Host', protocol: 'rdp', address: '10.0.0.2', alternate_address: '4829-1763' },
          { id: 'h-rdp-only', name: 'RDP Only Same IP', protocol: 'rdp', address: '192.168.1.112', alternate_address: '' },
        ],
      },
    },
    {
      id: 'dav-team',
      name: '團隊保管庫',
      data: {
        hosts: [
          { id: 'h-ip-port', name: 'Direct Port Host', protocol: 'mist_stream', address: '192.168.1.112:7701', alternate_address: '' },
          { id: 'h-ip-bare', name: 'Direct Bare IP', protocol: 'mist_stream', address: 'mist://192.168.1.200', alternate_address: '' },
          { id: 'h-wrong-port', name: 'Different Port', protocol: 'mist_stream', address: '192.168.1.201:7799', alternate_address: '' },
        ],
      },
    },
    {
      id: 'dav-locked',
      name: '未解鎖',
      data: null,
    },
  ];

  // 8-digit ID with space
  const m1 = lan.findSavedVaultHost(SAMPLE_HOSTS[0], vaults);
  assert.equal(m1?.host.id, 'h-id-space');
  assert.equal(m1?.vaultId, 'local');

  // 8-digit ID with hyphen in secondary MistStream address on an RDP-primary host
  const m2 = lan.findSavedVaultHost(SAMPLE_HOSTS[1], vaults);
  assert.equal(m2?.host.id, 'h-alt-hyphen');
  assert.equal(m2?.vaultId, 'local');

  // Exact ip:port match (RDP-only host on same IP must NOT match)
  const m3 = lan.findSavedVaultHost(SAMPLE_HOSTS[2], vaults);
  assert.equal(m3?.host.id, 'h-ip-port');
  assert.equal(m3?.vaultId, 'dav-team');

  // Bare IP stored with mist:// prefix matches LAN host on same IP
  const m4 = lan.findSavedVaultHost(
    { device_id: '55556666', formatted_device_id: '5555 6666', name: 'Box', addr: '192.168.1.200:7700', ip: '192.168.1.200', port: 7700 },
    vaults,
  );
  assert.equal(m4?.host.id, 'h-ip-bare');

  // Explicit different port must NOT match
  const m5 = lan.findSavedVaultHost(
    { device_id: '11112222', formatted_device_id: '1111 2222', name: 'Other', addr: '192.168.1.201:7700', ip: '192.168.1.201', port: 7700 },
    vaults,
  );
  assert.equal(m5, null);

  // Connect plan uses vault connection when matched, direct addr+label when unmatched
  const vaultPlan = lan.buildLanConnectTarget(SAMPLE_HOSTS[0], m1);
  assert.equal(vaultPlan.mode, 'vault');
  assert.equal(vaultPlan.host.id, 'h-id-space');
  assert.equal(vaultPlan.host.vault_id, 'local');
  assert.equal(vaultPlan.protocol, 'mist_stream');

  const directPlan = lan.buildLanConnectTarget(SAMPLE_HOSTS[0], null);
  assert.equal(directPlan.mode, 'direct');
  assert.deepEqual(directPlan.req, { target: '192.168.1.49:7700', label: 'XYZ-PVE-WIN' });

  // Draft for openHostModal prefills MistStream protocol, host name, and 8-digit device ID
  assert.deepEqual(lan.buildHostModalDraft(SAMPLE_HOSTS[0]), {
    name: 'XYZ-PVE-WIN',
    protocol: 'mist_stream',
    address: '77358427',
  });
});

test('filters nearby LAN hosts by name, 8-digit ID (with or without spaces/hyphens), and IP/address', () => {
  assert.equal(lan.filterLanHosts(SAMPLE_HOSTS, '').length, 3);
  assert.equal(lan.filterLanHosts(SAMPLE_HOSTS, '   ').length, 3);

  // Host name (case-insensitive & Chinese)
  assert.deepEqual(lan.filterLanHosts(SAMPLE_HOSTS, 'pve').map((h) => h.device_id), ['77358427']);
  assert.deepEqual(lan.filterLanHosts(SAMPLE_HOSTS, '客廳').map((h) => h.device_id), ['48291763']);

  // 8-digit ID with spaces, without spaces, with hyphen, and with mist:// prefix
  assert.deepEqual(lan.filterLanHosts(SAMPLE_HOSTS, '77358427').map((h) => h.device_id), ['77358427']);
  assert.deepEqual(lan.filterLanHosts(SAMPLE_HOSTS, '7735 8427').map((h) => h.device_id), ['77358427']);
  assert.deepEqual(lan.filterLanHosts(SAMPLE_HOSTS, '4829-1763').map((h) => h.device_id), ['48291763']);
  assert.deepEqual(lan.filterLanHosts(SAMPLE_HOSTS, 'mist://9104 6251').map((h) => h.device_id), ['91046251']);

  // IP and IP:port
  assert.deepEqual(lan.filterLanHosts(SAMPLE_HOSTS, '192.168.1.88').map((h) => h.device_id), ['48291763']);
  assert.deepEqual(lan.filterLanHosts(SAMPLE_HOSTS, ':7701').map((h) => h.device_id), ['91046251']);
  assert.deepEqual(lan.filterLanHosts(SAMPLE_HOSTS, '10.9.9.9'), []);
});

test('scanner deduplicates in-flight scans, drops stale results after reset, and handles errors safely', async () => {
  let calls = 0;
  let pendingResolve = null;
  let pendingReject = null;
  let clock = 100_000;
  const snapshots = [];

  const scanner = lan.createLanScanner({
    invoke: (cmd) => {
      assert.equal(cmd, 'mist_lan_discover');
      calls += 1;
      return new Promise((resolve, reject) => {
        pendingResolve = resolve;
        pendingReject = reject;
      });
    },
    now: () => clock,
    onStateChange: (snap) => snapshots.push(snap),
  });

  // Concurrent calls share a single IPC invocation
  const p1 = scanner.scan({ silent: true });
  const p2 = scanner.scan({ silent: false });
  assert.equal(calls, 1);
  assert.equal(p1, p2);
  assert.equal(scanner.getState().scanning, true);

  pendingResolve([SAMPLE_HOSTS[0], null, SAMPLE_HOSTS[1]]);
  const r1 = await p1;
  assert.equal(r1.ok, true);
  assert.equal(r1.silent, false); // upgraded from silent because manual scan joined
  assert.equal(r1.hosts.length, 2);
  assert.equal(scanner.getState().scanning, false);
  assert.equal(scanner.getState().hasScanned, true);
  assert.equal(scanner.getState().lastScannedAt, 100_000);

  // Error preserves previous hosts and does not reject
  clock = 105_000;
  const pErr = scanner.scan({ silent: false });
  assert.equal(calls, 2);
  pendingReject(new Error('UDP bind failed'));
  const rErr = await pErr;
  assert.equal(rErr.ok, false);
  assert.equal(rErr.error, 'UDP bind failed');
  assert.equal(rErr.hosts.length, 2);
  assert.equal(scanner.getState().scanning, false);
  assert.equal(scanner.getState().hosts.length, 2);

  // Reset invalidates an in-flight response so stale data cannot overwrite state
  const pStale = scanner.scan({ silent: true });
  const staleResolve = pendingResolve;
  scanner.reset();
  assert.equal(scanner.getState().scanning, false);
  staleResolve([SAMPLE_HOSTS[2]]);
  const rStale = await pStale;
  assert.equal(rStale.stale, true);
  assert.equal(scanner.getState().hosts.length, 2);

  // Forced scan supersedes an older in-flight scan when responses arrive out of order
  const pOlder = scanner.scan({ silent: false });
  const olderResolve = pendingResolve;
  const pNewer = scanner.scan({ silent: false, force: true });
  const newerResolve = pendingResolve;
  newerResolve([SAMPLE_HOSTS[2]]);
  const rNewer = await pNewer;
  assert.equal(rNewer.ok, true);
  assert.deepEqual(rNewer.hosts.map((h) => h.device_id), ['91046251']);

  olderResolve([SAMPLE_HOSTS[0]]);
  const rOlder = await pOlder;
  assert.equal(rOlder.stale, true);
  assert.deepEqual(scanner.getState().hosts.map((h) => h.device_id), ['91046251']);
  assert.ok(snapshots.length >= 6);

  // Synchronous throw from invoke is caught safely
  const syncErrScanner = lan.createLanScanner({
    invoke: () => { throw new Error('bridge unavailable'); },
  });
  const rSync = await syncErrScanner.scan({ silent: true });
  assert.equal(rSync.ok, false);
  assert.equal(rSync.error, 'bridge unavailable');
  assert.equal(syncErrScanner.getState().scanning, false);
});

test('formats relative discovery age accurately', () => {
  const tr = (k, vars) => (vars ? `${k}:${JSON.stringify(vars)}` : k);
  assert.equal(lan.formatDiscoveryAge(10_000, 10_500, tr), 'lanJustFound');
  assert.equal(lan.formatDiscoveryAge(10_000, 12_999, tr), 'lanJustFound');
  assert.equal(lan.formatDiscoveryAge(10_000, 13_000, tr), 'lanSecsAgo:{"n":3}');
  assert.equal(lan.formatDiscoveryAge(10_000, 75_000, tr), 'minsAgo:{"n":1}');
});

test('index.html has LAN discovery controls and all new i18n keys exist in both zh-TW and en locales', () => {
  const html = readFileSync(join(__dirname, 'index.html'), 'utf8');
  assert.match(html, /data-nav="lan"/);
  assert.match(html, /id="navLanCount"/);
  assert.match(html, /id="btnRescanLan"/);
  assert.match(html, /id="panelLan"/);
  assert.match(html, /id="lanHostList"/);
  assert.match(html, /<script src="lan-discovery\.js"><\/script>/);

  // Verify data-nav="lan" sits between data-nav="recent" and source-caption
  const recentIdx = html.indexOf('data-nav="recent"');
  const lanIdx = html.indexOf('data-nav="lan"');
  const sourceIdx = html.indexOf('class="source-caption"');
  assert.ok(recentIdx > 0 && lanIdx > recentIdx && sourceIdx > lanIdx);

  const window = {};
  for (const lang of ['zh-TW', 'en']) {
    vm.runInNewContext(readFileSync(join(__dirname, `locales/${lang}.js`), 'utf8'), { window });
  }
  const zh = window.I18N['zh-TW'];
  const en = window.I18N.en;

  const requiredKeys = [
    'nearbyLan',
    'lanTitle',
    'lanSubtitle',
    'lanRescan',
    'lanScanning',
    'lanScanningHosts',
    'lanDirectMeta',
    'lanJustFound',
    'lanSecsAgo',
    'lanInVault',
    'lanSaveToVault',
    'lanUnlockVaultToSave',
    'lanEmptyNoDevices',
    'lanEmptyNoMatch',
    'lanTipPrefix',
    'lanTipBody',
  ];
  for (const key of requiredKeys) {
    assert.ok(zh[key], `zh-TW missing ${key}`);
    assert.ok(en[key], `en missing ${key}`);
  }
  assert.deepEqual(Object.keys(zh).sort(), Object.keys(en).sort());

  // Every data-i18n* attribute in index.html must resolve in both locales
  const htmlKeys = [...html.matchAll(/data-i18n(?:-[\w-]+)?="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(htmlKeys.filter((k) => !zh[k] || !en[k]), []);

  // Ensure new LAN CSS section uses CSS variables rather than hardcoded hex/rgb colors
  const css = readFileSync(join(__dirname, 'style.css'), 'utf8');
  const lanCss = css.slice(css.indexOf('/* ── Nearby LAN Discovery'));
  assert.ok(lanCss.length > 0);
  assert.doesNotMatch(lanCss, /#[0-9a-fA-F]{3,8}\b/);
  assert.doesNotMatch(lanCss, /\brgba?\s*\(/i);
});
