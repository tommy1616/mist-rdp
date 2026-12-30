'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');

const source = readFileSync(join(__dirname, 'vault-ui.js'), 'utf8');
const CODE = 'mistrdp-dav1:abc';
const SHARE = {
  name: 'Team', webdav_url: 'https://nas.example.com/dav', webdav_username: 'alice',
  webdav_password: 'dav-secret', webdav_file_name: 'mist-rdp.vault.json', webdav_allow_invalid_certs: false,
};

function element() {
  const classes = new Set();
  return {
    value: '', textContent: '', placeholder: '', checked: false, disabled: false, required: true, open: false, dataset: {}, focused: false,
    classList: {
      add: (name) => classes.add(name), remove: (name) => classes.delete(name), contains: (name) => classes.has(name),
      toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)),
    },
    focus() { this.focused = true; },
    details: { open: false },
    closest() { return this.details; },
    showModal() { this.open = true; },
    close() { this.open = false; this.onclose?.(); },
  };
}

function setup(handlers) {
  const elements = {};
  const $ = (id) => (elements[id] ??= element());
  const calls = [];
  const context = vm.createContext({
    $, tr: (key) => key, appGate: { locked: false }, notify() {}, setModalOpenFlag() {}, setSwitchState() {},
    state: { vaults: new Map(), tabs: [], gateRemember: false },
    async invoke(command, args) { calls.push([command, { ...args }]); return handlers[command](args); },
  });
  vm.runInContext(`${source}\napplyVaultData = () => {};`, context);
  $('gateMode').value = 'webdav';
  $('gatePwdConfirm').disabled = true;
  $('gateDavFile').placeholder = 'mist-rdp.vault.json';
  return { $, calls, context, submit: () => context.submitVaultGate({ preventDefault() {} }) };
}

const login = () => ({ profile: { id: 'p1', name: 'Team' }, vault_data: {} });

test('a pasted share code lifts native validation only in connect mode', () => {
  const { $, context } = setup({});
  $('gateDavShareCode').value = CODE;
  context.updateShareRequired();
  assert.equal($('gateDavUrl').required, false);
  $('gateMode').value = 'create_webdav';
  context.updateShareRequired();
  assert.equal($('gateDavUrl').required, true);
});

test('submitting a complete share code restores and connects in one step', async () => {
  const { $, calls, submit } = setup({ decode_webdav_share_code: () => SHARE, vault_webdav_login: login });
  $('gateDavShareCode').value = ` ${CODE}\n`;
  $('gatePwd').value = 'vault-secret';
  await submit();
  assert.deepEqual(calls.map(([command]) => command), ['decode_webdav_share_code', 'vault_webdav_login']);
  assert.deepEqual(calls[0][1], { code: CODE, vaultPassword: 'vault-secret' });
  assert.equal(calls[1][1].name, 'Team');
  assert.equal(calls[1][1].masterPassword, 'vault-secret');
  assert.equal(calls[1][1].input.webdav_password, 'dav-secret');
  assert.equal(calls[1][1].input.webdav_url, SHARE.webdav_url);
  assert.equal($('gateDavShareCode').value, '');
  assert.equal($('gateDavPwd').value, '');
  assert.equal($('btnGateSubmit').disabled, false);
});

test('a code without the WebDAV password stops and asks for it', async () => {
  const { $, calls, submit } = setup({
    decode_webdav_share_code: () => ({ ...SHARE, webdav_password: null, webdav_file_name: 'team.json', webdav_allow_invalid_certs: true }),
  });
  $('gateDavShareCode').value = CODE;
  $('gatePwd').value = 'vault-secret';
  await submit();
  assert.equal(calls.length, 1);
  assert.equal($('gateDavPwd').focused, true);
  assert.match($('gateFeedback').textContent, /shareRestoredNoPassword.*shareRestoredInsecure/);
  assert.equal($('gateDavFile').value, 'team.json');
  assert.equal($('gateDavFile').details.open, true);
  assert.equal($('gateDavInsecure').checked, true);
  assert.equal($('gateDavUrl').required, true);
});

test('a typed WebDAV password is kept for the same server but never sent to another one', async () => {
  for (const [url, expected] of [['', 'typed'], [SHARE.webdav_url, 'typed'], ['https://other.example.com', '']]) {
    const { $, context } = setup({ decode_webdav_share_code: () => ({ ...SHARE, webdav_password: null }) });
    $('gateDavUrl').value = url;
    $('gateDavPwd').value = 'typed';
    $('gateDavShareCode').value = CODE;
    $('gatePwd').value = 'vault-secret';
    assert.equal(await context.restoreGateShare(), Boolean(expected));
    assert.equal($('gateDavPwd').value, expected);
  }
});

test('restore asks for the vault password and keeps the code after a failure', async () => {
  const { $, calls, context } = setup({ decode_webdav_share_code: () => Promise.reject('bad code') });
  $('gateDavShareCode').value = CODE;
  await context.restoreGateShare();
  assert.equal(calls.length, 0);
  assert.equal($('gatePwd').focused, true);
  assert.equal($('gateError').textContent, 'shareNeedsVaultPassword');
  $('gatePwd').value = 'wrong';
  await context.restoreGateShare();
  assert.equal($('gateError').textContent, 'bad code');
  assert.equal($('gateDavShareCode').value, CODE);
  assert.equal($('btnGateDavRestore').disabled, false);
});

test('the share dialog drops stale codes and keeps nothing after closing', async () => {
  const pending = [];
  const { $, calls, context } = setup({ export_webdav_share_code: () => new Promise((resolve) => pending.push(resolve)) });
  const vault = { id: 'p1', name: 'Team', data: {}, config: { webdav_url: 'https://nas', webdav_file_name: 'a.json', has_webdav_password: true } };
  $('webdavShareDialog').onclose = context.clearShareCode;
  context.openWebDavShare(vault);
  $('webdavSharePwd').checked = false;
  const second = context.refreshShareCode();
  assert.deepEqual(calls.map(([, args]) => args.includeWebdavPassword), [true, false]);
  pending[1]('without-password');
  await second;
  pending[0]('with-password');
  await new Promise(setImmediate);
  assert.equal($('webdavShareCode').value, 'without-password');
  const late = context.refreshShareCode();
  $('webdavShareDialog').close();
  pending[2]('late');
  await late;
  assert.equal($('webdavShareCode').value, '');
  assert.equal($('btnWebdavShareCopy').disabled, true);
});

test('a locked vault offers to unlock instead of requesting a code', () => {
  const { $, calls, context } = setup({});
  context.openWebDavShare({ id: 'p1', name: 'Team', config: { webdav_url: 'https://nas', webdav_file_name: 'a.json', has_webdav_password: false } });
  assert.equal(calls.length, 0);
  assert.equal($('webdavShareBody').classList.contains('hidden'), true);
  assert.equal($('btnWebdavShareUnlock').classList.contains('hidden'), false);
  assert.equal($('webdavSharePwd').disabled, true);
});
