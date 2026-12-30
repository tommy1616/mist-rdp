'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');

const source = readFileSync(join(__dirname, 'vault-ui.js'), 'utf8');
const html = readFileSync(join(__dirname, 'index.html'), 'utf8');

function element() {
  const classes = new Set();
  return {
    value: '', textContent: '', placeholder: '', checked: false, disabled: false, required: false, open: false, dataset: {}, focused: false,
    classList: {
      add: (name) => classes.add(name), remove: (name) => classes.delete(name), contains: (name) => classes.has(name),
      toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)),
    },
    focus() { this.focused = true; },
    showModal() { this.open = true; },
    close() { this.open = false; this.onclose?.(); },
  };
}

function setup(handlers = {}) {
  const elements = {};
  const $ = (id) => (elements[id] ??= element());
  const calls = [];
  const context = vm.createContext({
    $, tr: (key) => key, appGate: { locked: false }, notify() {}, setModalOpenFlag() {}, setSwitchState() {},
    setInterval() { return 0; }, clearRecentSessions() {},
    document: { addEventListener() {}, querySelectorAll() { return []; } },
    state: { vaults: new Map(), tabs: [], gateRemember: false },
    async invoke(command, args) {
      calls.push([command, { ...args }]);
      if (!handlers[command]) throw new Error(`unexpected invoke: ${command}`);
      return handlers[command](args);
    },
  });
  vm.runInContext(`${source}\nrenderVaultWorkspace = () => {};\napplyVaultData = () => {};`, context);
  context.wireVaultUi();
  return { $, calls, context };
}

function makeVault(config = {}) {
  return {
    id: 'p1', name: 'Home', data: {},
    config: {
      webdav_url: 'https://old.example.com/dav', webdav_file_name: 'mist-rdp.vault.json',
      webdav_username: 'alice', webdav_allow_invalid_certs: false, has_webdav_password: true, ...config,
    },
  };
}

test('edit dialog exposes editable URL and file name fields with existing keys', () => {
  const { $, context } = setup({});
  const vault = makeVault();
  context.state.vaults.set(vault.id, vault);
  context.openWebDavEditor(vault);
  assert.equal($('editDavUrl').value, 'https://old.example.com/dav');
  assert.equal($('editDavFile').value, 'mist-rdp.vault.json');
  assert.equal($('editDavPwd').placeholder, 'passwordSavedKeep');
  assert.equal($('webdavDialog').open, true);
  assert.match(html, /data-i18n="webdavUrl" for="editDavUrl"/);
  assert.match(html, /data-i18n="vaultFileName" for="editDavFile"/);
  assert.doesNotMatch(html, /editDavTarget/);
});

test('password hint asks for re-entry whenever the saved password will not be reused', () => {
  const { $, context } = setup({});
  const vault = makeVault();
  context.state.vaults.set(vault.id, vault);
  context.openWebDavEditor(vault);
  const hint = () => $('editDavPwd').placeholder;
  assert.equal(hint(), 'passwordSavedKeep');

  // Changing only the file name stays on the same account, so the password is kept.
  $('editDavFile').value = 'other.json';
  $('editDavFile').oninput();
  assert.equal(hint(), 'passwordSavedKeep');

  $('editDavUrl').value = 'https://new.example.com/dav';
  $('editDavUrl').oninput();
  assert.equal(hint(), 'passwordReenterRequired');
  $('editDavUrl').value = 'https://old.example.com/dav/';
  $('editDavUrl').oninput();
  assert.equal(hint(), 'passwordSavedKeep');

  $('editDavUser').value = 'bob';
  $('editDavUser').oninput();
  assert.equal(hint(), 'passwordReenterRequired');
  $('editDavUser').value = ' alice ';
  $('editDavUser').oninput();
  assert.equal(hint(), 'passwordSavedKeep');

  $('editDavInsecure').checked = true;
  $('editDavInsecure').onchange();
  assert.equal(hint(), 'passwordReenterRequired');
  $('editDavInsecure').checked = false;
  $('editDavInsecure').onchange();
  assert.equal(hint(), 'passwordSavedKeep');

  $('editDavForget').checked = true;
  $('editDavForget').onchange();
  assert.equal(hint(), 'optional');

  const hostless = makeVault({ has_webdav_password: false });
  context.state.vaults.set('p2', hostless);
  context.openWebDavEditor(hostless);
  assert.equal(hint(), 'optional');
  $('editDavUrl').value = 'https://new.example.com/dav';
  $('editDavUrl').oninput();
  assert.equal(hint(), 'optional');
});

test('edit input and test connection read the edited URL and file name', async () => {
  const { $, calls, context } = setup({ sync_test_connection: () => 'ok' });
  const vault = makeVault();
  context.state.vaults.set(vault.id, vault);
  context.openWebDavEditor(vault);
  $('editDavUrl').value = ' https://new.example.com/dav ';
  $('editDavFile').value = ' next.json ';
  $('editDavUser').value = ' bob ';
  $('editDavPwd').value = 'new-secret';
  $('editDavForget').checked = true;
  $('editDavInsecure').checked = true;
  assert.deepEqual(JSON.parse(JSON.stringify(context.editConnectionInput())), {
    mode: 'webdav', webdav_url: 'https://new.example.com/dav', webdav_file_name: 'next.json',
    webdav_username: 'bob', webdav_password: 'new-secret', clear_webdav_password: true, webdav_allow_invalid_certs: true,
  });
  await $('btnEditDavTest').onclick();
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], 'sync_test_connection');
  assert.equal(calls[0][1].vaultId, 'p1');
  assert.equal(calls[0][1].input.webdav_url, 'https://new.example.com/dav');
  assert.equal(calls[0][1].input.webdav_file_name, 'next.json');
  assert.equal($('editDavFeedback').textContent, 'ok');
  assert.equal($('btnEditDavTest').disabled, false);
  assert.equal($('btnEditDavSave').disabled, false);
});

test('saving a moved vault sends the edited target and clears stale old-location status', async () => {
  const vault = makeVault();
  vault.syncError = 'old server unreachable';
  vault.testResult = 'old test result';
  vault.adoptPrompted = true;
  const moved = {
    ...vault, name: 'Renamed',
    config: { ...vault.config, webdav_url: 'https://new.example.com/dav', webdav_file_name: 'renamed.json' },
  };
  delete moved.syncError; delete moved.testResult; delete moved.adoptPrompted;
  const { $, calls, context } = setup({ sync_save_config: () => ({ status: 'saved', profile: moved }) });
  context.state.vaults.set(vault.id, vault);
  context.openWebDavEditor(vault);
  $('editDavName').value = 'Renamed';
  $('editDavUrl').value = 'https://new.example.com/dav';
  $('editDavFile').value = 'renamed.json';
  await context.saveWebDavEdit(null);
  assert.equal(calls.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0][1])), {
    vaultId: 'p1', name: 'Renamed', confirm: null,
    input: {
      mode: 'webdav', webdav_url: 'https://new.example.com/dav', webdav_file_name: 'renamed.json',
      webdav_username: 'alice', webdav_password: null, clear_webdav_password: false, webdav_allow_invalid_certs: false,
    },
  });
  assert.equal($('webdavDialog').open, false);
  const stored = context.state.vaults.get('p1');
  assert.equal(stored.name, 'Renamed');
  assert.equal(stored.config.webdav_url, 'https://new.example.com/dav');
  assert.equal(stored.config.webdav_file_name, 'renamed.json');
  assert.equal(stored.syncError, '');
  assert.equal(stored.testResult, '');
  assert.equal(stored.adoptPrompted, false);
});

test('same-target save keeps old-location UI state untouched', async () => {
  const vault = makeVault();
  vault.syncError = 'temporary error';
  const saved = { ...vault, name: 'Renamed' };
  const { $, context } = setup({ sync_save_config: () => ({ status: 'saved', profile: saved }) });
  context.state.vaults.set(vault.id, vault);
  context.openWebDavEditor(vault);
  $('editDavName').value = 'Renamed';
  await context.saveWebDavEdit(null);
  assert.equal($('webdavDialog').open, false);
  assert.equal(context.state.vaults.get('p1').syncError, 'temporary error');
});

test('missing remote file asks before uploading and confirmation retries with the same input', async () => {
  const vault = makeVault();
  const saved = { ...vault, config: { ...vault.config, webdav_url: 'https://new.example.com/dav' } };
  let count = 0;
  const { $, calls, context } = setup({
    sync_save_config: () => (++count === 1 ? { status: 'missing_remote' } : { status: 'saved', profile: saved }),
  });
  context.state.vaults.set(vault.id, vault);
  context.openWebDavEditor(vault);
  $('editDavUrl').value = 'https://new.example.com/dav';
  await context.saveWebDavEdit(null);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][1].confirm, null);
  assert.equal($('webdavDialog').open, true);
  assert.equal($('editDavUploadConfirm').classList.contains('hidden'), false);
  assert.equal($('editDavUploadText').textContent, 'missingRemoteVault');
  assert.equal($('btnEditDavUploadConfirm').textContent, 'uploadVaultAndSwitch');
  assert.equal($('btnEditDavSave').disabled, true);

  await $('btnEditDavUploadConfirm').onclick();
  assert.equal(calls.length, 2);
  assert.equal(calls[1][1].confirm, 'upload');
  assert.deepEqual(JSON.parse(JSON.stringify(calls[1][1].input)), JSON.parse(JSON.stringify(calls[0][1].input)));
  assert.equal(calls[1][1].name, 'Home');
  assert.equal($('webdavDialog').open, false);
  assert.equal(context.state.vaults.get('p1').config.webdav_url, 'https://new.example.com/dav');
});

test('different vault warning reuses the confirm block and sends merge confirmation', async () => {
  const vault = makeVault();
  const saved = { ...vault, config: { ...vault.config, webdav_url: 'https://new.example.com/dav' } };
  let count = 0;
  const { $, calls, context } = setup({
    sync_save_config: () => (++count === 1 ? { status: 'different_vault' } : { status: 'saved', profile: saved }),
  });
  context.state.vaults.set(vault.id, vault);
  context.openWebDavEditor(vault);
  $('editDavUrl').value = 'https://new.example.com/dav';
  await context.saveWebDavEdit(null);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][1].confirm, null);
  assert.equal($('webdavDialog').open, true);
  assert.equal($('editDavUploadConfirm').classList.contains('hidden'), false);
  assert.equal($('editDavUploadText').textContent, 'mergeDifferentVault');
  assert.equal($('btnEditDavUploadConfirm').textContent, 'mergeAndSwitch');
  assert.equal($('btnEditDavSave').disabled, true);

  await $('btnEditDavUploadConfirm').onclick();
  assert.equal(calls.length, 2);
  assert.equal(calls[1][1].confirm, 'merge');
  assert.deepEqual(JSON.parse(JSON.stringify(calls[1][1].input)), JSON.parse(JSON.stringify(calls[0][1].input)));
  assert.equal($('webdavDialog').open, false);
  assert.equal(context.state.vaults.get('p1').config.webdav_url, 'https://new.example.com/dav');
});

test('upload confirmation that rechecks to a different vault switches to the merge warning', async () => {
  const vault = makeVault();
  const saved = { ...vault, config: { ...vault.config, webdav_url: 'https://new.example.com/dav' } };
  const { $, calls, context } = setup({
    sync_save_config: ({ confirm }) => {
      if (confirm === null) return { status: 'missing_remote' };
      if (confirm === 'upload') return { status: 'different_vault' };
      return { status: 'saved', profile: saved };
    },
  });
  context.state.vaults.set(vault.id, vault);
  context.openWebDavEditor(vault);
  $('editDavUrl').value = 'https://new.example.com/dav';
  await context.saveWebDavEdit(null);
  assert.equal($('editDavUploadText').textContent, 'missingRemoteVault');
  assert.equal($('btnEditDavUploadConfirm').textContent, 'uploadVaultAndSwitch');

  await $('btnEditDavUploadConfirm').onclick();
  assert.equal(calls.length, 2);
  assert.equal(calls[1][1].confirm, 'upload');
  assert.equal($('webdavDialog').open, true);
  assert.equal($('editDavUploadConfirm').classList.contains('hidden'), false);
  assert.equal($('editDavUploadText').textContent, 'mergeDifferentVault');
  assert.equal($('btnEditDavUploadConfirm').textContent, 'mergeAndSwitch');
  assert.equal($('btnEditDavSave').disabled, true);

  await $('btnEditDavUploadConfirm').onclick();
  assert.equal(calls.length, 3);
  assert.equal(calls[2][1].confirm, 'merge');
  assert.equal($('webdavDialog').open, false);
  assert.equal(context.state.vaults.get('p1').config.webdav_url, 'https://new.example.com/dav');
});

test('editing a field or cancelling withdraws the upload confirmation', async () => {
  const { $, context } = setup({ sync_save_config: () => ({ status: 'missing_remote' }) });
  const vault = makeVault();
  context.state.vaults.set(vault.id, vault);
  context.openWebDavEditor(vault);
  $('editDavUrl').value = 'https://new.example.com/dav';
  await context.saveWebDavEdit(null);
  assert.equal($('editDavUploadConfirm').classList.contains('hidden'), false);
  $('editDavUrl').value = 'https://elsewhere.example.com/dav';
  $('editDavUrl').oninput();
  assert.equal($('editDavUploadConfirm').classList.contains('hidden'), true);
  assert.equal($('btnEditDavSave').disabled, false);
  assert.equal($('webdavDialog').open, true);

  await context.saveWebDavEdit(null);
  assert.equal($('editDavUploadConfirm').classList.contains('hidden'), false);
  $('btnEditDavUploadCancel').onclick();
  assert.equal($('editDavUploadConfirm').classList.contains('hidden'), true);
  assert.equal($('btnEditDavSave').disabled, false);
  assert.equal($('webdavDialog').open, true);
});

test('save errors stay in the dialog with feedback and re-enable the buttons', async () => {
  const { $, context } = setup({ sync_save_config: () => Promise.reject('新位置已有另一個保管庫') });
  const vault = makeVault();
  context.state.vaults.set(vault.id, vault);
  context.openWebDavEditor(vault);
  $('editDavUrl').value = 'https://new.example.com/dav';
  await context.saveWebDavEdit(null);
  assert.equal($('webdavDialog').open, true);
  assert.equal($('editDavFeedback').textContent, '新位置已有另一個保管庫');
  assert.equal($('btnEditDavSave').disabled, false);
  assert.equal($('btnEditDavCancel').disabled, false);
  assert.equal($('btnEditDavTest').disabled, false);
});

test('new edit-dialog strings exist in both locales', () => {
  const load = (lang) => {
    const window = {};
    vm.runInNewContext(readFileSync(join(__dirname, 'locales', `${lang}.js`), 'utf8'), { window });
    return window.I18N[lang];
  };
  const zh = load('zh-TW');
  const en = load('en');
  for (const key of [
    'missingRemoteVault', 'uploadVaultAndSwitch', 'mergeDifferentVault', 'mergeAndSwitch',
    'passwordReenterRequired', 'saveFailed',
  ]) {
    assert.ok(zh[key], `zh-TW missing ${key}`);
    assert.ok(en[key], `en missing ${key}`);
  }
  assert.equal(zh.missingRemoteVault, '新位置沒有保管庫檔案，要把目前的保管庫上傳過去嗎？');
  assert.equal(zh.mergeDifferentVault, '新位置的保管庫內容和目前的完全不同，切換後兩邊的連線會合併在一起，確定要切換嗎？');
  assert.equal(zh.mergeAndSwitch, '合併並切換');
  assert.equal(en.mergeAndSwitch, 'Merge and switch');
  assert.match(en.mergeDifferentVault, /completely different/);
  assert.equal((html.match(/id="editDavUploadConfirm"/g) || []).length, 1);
  assert.deepEqual(Object.keys(zh).sort(), Object.keys(en).sort());
});
