'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');

const read = (file) => readFileSync(join(__dirname, file), 'utf8');
const html = read('index.html');
const settings = html.slice(html.indexOf('id="panelSettings"'), html.indexOf('<!-- Active RDP Session -->'));
const panels = new Map(settings.split(/(?=<section )/).slice(1)
  .map((part) => [/data-settings-panel="(\w+)"/.exec(part)[1], part]));
const matches = (text, pattern) => [...text.matchAll(pattern)].map((match) => match[1]);

const window = {};
for (const lang of ['zh-TW', 'en']) vm.runInNewContext(read(`locales/${lang}.js`), { window });

const CONTROLS = {
  general: 'settingsLang themeSelect autostartCard toggleAutostart toggleAutostartMinimized toggleCloseToTray autostartNetWarn',
  connect: 'quickPort quickRes toggleSelfSigned toggleMacCmd btnRelaySettings',
  vault: `settingsVault toggleRememberKeychain vaultPasswordSettings vaultPasswordForm vaultCurrentPassword
    vaultNewPassword vaultNewPasswordConfirm vaultPasswordRemoteHint btnVaultPasswordSave vaultPasswordFeedback
    btnExportVault btnImportVault settingsVaultPath syncCard btnAddWebdav webdavList`,
  security: `appSecuritySettings appPasswordSettings appPasswordSummary appPasswordForm appCurrentPasswordRow
    appCurrentPassword appNewPassword appNewPasswordConfirm btnAppPasswordSave appIdleForm appIdleMinutes
    btnAppIdleSave biometricSettingRow toggleBiometricUnlock btnAppLock appSettingsFeedback`,
  advanced: `updateCard updateStatus updateBar updateBarFill btnCheckUpdate btnInstallUpdate chkAutoUpdateCheck
    automationCard toggleAutomationApi automationEndpointInfo automationActionsRow btnCopyAutomationFile
    btnRotateAutomationToken`,
};

test('each settings category controls exactly one panel and only the first is open', () => {
  const tabs = [...settings.matchAll(/data-settings-tab="(\w+)" aria-pressed="(\w+)" aria-controls="(\w+)"/g)];
  assert.deepEqual(tabs.map((tab) => tab[1]), Object.keys(CONTROLS));
  assert.deepEqual([...panels.keys()], Object.keys(CONTROLS));
  tabs.forEach(([, name, pressed, controls], index) => {
    const tag = /<section [^>]*>/.exec(panels.get(name))[0];
    assert.ok(tag.includes(`id="${controls}"`));
    assert.equal(pressed, String(index === 0));
    assert.equal(/\bhidden\b/.test(tag), index !== 0);
  });
});

test('settings controls keep their IDs inside the expected category', () => {
  const ids = matches(html, /\sid="([^"]+)"/g);
  assert.deepEqual(ids.filter((id, index) => ids.indexOf(id) !== index), []);
  for (const [name, list] of Object.entries(CONTROLS)) {
    for (const id of list.split(/\s+/)) assert.ok(panels.get(name).includes(`id="${id}"`), `${name}: ${id}`);
  }
  assert.match(settings, /<input type="checkbox"[^>]*id="chkAutoUpdateCheck"/);
});

test('every static i18n key is defined in both locales', () => {
  const zh = window.I18N['zh-TW'];
  const en = window.I18N.en;
  assert.deepEqual(Object.keys(zh).sort(), Object.keys(en).sort());
  const keys = matches(html, /data-i18n(?:-[\w-]+)?="([^"]+)"/g);
  assert.deepEqual(keys.filter((key) => !zh[key] || !en[key]), []);
});
