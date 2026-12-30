'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');

const securitySource = readFileSync(join(__dirname, 'app-security.js'), 'utf8');
const vaultSource = readFileSync(join(__dirname, 'vault-ui.js'), 'utf8');

function createElement(id) {
  const classes = new Set();
  const attrs = new Map();
  return {
    id,
    value: '',
    textContent: '',
    innerHTML: '',
    placeholder: '',
    checked: false,
    disabled: false,
    required: false,
    hidden: false,
    open: false,
    focused: false,
    dataset: {},
    options: [],
    classList: {
      add: (...names) => names.forEach((n) => classes.add(n)),
      remove: (...names) => names.forEach((n) => classes.delete(n)),
      contains: (name) => classes.has(name),
      toggle: (name, force) => {
        if (force === undefined) {
          if (classes.has(name)) classes.delete(name);
          else classes.add(name);
        } else if (force) {
          classes.add(name);
        } else {
          classes.delete(name);
        }
      },
    },
    setAttribute(name, value) { attrs.set(name, String(value)); },
    getAttribute(name) { return attrs.get(name) ?? null; },
    focus() { this.focused = true; },
    replaceChildren(...items) { this.options = items; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    closest() { return null; },
  };
}

function setupBiometricEnv(handlers = {}) {
  const elements = {};
  const $ = (id) => (elements[id] ??= createElement(id));
  const calls = [];
  let workspaceLoaded = 0;

  // Start hidden like index.html defaults
  for (const id of ['biometricSettingRow', 'btnAppTouchId', 'btnGateTouchId', 'viewAppLock', 'viewVaultGate']) {
    $(id).classList.add('hidden');
  }

  const context = vm.createContext({
    $,
    Option: function Option(text, value) { return { text, value }; },
    document: {
      addEventListener() {},
      querySelectorAll() { return []; },
      activeElement: null,
    },
    setInterval() { return 0; },
    tr: (key) => key,
    notify() {},
    setModalOpenFlag() {},
    setSwitchState(btn, on) {
      btn.classList.toggle('on', Boolean(on));
      btn.setAttribute('aria-checked', String(Boolean(on)));
    },
    updateNavPanels() {},
    selectTab() {},
    escapeHtml: (s) => String(s),
    loadRecentSessions: () => [],
    clearRecentSessions() {},
    state: {
      vaults: new Map(),
      expandedVaults: new Set(),
      tabs: [{ id: 'home', type: 'home' }],
      activeTabId: 'home',
      sessions: new Map(),
      workspaceLoaded: true,
      gateVisible: false,
      gateRemember: false,
      activeNav: 'hosts',
      activeVault: null,
      activeGroup: null,
      settingsVault: 'local',
    },
    async loadWorkspace() { workspaceLoaded += 1; },
    async invoke(command, args) {
      calls.push([command, args ? { ...args } : undefined]);
      if (!handlers[command]) throw new Error(`unexpected invoke: ${command}`);
      return handlers[command](args);
    },
  });

  vm.runInContext(`${securitySource}\n${vaultSource}\nglobalThis.__appGate = appGate;`, context);
  context.wireAppSecurity();
  context.wireVaultUi();

  return { $, calls, context, getAppGate: () => context.__appGate, getWorkspaceLoaded: () => workspaceLoaded };
}

test('hides Touch ID controls and buttons completely when unsupported (Windows/Linux)', () => {
  const { $, context } = setupBiometricEnv({});
  context.state.vaults.set('local', { id: 'local', name: 'Local', status: { exists: true, unlocked: false } });
  context.updateAppSecurity({ configured: true, locked: true, idle_minutes: 5 });
  context.updateBiometricStatus({ supported: false, enabled: false, has_saved_secrets: true });
  context.prepareVaultGate('local');

  assert.equal($('biometricSettingRow').classList.contains('hidden'), true);
  assert.equal($('btnAppTouchId').classList.contains('hidden'), true);
  assert.equal($('btnGateTouchId').classList.contains('hidden'), true);
});

test('shows Touch ID settings toggle and unlocks App Lock when supported and enabled', async () => {
  const { $, calls, context, getAppGate, getWorkspaceLoaded } = setupBiometricEnv({
    biometric_set_enabled: ({ enabled }) => ({ supported: true, enabled, has_saved_secrets: true }),
    biometric_unlock_app: () => ({ configured: true, locked: false, idle_minutes: 5 }),
  });

  context.updateAppSecurity({ configured: true, locked: true, idle_minutes: 5 });
  context.updateBiometricStatus({ supported: true, enabled: true, has_saved_secrets: true });

  assert.equal($('biometricSettingRow').classList.contains('hidden'), false);
  assert.equal($('toggleBiometricUnlock').getAttribute('aria-checked'), 'true');
  assert.equal($('btnAppTouchId').classList.contains('hidden'), false);

  // Turning off hides the unlock button.
  await $('toggleBiometricUnlock').onclick();
  assert.deepEqual(calls[0], ['biometric_set_enabled', { enabled: false }]);
  assert.equal($('toggleBiometricUnlock').getAttribute('aria-checked'), 'false');
  assert.equal($('btnAppTouchId').classList.contains('hidden'), true);

  // Turning back on restores button and unlocks App Lock via Touch ID.
  await $('toggleBiometricUnlock').onclick();
  assert.equal($('btnAppTouchId').classList.contains('hidden'), false);
  const ok = await $('btnAppTouchId').onclick();
  assert.equal(ok, true);
  assert.equal(getAppGate().locked, false);
  assert.equal(getWorkspaceLoaded(), 1);
  assert.equal($('viewAppLock').classList.contains('hidden'), true);
});

test('App Lock stays locked cleanly when Touch ID is cancelled', async () => {
  const { $, context, getAppGate, getWorkspaceLoaded } = setupBiometricEnv({
    biometric_unlock_app: () => ({ configured: true, locked: true, idle_minutes: 5 }),
  });
  context.updateAppSecurity({ configured: true, locked: true, idle_minutes: 0 });
  context.updateBiometricStatus({ supported: true, enabled: true, has_saved_secrets: false });

  const ok = await context.unlockAppWithBiometrics();
  assert.equal(ok, false);
  assert.equal(getAppGate().locked, true);
  assert.equal(getWorkspaceLoaded(), 0);
  assert.equal($('appUnlockFeedback').textContent, 'touchIdCancelled');
  assert.equal($('btnAppTouchId').disabled, false);
});

test('initializeVaults uses a single vault_auto_unlock_all call and opens gate with Touch ID button when cancelled', async () => {
  let attempt = 0;
  const { $, calls, context } = setupBiometricEnv({
    vault_auto_unlock_all: ({ interactive }) => {
      attempt += 1;
      if (!interactive) {
        return { unlocked: {}, cancelled: true, biometric_required: true, biometric_available: true };
      }
      return {
        unlocked: {
          local: { hosts: [], groups: [], settings: {}, vault_path: '/tmp/local.vault.json', remember_keychain: true },
          'dav-1': { hosts: [], groups: [], settings: {}, vault_path: '/tmp/dav1.vault.json', remember_keychain: true },
        },
        cancelled: false,
        biometric_required: true,
        biometric_available: true,
      };
    },
    biometric_status: () => ({ supported: true, enabled: true, has_saved_secrets: true }),
  });

  await context.initializeVaults(
    { exists: true, unlocked: false, vault_path: '/tmp/local.vault.json', remember_keychain: true },
    [{ id: 'dav-1', name: 'NAS', status: { exists: true, unlocked: false, vault_path: '/tmp/dav1.vault.json', remember_keychain: true }, config: { webdav_url: 'https://nas.local/dav', webdav_file_name: 'mist-rdp.vault.json', has_webdav_password: true } }]
  );

  // Never calls legacy per-vault vault_try_auto_unlock in parallel.
  const unlockCalls = calls.filter(([cmd]) => cmd === 'vault_auto_unlock_all');
  const legacyCalls = calls.filter(([cmd]) => cmd === 'vault_try_auto_unlock');
  assert.equal(unlockCalls.length, 1);
  assert.deepEqual(unlockCalls[0][1], { interactive: false });
  assert.equal(legacyCalls.length, 0);

  // Cancellation keeps vaults locked, opens Vault Gate, and shows the Touch ID button.
  assert.equal(context.state.gateVisible, true);
  assert.equal($('btnGateTouchId').classList.contains('hidden'), false);
  assert.equal(context.state.vaults.get('local').data, undefined);

  // Clicking Touch ID unlocks all remembered vaults in one interactive call.
  const unlocked = await $('btnGateTouchId').onclick();
  assert.equal(unlocked, true);
  assert.equal(attempt, 2);
  assert.equal(context.state.gateVisible, false);
  assert.ok(context.state.vaults.get('local').data);
  assert.ok(context.state.vaults.get('dav-1').data);
});
