const LOCAL_VAULT = 'local';
const UNGROUPED = 'ungrouped';
const DEFAULT_VAULT_SETTINGS = { mac_cmd_to_ctrl: true, accept_self_signed_tls: true, lossless_quality: true, default_mist_relay: '' };
const vaultArgs = (id) => ({ vaultId: id === LOCAL_VAULT ? null : id });
const getVault = (id) => state.vaults.get(id);
const unlockedVaults = () => [...state.vaults.values()].filter((vault) => vault.data);
const sortGroups = (vault) => [...(vault.data?.groups || [])].sort((a,b) => a.name.localeCompare(b.name, 'zh-TW'));
const hostById = (vaultId, id) => getVault(vaultId)?.data?.hosts.find((host) => host.id === id);

function currentPreferences() {
  return (getVault(LOCAL_VAULT)?.data || unlockedVaults()[0]?.data)?.settings || DEFAULT_VAULT_SETTINGS;
}

function settingsOwner() {
  return getVault(state.settingsVault)?.data ? getVault(state.settingsVault) : unlockedVaults()[0];
}

function applyVaultData(data, id = LOCAL_VAULT) {
  const vault = getVault(id);
  if (!vault) return;
  vault.data = data;
  Object.assign(vault.status, { exists:true, unlocked:true, vault_path:data.vault_path, remember_keychain:data.remember_keychain });
  renderVaultWorkspace();
}

function saveProfileView(profile) {
  const existing = getVault(profile.id);
  if (existing) Object.assign(existing,profile);
  else state.vaults.set(profile.id, profile);
}

async function initializeVaults(localStatus, profiles) {
  state.vaults.set(LOCAL_VAULT, { id:LOCAL_VAULT, name:tr('local'), status:localStatus });
  profiles.forEach(saveProfileView);
  const existingVaults = [...state.vaults.values()].filter(v => v.status.exists);
  let biometricCancelled = false;
  if (existingVaults.length) {
    const result = await invoke('vault_auto_unlock_all', { interactive: false }).catch(() => null);
    if (result && result.unlocked) {
      for (const [id, data] of Object.entries(result.unlocked)) {
        if (data) applyVaultData(data, id);
      }
    }
    biometricCancelled = Boolean(result?.cancelled);
  }
  if (typeof refreshBiometricStatus === 'function') await refreshBiometricStatus();
  if (!unlockedVaults().length && !state.activeVault) state.activeVault = LOCAL_VAULT;
  if (biometricCancelled && !unlockedVaults().length && existingVaults.length) {
    state.gateVisible = true;
    prepareVaultGate(existingVaults[0].id);
  }
  renderVaultWorkspace();
}

function renderVaultGate() {
  const activeTab = state.tabs.find((t) => t.id === state.activeTabId);
  const home = !activeTab || activeTab.type === 'home';
  const isMist = activeTab?.type === 'mist_stream';
  renderAppLock();
  if (appGate.locked) {
    state.inlineUnlockVault = null;
    $('hostGrid').querySelector('form[data-inline-unlock]')?.remove();
  }
  const showGate = state.workspaceLoaded && !appGate.locked && home && state.gateVisible;
  $('viewVaultGate').classList.toggle('hidden', !showGate);
  $('viewHome').classList.toggle('hidden', appGate.locked || !home || showGate);
  $('viewRdp').classList.toggle('hidden', appGate.locked || home || isMist);
  $('viewMist')?.classList.toggle('hidden', appGate.locked || !isMist);
  if (typeof syncMistEmbedLayout === 'function') syncMistEmbedLayout();
}

function openVaultGate(mode) {
  state.gateVisible = true;
  prepareVaultGate(mode);
  selectTab('home');
  $(isNewWebDav() ? 'gateDavName' : 'gatePwd').focus();
}

function prepareVaultGate(mode) {
  const select = $('gateMode');
  const locked = [...state.vaults.values()].filter(v => v.config && !v.data);
  select.replaceChildren(new Option(tr('localVault'),LOCAL_VAULT),
    ...locked.map(v => new Option(tr('unlockNamed',{name:v.name}),v.id)),
    new Option(tr('connectAnExistingWebdav'),'webdav'), new Option(tr('createAWebdavVault'),'create_webdav'));
  select.value = mode || (getVault(LOCAL_VAULT)?.status.exists ? LOCAL_VAULT : locked[0]?.id || LOCAL_VAULT);
  for (const id of ['gateDavName','gateDavUrl','gateDavUser','gateDavPwd','gateDavFile','gateDavShareCode','gatePwd','gatePwdConfirm']) $(id).value = '';
  $('gateDavInsecure').checked = false;
  updateGateMode();
}

function isNewWebDav() { return ['webdav','create_webdav'].includes($('gateMode').value); }

function updateGateBiometricButton() {
  const button = $('btnGateTouchId');
  if (!button) return;
  const bio = typeof biometricState !== 'undefined' ? biometricState : null;
  const mode = $('gateMode')?.value || LOCAL_VAULT;
  const remote = ['webdav','create_webdav'].includes(mode);
  const targetExists = Boolean(getVault(mode)?.status?.exists);
  const hasLockedExisting = [...state.vaults.values()].some(v => v.status?.exists && !v.data);
  const show = Boolean(
    bio && bio.supported && bio.enabled && bio.has_saved_secrets && !remote && (targetExists || hasLockedExisting)
  );
  button.classList.toggle('hidden', !show);
}

async function unlockVaultsWithBiometrics() {
  const button = $('btnGateTouchId');
  if (!button || button.disabled) return false;
  const controls = [button, $('btnGateSubmit'), $('gateMode'), $('btnGateImport'), $('btnGateBack'), $('btnGateTest'), $('btnGateDavRestore')].filter(Boolean);
  $('gateError').classList.add('hidden');
  $('gateFeedback').textContent = '';
  controls.forEach(el => { el.disabled = true; });
  try {
    const result = await invoke('vault_auto_unlock_all', { interactive: true });
    const entries = Object.entries(result?.unlocked || {});
    if (entries.length) {
      for (const [id, data] of entries) {
        if (data) applyVaultData(data, id);
      }
      state.gateVisible = false;
      state.activeVault = entries[0][0];
      state.activeGroup = null;
      state.activeNav = 'hosts';
      for (const field of ['gatePwd','gatePwdConfirm','gateDavPwd']) {
        if ($(field)) $(field).value = '';
      }
      if (typeof refreshBiometricStatus === 'function') await refreshBiometricStatus();
      renderVaultWorkspace();
      return true;
    }
    if (result?.cancelled) {
      $('gateFeedback').textContent = tr('touchIdCancelled');
      return false;
    }
    if (typeof refreshBiometricStatus === 'function') await refreshBiometricStatus();
    $('gateFeedback').textContent = tr('touchIdNoSavedVaults');
    return false;
  } catch (error) {
    showGateError(error);
    return false;
  } finally {
    controls.forEach(el => { el.disabled = false; });
    updateGateBiometricButton();
  }
}

function updateGateMode() {
  const mode = $('gateMode').value;
  const remote = isNewWebDav();
  const create = mode === 'create_webdav' || (mode === LOCAL_VAULT && !getVault(LOCAL_VAULT)?.status.exists);
  const name = getVault(mode)?.name;
  $('gateTitle').textContent = remote ? (create ? tr('createAWebdavVault') : tr('connectAnExistingWebdav')) : tr(create ? 'createNamedVault' : 'unlockNamedVault', { name: name || tr('local') });
  $('btnGateSubmit').textContent = create ? tr('createVault') : remote ? tr('connectAndUnlock') : tr('unlock');
  $('gateDavFields').classList.toggle('hidden', !remote);
  $('gateDavFields').disabled = !remote;
  $('gateDavShare').classList.toggle('hidden', mode !== 'webdav');
  updateShareRequired();
  $('gateConfirmWrap').classList.toggle('hidden', !create);
  $('gatePwdConfirm').disabled = !create;
  $('gatePwdConfirm').required = create;
  $('gatePwd').autocomplete = create ? 'new-password' : 'current-password';
  $('btnGateTest').classList.toggle('hidden', !remote);
  $('btnGateImport').classList.toggle('hidden', mode !== LOCAL_VAULT);
  $('gateError').classList.add('hidden');
  $('gateFeedback').textContent = '';
  state.gateRemember = Boolean(getVault(mode)?.status.remember_keychain);
  setSwitchState($('toggleGateRemember'), state.gateRemember);
  updateGateBiometricButton();
}

function gateConnectionInput() {
  return { mode:'webdav', webdav_url:$('gateDavUrl').value.trim(), webdav_username:$('gateDavUser').value.trim(),
    webdav_password:$('gateDavPwd').value || null, webdav_file_name:$('gateDavFile').value.trim(),
    webdav_allow_invalid_certs:$('gateDavInsecure').checked };
}

function gateShareCode() { return $('gateMode').value === 'webdav' ? $('gateDavShareCode').value.trim() : ''; }

// A pasted share code fills these on submit, so the browser must not block the form first.
function updateShareRequired() {
  for (const id of ['gateDavName','gateDavUrl']) $(id).required = !gateShareCode();
}

function showGateError(error) {
  const label = $('gateError');
  label.textContent = error instanceof Error ? error.message : String(error);
  label.classList.remove('hidden');
}

// Fills the form from the share code. Returns true when it can connect without more input.
async function restoreShareCode() {
  const vaultPassword = $('gatePwd').value;
  $('gateFeedback').textContent = '';
  if (!gateShareCode()) { $('gateDavShareCode').focus(); throw new Error(tr('shareCodeMissing')); }
  if (!vaultPassword) { $('gatePwd').focus(); throw new Error(tr('shareNeedsVaultPassword')); }
  const share = await invoke('decode_webdav_share_code', { code:gateShareCode(), vaultPassword });
  if (appGate.locked) return false;
  // Never carry a password typed for one server over to another.
  const typed = ['',share.webdav_url].includes($('gateDavUrl').value.trim()) ? $('gateDavPwd').value : '';
  $('gateDavName').value = share.name;
  $('gateDavUrl').value = share.webdav_url;
  $('gateDavUser').value = share.webdav_username;
  $('gateDavPwd').value = share.webdav_password || typed;
  $('gateDavFile').value = share.webdav_file_name;
  $('gateDavInsecure').checked = share.webdav_allow_invalid_certs;
  $('gateDavShareCode').value = '';
  updateShareRequired();
  if (share.webdav_allow_invalid_certs || share.webdav_file_name !== $('gateDavFile').placeholder) $('gateDavFile').closest('details').open = true;
  const ready = !share.webdav_username || Boolean($('gateDavPwd').value);
  $('gateFeedback').textContent = [tr('shareRestored',{name:share.name}), !ready && tr('shareRestoredNoPassword'),
    share.webdav_allow_invalid_certs && tr('shareRestoredInsecure')].filter(Boolean).join(' · ');
  if (!ready) $('gateDavPwd').focus();
  return ready;
}

async function restoreGateShare() {
  const controls = ['btnGateDavRestore','btnGateSubmit','btnGateTest','btnGateBack','gateMode'].map($);
  if (controls.some(el => el.disabled)) return false;
  $('gateError').classList.add('hidden');
  controls.forEach(el => { el.disabled = true; });
  try { return await restoreShareCode(); }
  catch (error) { showGateError(error); }
  finally { controls.forEach(el => { el.disabled = false; }); }
  return false;
}

async function submitVaultGate(event) {
  event.preventDefault();
  const submit = $('btnGateSubmit');
  if (submit.disabled || $('btnGateTest').disabled) return;
  const mode = $('gateMode').value;
  let id = mode;
  const pass = $('gatePwd').value;
  const create = !$('gatePwdConfirm').disabled;
  const controls = [submit,$('gateMode'),$('btnGateImport'),$('btnGateBack'),$('btnGateTest'),$('btnGateDavRestore')];
  $('gateError').classList.add('hidden');
  try {
    if (create && [...pass].length < 4) throw new Error(tr('passwordMin4'));
    if (create && pass !== $('gatePwdConfirm').value) throw new Error(tr('passwordMismatch'));
    controls.forEach(el => { el.disabled = true; });
    if (gateShareCode() && !await restoreShareCode()) return;
    const credentials = { masterPassword:pass, rememberKeychain:state.gateRemember };
    let data;
    if (isNewWebDav()) {
      const result = await invoke('vault_webdav_login', { ...credentials, name:$('gateDavName').value.trim(), input:gateConnectionInput(), create });
      id = result.profile.id;
      saveProfileView(result.profile);
      data = result.vault_data;
    } else {
      data = create ? await invoke('vault_create', credentials) : await unlockExistingVault(mode, credentials);
    }
    state.gateVisible = false;
    state.activeVault = id;
    state.activeGroup = null;
    state.activeNav = 'hosts';
    for (const field of ['gatePwd','gatePwdConfirm','gateDavPwd']) $(field).value = '';
    applyVaultData(data,id);
    if (typeof refreshBiometricStatus === 'function') refreshBiometricStatus();
  } catch (error) {
    showGateError(error);
  } finally { controls.forEach(el => { el.disabled = false; }); }
}

function deviceIcon(name) {
  const paths = {
    bolt: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
    pc: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8m-4-4v4"/>',
    cloud: '<path d="M17.5 19H7a5 5 0 1 1 1.2-9.86A6 6 0 0 1 19.5 11 4 4 0 0 1 17.5 19z"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    folder: '<path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    chev: '<path d="m9 6 6 6-6 6"/>',
    down: '<path d="m7 10 5 5 5-5"/>',
    arrow: '<path d="M5 12h14m-6-6 6 6-6 6"/>',
    auto: '<path d="M4 12a8 8 0 0 1 13.7-5.6L20 8"/><path d="M20 4v4h-4"/><path d="M20 12a8 8 0 0 1-13.7 5.6L4 16"/><path d="M4 20v-4h4"/>',
  };
  return `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true">${paths[name]}</svg>`;
}

function deviceProtocolIcon(protocol) {
  return deviceIcon(protocol === 'mist_stream' ? 'bolt' : protocol === 'auto' ? 'auto' : 'pc');
}

function selectVault(id, group = null) {
  state.activeNav = 'hosts';
  state.activeVault = id;
  state.activeGroup = group;
  state.inlineUnlockVault = null;
  if (group) state.expandedVaults.add(id);
  renderVaultWorkspace();
}

function renderSidebarGroups() {
  const active = (id, group = null) => state.activeNav === 'hosts' && state.activeVault === id && state.activeGroup === group;
  $('navHostCount').textContent = unlockedVaults().reduce((count, vault) => count + vault.data.hosts.length, 0);
  $('groupNavList').innerHTML = [...state.vaults.values()].map((vault) => {
    const id = escapeHtml(vault.id);
    const name = escapeHtml(vault.name);
    const icon = deviceIcon(!vault.data && vault.status.exists ? 'lock' : vault.config ? 'cloud' : 'pc');
    const expanded = state.expandedVaults.has(vault.id);
    const groups = [...sortGroups(vault), { id: UNGROUPED, name: tr('ungrouped') }];
    const current = active(vault.id) ? ' active" aria-current="page' : '';
    const children = expanded && vault.data ? groups.map((group) => {
      const total = vault.data.hosts.filter((host) => (host.group_id || UNGROUPED) === group.id).length;
      const selected = active(vault.id, group.id) ? ' active" aria-current="page' : '';
      return `<button class="nav-item${selected}" type="button" data-vault="${id}" data-group="${escapeHtml(group.id)}"><span class="nav-left">${deviceIcon('folder')}<span>${escapeHtml(group.name)}</span></span><span class="nav-count">${total}</span></button>`;
    }).join('') : '';
    return `<div class="vault-tree-branch">
      <button class="nav-item${current}" type="button" data-vault="${id}"><span class="nav-left">${icon}<span title="${name}">${name}</span></span>${vault.data ? `<span class="nav-count">${vault.data.hosts.length}</span>` : ''}</button>
      ${vault.data ? `<button type="button" class="vault-tree-toggle" data-collapse-vault="${id}" aria-expanded="${expanded}" aria-label="${escapeHtml(tr(expanded ? 'collapse' : 'expand'))} ${name}">${deviceIcon('down')}</button>` : ''}
    </div>${children ? `<div class="vault-tree-children">${children}</div>` : ''}`;
  }).join('');
}

function visibleSavedDevices() {
  const selected = getVault(state.activeVault);
  return (selected ? [selected] : unlockedVaults()).flatMap((vault) => (vault.data?.hosts || [])
    .filter((host) => !state.activeGroup || (host.group_id || UNGROUPED) === state.activeGroup)
    .map((host) => ({ ...host, vault_id: vault.id })));
}

function deviceAddressMatches(host, protocol, address, port = null) {
  const stored = hostAddresses(host)[protocol];
  if (protocol === 'mist_stream') {
    return stored.replace(/[\s-]/g, '').toLowerCase() === address.replace(/[\s-]/g, '').toLowerCase();
  }
  return stored.replace(/^\[|\]$/g, '').toLowerCase() === address.toLowerCase() && (!port || (host.port || 3389) === port);
}

function matchQuickSavedHost(query, parsed) {
  const selected = visibleSavedDevices();
  if (!/^(?:rdp|ms|mist):\/\//i.test(query)) {
    const names = selected.filter((host) => host.name.toLocaleLowerCase() === query.toLocaleLowerCase());
    if (names.length === 1) return { host: names[0], protocol: names[0].protocol || 'rdp' };
  }
  if (!parsed) return null;
  const addresses = selected.filter((host) => deviceAddressMatches(host, parsed.protocol, parsed.address, parsed.port));
  return addresses.length === 1 ? { host: addresses[0], protocol: parsed.protocol } : null;
}

function deviceSearchMatches(host, group, query) {
  if (!query) return true;
  const raw = query.replace(/^(?:rdp|ms|mist):\/\//i, '').toLocaleLowerCase();
  const values = hostAddresses(host);
  const text = [host.name, group, values.rdp, formatDeviceAddress(values.rdp, 'rdp', host.port)].join(' ').toLocaleLowerCase();
  return text.includes(raw) || values.mist_stream.toLowerCase().includes(raw.replace(/[\s-]/g, ''));
}

function isDeviceOnline(host) {
  return [...state.sessions.values()].some((session) => session.state === 'connected'
    && session.params.host_id === host.id && (session.params.vault_id || LOCAL_VAULT) === host.vault_id)
    || (typeof mistState !== 'undefined' && [...mistState.sessions.values()].some((session) => session.state === 'connected'
      && session.meta.host_id === host.id && (session.meta.vault_id || LOCAL_VAULT) === host.vault_id));
}

function lastDeviceSession(host, recent) {
  return recent.find((item) =>
    (item.hostId === host.id && (item.vaultId || LOCAL_VAULT) === host.vault_id)
    || (!item.hostId && deviceAddressMatches(host, item.protocol, item.target, item.port)));
}

function renderDeviceRow(host, options = {}) {
  const { group = '', lastUsedAt, recentIndex } = options;
  const recent = recentIndex !== undefined;
  const protocol = host.protocol || 'rdp';
  const secondaryProtocol = otherDeviceProtocol(protocol);
  const addresses = hostAddresses(host);
  const primary = escapeHtml(formatDeviceAddress(addresses[protocol], protocol, host.port));
  const secondary = escapeHtml(formatDeviceAddress(addresses[secondaryProtocol], secondaryProtocol, host.port));
  const action = (name, key) => `<button type="button" data-host-action="${name}">${escapeHtml(tr(key))}</button>`;
  const actions = recent
    ? `${!host.id && unlockedVaults().length ? action('save', 'saveToVault') : ''}${action('remove', 'removeRecent')}`
    : `${secondary ? action('swap', 'swapProtocols') : ''}${action('edit', 'edit')}${action('delete', 'delete')}`;
  const owner = escapeHtml(host.vault_id);
  const id = escapeHtml(host.id);
  return `<article class="device-row"${recent ? ` data-recent-idx="${recentIndex}"` : ''} data-host-card="${id}" data-owner="${owner}">
    <div class="device-who"><span class="device-dot${host.id && isDeviceOnline(host) ? ' online' : ''}" aria-hidden="true"></span><span class="device-name" title="${escapeHtml(host.name)}">${escapeHtml(host.name)}</span>${group ? `<span class="device-tag" title="${escapeHtml(group)}">#${escapeHtml(group)}</span>` : ''}</div>
    <div class="device-address mono">
      <span class="device-primary" title="${primary}">${deviceProtocolIcon(protocol)}<span>${primary}</span></span>
      ${secondary ? `<button class="device-secondary" type="button" data-host-action="secondary" title="${escapeHtml(tr(secondaryProtocol === 'rdp' ? 'rdpLabel' : 'mistStreamLabel'))} · ${secondary}">${deviceProtocolIcon(secondaryProtocol)}<span>${secondary}</span>${deviceIcon('arrow')}</button>` : ''}
    </div>
    <div class="device-end"><span class="device-time">${lastUsedAt ? escapeHtml(formatRelativeTime(lastUsedAt)) : '—'}</span>
      <div class="device-ops">
        <button class="device-connect" type="button" data-host-action="connect">${escapeHtml(tr('connect'))}</button>
        ${actions ? `<details class="device-menu"><summary class="device-more" aria-label="${escapeHtml(tr('deviceActions'))}">⋯</summary><div class="device-menu-actions">${actions}</div></details>` : ''}
      </div>
    </div>
  </article>`;
}

function renderLockedDeviceSource(vault) {
  const id = escapeHtml(vault.id);
  const active = state.inlineUnlockVault === vault.id;
  const label = escapeHtml(tr(vault.status.exists ? 'unlock' : 'createVault'));
  const status = vault.status.exists ? ' · ' + escapeHtml(tr('lockedState')) : '';
  return `<div class="device-locked">${deviceIcon('lock')}<span>${escapeHtml(vault.name)}${status}</span><button type="button" data-unlock-vault="${id}" aria-expanded="${active}">${label}${deviceIcon('chev')}</button></div>${
    active ? `<form class="device-unlock" data-inline-unlock="${id}">
      <input name="password" type="password" autocomplete="current-password" required placeholder="${escapeHtml(tr('vaultPassword'))}" aria-label="${escapeHtml(tr('vaultPassword'))}">
      <button class="btn btn-sm" type="submit">${escapeHtml(tr('unlock'))}</button>
      <span class="device-unlock-error" role="alert"></span>
    </form>` : ''}`;
}

function savedRecentHost(item) {
  if (item.hostId) {
    const vaultId = item.vaultId || LOCAL_VAULT;
    const host = hostById(vaultId, item.hostId);
    if (host) return { ...host, vault_id: vaultId };
  }
  return null;
}

function recentDevice(item, saved) {
  return saved || { name: item.label, protocol: item.protocol, address: item.target, port: item.port, vault_id: item.vaultId || LOCAL_VAULT };
}

function renderHosts() {
  if (appGate.locked || state.activeNav === 'settings' || state.activeNav === 'lan') return;
  const selected = getVault(state.activeVault);
  const open = Boolean(selected?.data);
  if (open && state.activeGroup && state.activeGroup !== UNGROUPED && !selected.data.groups.some((group) => group.id === state.activeGroup)) {
    state.activeGroup = null;
  }
  const group = selected?.data?.groups.find((candidate) => candidate.id === state.activeGroup);
  const groupName = group?.name || (state.activeGroup === UNGROUPED ? tr('ungrouped') : '');
  const recentOnly = state.activeNav === 'recent';
  const recent = loadRecentSessions();
  const query = $('quickAddr').value.trim();
  const saved = visibleSavedDevices();
  const sources = selected ? [selected] : [...state.vaults.values()];
  const grid = $('hostGrid');
  const existingForm = grid.querySelector('form[data-inline-unlock]');
  const focused = existingForm?.contains(document.activeElement) ? document.activeElement : null;
  $('hostsTitle').textContent = recentOnly ? tr('recentSessions') : groupName || selected?.name || tr('allDevices');
  $('hostsCaption').textContent = selected?.data ? tr('hostCount', { count: saved.length }) : '';
  const buttons = {
    btnNewGroup: open, btnRenameGroup: Boolean(group), btnDeleteGroup: Boolean(group),
    btnNewHost: unlockedVaults().length > 0, btnUnlockVault: Boolean(selected && !open && !selected.config),
    btnLockVault: open, btnSidebarSync: open && Boolean(selected.config),
    btnClearRecent: recentOnly && recent.length > 0,
  };
  for (const [id, show] of Object.entries(buttons)) $(id)?.classList.toggle('hidden', !show);
  $('btnSidebarSync').disabled = Boolean(selected?.syncRunning);

  let html;
  if (recentOnly) {
    const displayed = new Set();
    html = recent.map((item, index) => {
      const vaultId = item.vaultId || LOCAL_VAULT;
      if (item.hostId && !getVault(vaultId)?.data) return '';
      const host = savedRecentHost(item);
      const key = host ? `${vaultId}:${host.id}` : item.key;
      const row = recentDevice(item, host);
      if (!deviceSearchMatches(row, '', query) || displayed.has(key)) return '';
      displayed.add(key);
      return renderDeviceRow(row, { lastUsedAt: item.lastUsedAt, recentIndex: index });
    }).join('');
  } else {
    html = sources.map((vault) => {
      if (!vault.data) return (vault.status.exists || selected) && (!query || selected) ? renderLockedDeviceSource(vault) : '';
      const groups = new Map(vault.data.groups.map((entry) => [entry.id, entry.name]));
      const rows = saved.filter((host) => host.vault_id === vault.id).map((host) => {
        const label = groups.get(host.group_id) || '';
        if (!deviceSearchMatches(host, label, query)) return '';
        return renderDeviceRow(host, { group: label, lastUsedAt: lastDeviceSession(host, recent)?.lastUsedAt });
      }).join('');
      if (!rows) return '';
      return `${!selected ? `<div class="device-group"><strong>${escapeHtml(vault.name)}</strong></div>` : ''}${rows}`;
    }).join('');
  }
  grid.innerHTML = html;
  if (existingForm?.dataset.inlineUnlock === state.inlineUnlockVault) {
    const replacement = grid.querySelector('form[data-inline-unlock]');
    if (replacement) {
      replacement.replaceWith(existingForm);
      focused?.focus();
    }
  }
  $('hostEmpty').classList.toggle('hidden', Boolean(html));
  $('hostEmpty').textContent = tr(query ? 'noMatchingDevices' : recentOnly ? 'noRecentSessions' : 'noHostsYet');
}

function renderVaultWorkspace() {
  renderVaultGate();
  if (appGate.locked) return;
  updateNavPanels();
  renderHosts();
  if (typeof renderLanHosts === 'function') renderLanHosts();
  renderSidebarGroups();
  renderVaultSettings();
}

function renderVaultSettings() {
  const owner = settingsOwner();
  if (!owner) return;
  const picker = $('settingsVault');
  picker.replaceChildren(...unlockedVaults().map(v => new Option(v.name,v.id)));
  picker.value = owner.id;
  $('settingsVaultPath').textContent = owner.status.vault_path;
  setSwitchState($('toggleRememberKeychain'), Boolean(owner.data.remember_keychain));
  setSwitchState($('toggleMacCmd'), owner.data.settings.mac_cmd_to_ctrl);
  setSwitchState($('toggleSelfSigned'), owner.data.settings.accept_self_signed_tls);
  $('btnImportVault').hidden = owner.id !== LOCAL_VAULT;
  $('vaultPasswordRemoteHint').classList.toggle('hidden', owner.id === LOCAL_VAULT);
  $('webdavList').innerHTML = [...state.vaults.values()].filter(v => v.config).map(v => {
    const cfg = v.config;
    const address = `${cfg.webdav_url.replace(/\/+$/,'')}/${cfg.webdav_file_name}`;
    const status = v.syncRunning ? tr('syncing') : v.syncError || (cfg.last_sync_status && v.data ? cfg.last_sync_status : v.data ? tr('unlockedState') : tr('lockedState'));
    return `<div class="webdav-row" data-profile="${escapeHtml(v.id)}"><div><strong>${escapeHtml(v.name)}</strong><div class="vault-caption vault-mono">${escapeHtml(address)}</div><div class="vault-caption" role="status">${escapeHtml(v.testResult || status)}</div></div><div class="vault-actions">
      <button class="btn btn-sm" data-profile-action="test"${v.testRunning?' disabled':''}>${tr('testConnection')}</button><button class="btn btn-sm" data-profile-action="edit">${tr('edit')}</button>
      <button class="btn btn-sm" data-profile-action="share">${tr('share')}</button>
      ${v.data ? `<button class="btn btn-sm" data-profile-action="sync"${v.syncRunning?' disabled':''}>${tr('syncNow')}</button>` : ''}
      <button class="btn btn-sm" data-profile-action="${v.data?'lock':'unlock'}">${v.data?tr('lock'):tr('unlock')}</button></div></div>`;
  }).join('') || `<p class="vault-caption">${tr('noWebdavVaults')}</p>`;
}

let editDavOriginal = null;
let editDavBusy = false;
let editDavPendingConfirm = null;

function editDavUrlKey(value) {
  return String(value || '').trim().replace(/\/+$/, '');
}

function editDavReusesSavedPassword() {
  const original = editDavOriginal;
  if (!original) return false;
  return editDavUrlKey($('editDavUrl').value) === editDavUrlKey(original.webdav_url)
    && $('editDavUser').value.trim() === String(original.webdav_username || '').trim()
    && $('editDavInsecure').checked === Boolean(original.webdav_allow_invalid_certs);
}

function updateEditDavPasswordHint() {
  const saved = Boolean(editDavOriginal?.has_webdav_password);
  $('editDavPwd').placeholder = !saved || $('editDavForget').checked
    ? tr('optional')
    : tr(editDavReusesSavedPassword() ? 'passwordSavedKeep' : 'passwordReenterRequired');
}

function hideEditDavUploadConfirm() {
  editDavPendingConfirm = null;
  $('editDavUploadConfirm').classList.add('hidden');
  if (!editDavBusy) $('btnEditDavSave').disabled = false;
}

function showEditDavConfirm(status) {
  editDavPendingConfirm = status;
  const merge = status === 'merge';
  $('editDavUploadText').textContent = tr(merge ? 'mergeDifferentVault' : 'missingRemoteVault');
  $('btnEditDavUploadConfirm').textContent = tr(merge ? 'mergeAndSwitch' : 'uploadVaultAndSwitch');
  $('editDavUploadConfirm').classList.remove('hidden');
  $('btnEditDavSave').disabled = true;
}

function setEditDavBusy(busy) {
  editDavBusy = busy;
  for (const id of ['btnEditDavSave','btnEditDavCancel','btnEditDavTest','btnEditDavUploadConfirm','btnEditDavUploadCancel']) $(id).disabled = busy;
  if (!busy) $('btnEditDavSave').disabled = !$('editDavUploadConfirm').classList.contains('hidden');
}

function onEditDavFieldChange() {
  updateEditDavPasswordHint();
  if (!$('editDavUploadConfirm').classList.contains('hidden')) hideEditDavUploadConfirm();
}

function openWebDavEditor(vault) {
  const cfg = vault.config;
  const dialog = $('webdavDialog');
  dialog.dataset.vault = vault.id;
  editDavOriginal = cfg;
  editDavBusy = false;
  $('editDavName').value = vault.name;
  $('editDavUrl').value = cfg.webdav_url;
  $('editDavFile').value = cfg.webdav_file_name;
  $('editDavUser').value = cfg.webdav_username;
  $('editDavPwd').value = '';
  $('editDavForget').checked = false;
  $('editDavInsecure').checked = cfg.webdav_allow_invalid_certs;
  $('editDavFeedback').textContent = '';
  editDavPendingConfirm = null;
  $('editDavUploadConfirm').classList.add('hidden');
  updateEditDavPasswordHint();
  setEditDavBusy(false);
  dialog.showModal();
  setModalOpenFlag(true);
  $('editDavName').focus();
}

function openWebDavShare(vault) {
  const cfg = vault.config;
  const dialog = $('webdavShareDialog');
  const unlocked = Boolean(vault.data);
  dialog.dataset.vault = vault.id;
  $('webdavShareName').textContent = vault.name;
  $('webdavShareTarget').textContent = `${cfg.webdav_url}/${cfg.webdav_file_name}`;
  $('webdavSharePwd').checked = cfg.has_webdav_password;
  $('webdavSharePwd').disabled = !cfg.has_webdav_password;
  $('webdavShareLocked').classList.toggle('hidden', unlocked);
  $('btnWebdavShareUnlock').classList.toggle('hidden', unlocked);
  $('webdavShareBody').classList.toggle('hidden', !unlocked);
  $('btnWebdavShareCopy').classList.toggle('hidden', !unlocked);
  dialog.showModal();
  setModalOpenFlag(true);
  if (unlocked) refreshShareCode();
}

let shareRequest = 0;

function clearShareCode() {
  shareRequest += 1;
  $('webdavShareCode').value = '';
  $('btnWebdavShareCopy').disabled = true;
  $('webdavShareError').classList.add('hidden');
}

async function refreshShareCode() {
  clearShareCode();
  const request = shareRequest;
  try {
    const code = await invoke('export_webdav_share_code',{ vaultId:$('webdavShareDialog').dataset.vault, includeWebdavPassword:$('webdavSharePwd').checked });
    if (request !== shareRequest) return;
    $('webdavShareCode').value = code;
    $('btnWebdavShareCopy').disabled = false;
  } catch (error) {
    if (request !== shareRequest) return;
    $('webdavShareError').textContent = String(error);
    $('webdavShareError').classList.remove('hidden');
  }
}

function editConnectionInput() {
  return { mode:'webdav', webdav_url:$('editDavUrl').value.trim(), webdav_file_name:$('editDavFile').value.trim(),
    webdav_username:$('editDavUser').value.trim(), webdav_password:$('editDavPwd').value || null,
    clear_webdav_password:$('editDavForget').checked, webdav_allow_invalid_certs:$('editDavInsecure').checked };
}

async function saveWebDavEdit(confirmed) {
  if (editDavBusy) return;
  const dialog = $('webdavDialog');
  const vault = getVault(dialog.dataset.vault);
  if (!vault) return;
  setEditDavBusy(true);
  $('editDavFeedback').textContent = '';
  let outcome = 'error';
  try {
    const result = await invoke('sync_save_config',{
      vaultId:vault.id, name:$('editDavName').value, input:editConnectionInput(), confirm:confirmed || null,
    });
    if (result?.status === 'missing_remote' || result?.status === 'different_vault') { outcome = result.status; return; }
    if (result?.status !== 'saved' || !result.profile) throw new Error(tr('saveFailed'));
    const previousTarget = `${vault.config?.webdav_url || ''}\n${vault.config?.webdav_file_name || ''}`;
    const nextTarget = `${result.profile.config?.webdav_url || ''}\n${result.profile.config?.webdav_file_name || ''}`;
    saveProfileView(result.profile);
    if (nextTarget !== previousTarget) {
      vault.syncError = '';
      vault.testResult = '';
      vault.adoptPrompted = false;
    }
    outcome = 'saved';
    dialog.close();
    renderVaultWorkspace();
  } catch (e) {
    $('editDavFeedback').textContent = String(e);
  } finally {
    setEditDavBusy(false);
    if (outcome === 'missing_remote') showEditDavConfirm('upload');
    else if (outcome === 'different_vault') showEditDavConfirm('merge');
  }
}

async function testConnection(button, label, args) {
  if (button.disabled) return;
  button.disabled = true;
  label.textContent = tr('testing');
  try { label.textContent = await invoke('sync_test_connection',args); }
  catch (e) { label.textContent = String(e); }
  finally { button.disabled = false; }
}

async function lockVault(id) {
  const vault = getVault(id);
  if (!vault?.data) return;
  try {
    vault.status = await invoke('vault_lock',vaultArgs(id));
    delete vault.data;
    state.activeGroup = null;
    selectTab('home');
    renderVaultWorkspace();
  } catch (e) { notify(String(e),true); }
}

function updateHostGroupOptions(vaultId, selected) {
  const groups = [...sortGroups(getVault(vaultId)), {id:'',name:tr('ungrouped')}];
  $('hostGroup').replaceChildren(...groups.map(g => new Option(g.name,g.id)));
  $('hostGroup').value = groups.some(g => g.id === selected) ? selected : '';
}

async function updateVaultSetting(property) {
  const owner = settingsOwner();
  if (!owner) return;
  try {
    const settings = { ...owner.data.settings, [property]:!owner.data.settings[property] };
    applyVaultData(await invoke('vault_update_settings',{...vaultArgs(owner.id),settings}),owner.id);
  } catch (e) { notify(String(e),true); }
}

const REMOTE_PASSWORD_CHANGED = /^REMOTE_PASSWORD_CHANGED：/;

function openAdoptDialog(vault) {
  const dialog = $('vaultAdoptDialog');
  if (dialog.open || appGate.locked) return;
  vault.adoptPrompted = true;
  dialog.dataset.vault = vault.id;
  $('vaultAdoptName').textContent = vault.name;
  $('vaultAdoptFeedback').textContent = '';
  dialog.showModal();
  setModalOpenFlag(true);
  $('vaultAdoptPwd').focus();
}

async function runSyncNow(id,{silent=false}={}) {
  const vault = getVault(id);
  if (appGate.locked || !vault?.config || !vault.data || vault.syncRunning) return;
  vault.syncRunning = true;
  if (!silent) renderVaultWorkspace();
  try {
    const result = await invoke('sync_now',{vaultId:id});
    const changed = result.added || result.updated || result.deleted;
    const refresh = !silent || result.local_changed || vault.syncError || vault.config.last_sync_status !== result.config.last_sync_status;
    vault.config = result.config;
    vault.syncError = '';
    vault.adoptPrompted = false;
    if (vault.data && refresh) applyVaultData(result.vault_data,id);
    if (!appGate.locked && (!silent || changed)) notify(vault.name + ' · ' + result.summary);
  } catch (error) {
    const raw = String(error);
    const message = raw.replace(REMOTE_PASSWORD_CHANGED,'');
    if (message !== raw && (!silent || !vault.adoptPrompted)) openAdoptDialog(vault);
    const refresh = !silent || vault.syncError !== message;
    vault.syncError = message;
    if (refresh && vault.data && !appGate.locked) {
      const data = await invoke('vault_get_data',vaultArgs(id)).catch(() => null);
      if (data && vault.data) applyVaultData(data,id);
    }
    if (!silent && !appGate.locked) notify(message,true);
  } finally {
    vault.syncRunning = false;
    if (!silent) renderVaultWorkspace();
  }
}

async function submitInlineVaultUnlock(event) {
  const form = event.target.closest('form[data-inline-unlock]');
  if (!form) return;
  event.preventDefault();
  const button = form.querySelector('button[type="submit"]');
  if (button.disabled) return;
  const id = form.dataset.inlineUnlock;
  const vault = getVault(id);
  if (!vault || vault.data) return;
  const inputs = new FormData(form);
  const credentials = {
    masterPassword: inputs.get('password'),
    rememberKeychain: Boolean(vault.status.remember_keychain),
  };
  const message = form.querySelector('[role="alert"]');
  message.textContent = '';
  button.disabled = true;
  try {
    const data = await unlockExistingVault(id, credentials);
    if (state.inlineUnlockVault === id) state.inlineUnlockVault = null;
    if (form.isConnected) form.reset();
    applyVaultData(data, id);
  } catch (error) {
    message.textContent = error instanceof Error ? error.message : String(error);
  } finally {
    button.disabled = false;
  }
}

function pickRecentRow(row) {
  const index = row.dataset.recentIdx;
  return index === undefined ? null : loadRecentSessions()[Number(index)] || null;
}

function pickDeviceRow(row) {
  const vaultId = row.dataset.owner;
  const host = row.dataset.hostCard ? hostById(vaultId, row.dataset.hostCard) : null;
  return host ? { ...host, vault_id: vaultId } : null;
}

async function handleDeviceClick(event) {
  const unlock = event.target.closest('[data-unlock-vault]');
  if (unlock) {
    const id = unlock.dataset.unlockVault;
    const vault = getVault(id);
    if (!vault?.status.exists) {
      openVaultGate(id);
      return;
    }
    state.inlineUnlockVault = state.inlineUnlockVault === id ? null : id;
    renderHosts();
    if (state.inlineUnlockVault) $('hostGrid').querySelector('form input[name=password]')?.focus();
    else $('hostGrid').querySelector(`[data-unlock-vault="${CSS.escape(id)}"]`)?.focus();
    return;
  }
  const button = event.target.closest('[data-host-action]');
  const row = button?.closest('.device-row');
  if (!row) return;
  const item = pickRecentRow(row);
  const host = pickDeviceRow(row);
  if (!host && !item) return;
  const action = button.dataset.hostAction;
  if (action === 'connect' || action === 'secondary') {
    const target = host || recentDevice(item, null);
    const primary = target.protocol || 'rdp';
    pulseHomeElement(row);
    initiateHostConnect(target, action === 'connect' ? primary : otherDeviceProtocol(primary));
    return;
  }

  if (action === 'edit' && host) {
    button.closest('details')?.removeAttribute('open');
    openHostModal(host);
  } else if (action === 'save' && item) {
    button.closest('details')?.removeAttribute('open');
    openHostModal(null, recentDevice(item, null));
  } else if (action === 'remove' && item) {
    if (host) {
      saveRecentSessions(loadRecentSessions().filter((entry) =>
        entry.hostId !== host.id || (entry.vaultId || LOCAL_VAULT) !== host.vault_id));
      renderHosts();
    } else {
      removeRecentSession(Number(row.dataset.recentIdx));
    }
  } else if (host && (action === 'swap' || action === 'delete')) {
    button.disabled = true;
    try {
      const args = vaultArgs(host.vault_id);
      let data;
      if (action === 'swap') {
        const protocol = otherDeviceProtocol(host.protocol || 'rdp');
        const input = {
          id: host.id, name: host.name,
          address: host.alternate_address, alternate_address: host.address,
          port: host.port, protocol, group_id: host.group_id,
          username: host.username, domain: host.domain, save_password: host.save_password,
          width: host.width, height: host.height, clipboard_enabled: host.clipboard_enabled,
          keyboard_hook_enabled: host.keyboard_hook_enabled, audio_enabled: host.audio_enabled,
          shared_folder: host.shared_folder,
        };
        data = await invoke('vault_save_host', { ...args, input });
      } else {
        data = await invoke('vault_delete_host', { ...args, id: host.id });
      }
      applyVaultData(data, host.vault_id);
      notify(tr(action === 'delete' ? 'hostDeleted' : 'saved'));
    } catch (error) {
      notify(String(error), true);
    } finally {
      button.disabled = false;
    }
  }
}

function connectDeviceOnDoubleClick(event) {
  if (event.target.closest('button, summary')) return;
  const row = event.target.closest('.device-row');
  if (!row) return;
  const item = pickRecentRow(row);
  const host = pickDeviceRow(row) || (item && recentDevice(item, null));
  if (host) {
    pulseHomeElement(row);
    initiateHostConnect(host);
  }
}

async function unlockExistingVault(id, credentials) {
  return id === LOCAL_VAULT
    ? invoke('vault_unlock', credentials)
    : invoke('remote_vault_unlock', { ...credentials, vaultId: id });
}

function wireVaultUi() {
  if (invoke) setInterval(() => {
    if (!appGate.locked) unlockedVaults().filter(v => v.config).forEach(v => runSyncNow(v.id,{silent:true}));
  },10000);
  $('toggleGateRemember').onclick = () => {
    state.gateRemember = !state.gateRemember;
    setSwitchState($('toggleGateRemember'), state.gateRemember);
  };
  $('gateMode').onchange = updateGateMode;
  $('gateForm').onsubmit = submitVaultGate;
  $('btnGateBack').onclick = () => { state.gateVisible = false; renderVaultGate(); };
  if ($('btnGateTouchId')) $('btnGateTouchId').onclick = () => unlockVaultsWithBiometrics();
  $('gateDavShareCode').oninput = updateShareRequired;
  $('btnGateDavRestore').onclick = restoreGateShare;
  $('btnGateTest').onclick = async () => {
    if (gateShareCode() && !await restoreGateShare()) return;
    $('gateMode').disabled = true;
    await testConnection($('btnGateTest'),$('gateFeedback'),{input:gateConnectionInput()});
    $('gateMode').disabled = false;
  };
  $('btnAddWebdav').onclick = () => openVaultGate('webdav');
  $('btnAddSource').onclick = () => openVaultGate('webdav');
  $('btnClearRecent').onclick = clearRecentSessions;
  $('btnUnlockVault').onclick = () => openVaultGate(state.activeVault);
  $('btnLockVault').onclick = () => lockVault(state.activeVault);
  $('btnSidebarSync').onclick = () => runSyncNow(state.activeVault);
  $('groupNavList').onclick = (event) => {
    const button = event.target.closest('button');
    if (button?.dataset.vault) selectVault(button.dataset.vault,button.dataset.group || null);
    const id = button?.dataset.collapseVault;
    if (id) {
      if (state.expandedVaults.has(id)) state.expandedVaults.delete(id);
      else state.expandedVaults.add(id);
      renderSidebarGroups();
      $('groupNavList').querySelector(`[data-collapse-vault="${CSS.escape(id)}"]`)?.focus();
    }
  };
  $('hostGrid').onclick = handleDeviceClick;
  $('hostGrid').onsubmit = submitInlineVaultUnlock;
  $('hostGrid').ondblclick = connectDeviceOnDoubleClick;
  document.addEventListener('click', (event) => {
    $('hostGrid').querySelectorAll('details[open]').forEach((menu) => {
      if (!menu.contains(event.target)) menu.open = false;
    });
  });
  $('hostVault').onchange = () => updateHostGroupOptions($('hostVault').value,'');
  $('settingsVault').onchange = () => { state.settingsVault = $('settingsVault').value; renderVaultSettings(); };
  $('toggleRememberKeychain').onclick = async () => {
    const owner = settingsOwner();
    if (!owner) return;
    try {
      const data = await invoke('vault_set_remember_keychain',{...vaultArgs(owner.id),enabled:!owner.data.remember_keychain});
      applyVaultData(data,owner.id);
      if (typeof refreshBiometricStatus === 'function') refreshBiometricStatus();
    } catch (e) { notify(String(e),true); }
  };
  $('toggleMacCmd').onclick = () => updateVaultSetting('mac_cmd_to_ctrl');
  $('toggleSelfSigned').onclick = () => updateVaultSetting('accept_self_signed_tls');
  $('webdavList').onclick = async (event) => {
    const button = event.target.closest('[data-profile-action]');
    const vault = getVault(button?.closest('[data-profile]')?.dataset.profile);
    if (!vault) return;
    const action = button.dataset.profileAction;
    if (action === 'unlock') openVaultGate(vault.id);
    if (action === 'lock') lockVault(vault.id);
    if (action === 'sync') runSyncNow(vault.id);
    if (action === 'edit') openWebDavEditor(vault);
    if (action === 'share') openWebDavShare(vault);
    if (action === 'test' && !vault.testRunning) {
      vault.testRunning = true;
      vault.testResult = tr('testing');
      renderVaultSettings();
      try { vault.testResult = await invoke('sync_test_connection',{vaultId:vault.id}); }
      catch (e) { vault.testResult = String(e); }
      vault.testRunning = false;
      renderVaultSettings();
    }
  };
  $('vaultPasswordForm').onsubmit = async (event) => {
    event.preventDefault();
    const owner = settingsOwner();
    const button = $('btnVaultPasswordSave');
    if (!owner || button.disabled) return;
    const fields = ['vaultCurrentPassword','vaultNewPassword','vaultNewPasswordConfirm'].map($);
    const [current,next,confirm] = fields.map(field => field.value);
    const feedback = $('vaultPasswordFeedback');
    if (next !== confirm) { feedback.textContent = tr('vaultPasswordMismatch'); return; }
    button.disabled = true;
    feedback.textContent = '';
    try {
      applyVaultData(await invoke('vault_change_password',{...vaultArgs(owner.id),current,next}),owner.id);
      fields.forEach(field => { field.value = ''; });
      owner.syncError = '';
      feedback.textContent = tr('vaultPasswordChanged');
      notify(owner.name + ' · ' + tr('vaultPasswordChanged'));
    } catch (e) { feedback.textContent = String(e); }
    finally { button.disabled = false; }
  };
  const adoptDialog = $('vaultAdoptDialog');
  adoptDialog.onclose = () => { $('vaultAdoptPwd').value = ''; setModalOpenFlag(false); };
  adoptDialog.oncancel = e => { if ($('btnVaultAdoptSave').disabled) e.preventDefault(); };
  $('btnVaultAdoptCancel').onclick = () => { if (!$('btnVaultAdoptSave').disabled) adoptDialog.close(); };
  $('vaultAdoptForm').onsubmit = async (event) => {
    event.preventDefault();
    const button = $('btnVaultAdoptSave');
    const vault = getVault(adoptDialog.dataset.vault);
    if (!vault || button.disabled) return;
    button.disabled = true;
    $('vaultAdoptFeedback').textContent = '';
    try {
      const result = await invoke('remote_vault_adopt_password',{vaultId:vault.id,password:$('vaultAdoptPwd').value});
      Object.assign(vault,{config:result.config,syncError:'',adoptPrompted:false});
      applyVaultData(result.vault_data,vault.id);
      adoptDialog.close();
      notify(vault.name + ' · ' + result.summary);
    } catch (e) { $('vaultAdoptFeedback').textContent = String(e); }
    finally { button.disabled = false; renderVaultWorkspace(); }
  };
  const shareDialog = $('webdavShareDialog');
  shareDialog.onclose = () => { clearShareCode(); setModalOpenFlag(false); };
  $('webdavSharePwd').onchange = refreshShareCode;
  $('btnWebdavShareClose').onclick = () => shareDialog.close();
  $('btnWebdavShareUnlock').onclick = () => { shareDialog.close(); openVaultGate(shareDialog.dataset.vault); };
  $('btnWebdavShareCopy').onclick = async () => {
    try {
      await navigator.clipboard.writeText($('webdavShareCode').value);
      notify(tr('shareCodeCopied'));
    } catch (_) {
      $('webdavShareCode').select();
      notify(tr('shareCodeCopyFailed'),true);
    }
  };
  const dialog = $('webdavDialog');
  dialog.onclose = () => {
    $('editDavPwd').value = '';
    editDavOriginal = null;
    editDavBusy = false;
    editDavPendingConfirm = null;
    $('editDavUploadConfirm').classList.add('hidden');
    setModalOpenFlag(false);
  };
  dialog.oncancel = e => { if (editDavBusy) e.preventDefault(); };
  $('btnEditDavCancel').onclick = () => dialog.close();
  for (const id of ['editDavUrl','editDavUser','editDavInsecure','editDavForget']) {
    $(id).oninput = onEditDavFieldChange;
    $(id).onchange = onEditDavFieldChange;
  }
  for (const id of ['editDavName','editDavFile','editDavPwd']) $(id).oninput = onEditDavFieldChange;
  $('btnEditDavUploadCancel').onclick = hideEditDavUploadConfirm;
  $('btnEditDavUploadConfirm').onclick = () => (editDavPendingConfirm ? saveWebDavEdit(editDavPendingConfirm) : undefined);
  $('btnEditDavTest').onclick = async () => {
    const vault = getVault(dialog.dataset.vault);
    if (!vault || editDavBusy) return;
    editDavBusy = true;
    $('btnEditDavCancel').disabled = true;
    $('btnEditDavSave').disabled = true;
    await testConnection($('btnEditDavTest'),$('editDavFeedback'),{vaultId:vault.id,input:editConnectionInput()});
    editDavBusy = false;
    $('btnEditDavCancel').disabled = false;
    $('btnEditDavSave').disabled = !$('editDavUploadConfirm').classList.contains('hidden');
  };
  $('webdavEditForm').onsubmit = (event) => { event.preventDefault(); saveWebDavEdit(null); };
}
