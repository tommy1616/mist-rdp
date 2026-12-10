// MistStream 120fps Client & Local Windows Host Control UI (v0.5.0 AnyDesk-style)

const RECENT_SESSIONS_KEY = 'mistrdp.recentSessions.v1';
const MAX_RECENT_SESSIONS = 8;

const mistState = {
  quickProto: 'rdp',
  quickProtoManual: false,
  hostStatus: null,
  hostBusy: false,
  pollTimer: null,
  sessions: new Map(),
  pendingSessions: new Map(),
  earlyEvents: new Map(),
  launchingTargets: new Set(),
  pendingRelayPrompt: null,
  activeAuth: null,
};

function getEffectiveDefaultMistRelay(preferredVaultId = null) {
  const candidates = [];
  if (preferredVaultId && typeof getVault === 'function') {
    candidates.push(getVault(preferredVaultId)?.data?.settings?.default_mist_relay);
  }
  if (typeof state !== 'undefined' && state.activeVault && typeof getVault === 'function') {
    candidates.push(getVault(state.activeVault)?.data?.settings?.default_mist_relay);
  }
  if (typeof LOCAL_VAULT !== 'undefined' && typeof getVault === 'function') {
    candidates.push(getVault(LOCAL_VAULT)?.data?.settings?.default_mist_relay);
  }
  if (typeof unlockedVaults === 'function') {
    for (const v of unlockedVaults()) {
      candidates.push(v?.data?.settings?.default_mist_relay);
    }
  }
  if (mistState.hostStatus?.relay) {
    candidates.push(mistState.hostStatus.relay);
  }
  for (const raw of candidates) {
    const trimmed = String(raw || '').trim();
    if (trimmed) return trimmed;
  }
  return '';
}

function setRelayFeedback(el, text, kind = '') {
  if (!el) return;
  el.textContent = text || '';
  el.classList.toggle('ok', kind === 'ok');
  el.classList.toggle('err', kind === 'err');
}

function syncMistRelayHints() {
  const def = getEffectiveDefaultMistRelay();
  const quickEl = $('quickMistRelay');
  if (quickEl) {
    quickEl.placeholder = def ? tr('mistRelayDefaultHint', { relay: def }) : tr('mistRelayPlaceholder');
  }
  const hostEl = $('hostMistRelay');
  if (hostEl) {
    hostEl.placeholder = def ? tr('mistRelayFollowDefault', { relay: def }) : tr('mistRelayPlaceholder');
  }
  const dlgEl = $('mistDlgRelay');
  if (dlgEl) {
    dlgEl.placeholder = def ? tr('mistRelayDefaultHint', { relay: def }) : tr('mistRelayPlaceholder');
  }
}

async function saveDefaultMistRelay(relay, preferredVaultId = null) {
  if (!invoke || typeof unlockedVaults !== 'function') return false;
  const trimmed = String(relay || '').trim();
  const owner = (preferredVaultId && getVault(preferredVaultId)?.data ? getVault(preferredVaultId) : null)
    || (typeof settingsOwner === 'function' ? settingsOwner() : null)
    || getVault(LOCAL_VAULT)
    || unlockedVaults()[0];
  if (!owner?.data) return false;
  const settings = { ...owner.data.settings, default_mist_relay: trimmed };
  const data = await invoke('vault_update_settings', { ...vaultArgs(owner.id), settings });
  applyVaultData(data, owner.id);
  syncMistRelayHints();
  return true;
}

async function testMistRelay(inputEl, btnEl, feedbackEl) {
  if (!invoke || !btnEl || btnEl.disabled) return false;
  let relay = String(inputEl?.value || '').trim();
  if (!relay && btnEl.dataset.fallbackDefault === '1') {
    relay = getEffectiveDefaultMistRelay($('hostVault')?.value || null);
  }
  if (!relay) {
    setRelayFeedback(feedbackEl, tr('mistRelayEnterFirst'), 'err');
    inputEl?.focus();
    return false;
  }
  btnEl.disabled = true;
  setRelayFeedback(feedbackEl, tr('mistRelayTesting'));
  try {
    const res = await invoke('mist_test_relay', { relay });
    setRelayFeedback(
      feedbackEl,
      tr('mistRelayTestOk', { addr: res.resolved_addr || res.address, rtt: res.rtt_ms }),
      'ok',
    );
    return true;
  } catch (err) {
    setRelayFeedback(feedbackEl, tr('mistRelayTestFail', { error: String(err) }), 'err');
    return false;
  } finally {
    btnEl.disabled = false;
  }
}

function openMistRelayPrompt(req) {
  const dlg = $('mistRelayPromptDialog');
  if (!dlg) {
    notify(tr('mistRelayEnterFirst'), true);
    return;
  }
  mistState.pendingRelayPrompt = { ...req };
  const input = $('mistPromptRelay');
  if (input) input.value = getEffectiveDefaultMistRelay(req.vault_id || null);
  setRelayFeedback($('mistPromptRelayFeedback'), '');
  const canSaveDefault = typeof unlockedVaults === 'function' && unlockedVaults().length > 0;
  $('mistPromptSaveDefaultWrap')?.classList.toggle('hidden', !canSaveDefault);
  const chk = $('mistPromptSaveDefault');
  if (chk) chk.checked = canSaveDefault;
  if (!dlg.open) {
    dlg.showModal();
    setModalOpenFlag(true);
  }
  setTimeout(() => input?.focus(), 20);
}

function hasOpenModalOrDialog() {
  if (state.modalOpen || appGate.locked || state.gateVisible) return true;
  if (typeof unlockedVaults === 'function' && unlockedVaults().length === 0) return true;
  if (document.querySelector('dialog[open]')) return true;
  if (document.querySelector('.modal-backdrop.open')) return true;
  return false;
}

function syncMistEmbedLayout() {
  if (!invoke || state.platform !== 'windows') return;
  const tab = state.tabs.find((t) => t.id === state.activeTabId);
  const isMistTab = tab?.type === 'mist_stream';
  const sess = isMistTab ? mistState.sessions.get(tab.id) : null;
  const suppressed = hasOpenModalOrDialog() || !isMistTab || !sess || sess.state !== 'connected';
  const titlebar = document.querySelector('.titlebar');
  const topInsetCss = state.isFullscreen ? 0 : Math.round(titlebar?.getBoundingClientRect().height || 44);
  invoke('mist_sync_embed_layout', {
    activeSessionId: isMistTab ? tab.id : null,
    topInsetCss,
    suppressed,
  }).catch(() => {});
}

function renderActiveMistStage(sid) {
  const sess = mistState.sessions.get(sid);
  const overlay = $('mistStageOverlay');
  if (!overlay) return;
  if (!sess) {
    overlay.classList.add('hidden');
    return;
  }

  const isWindows = state.platform === 'windows';
  if (sess.state === 'connected' && isWindows) {
    overlay.classList.add('hidden');
    return;
  }

  overlay.classList.remove('hidden');
  const isBusy = sess.state === 'connecting' || sess.state === 'reconnecting';
  const isError = sess.state === 'error';
  $('mistStageSpinner')?.classList.toggle('hidden', !isBusy);
  $('btnMistStageRetry')?.classList.toggle('hidden', !isError);

  const titleEl = $('mistStageTitle');
  const msgEl = $('mistStageMsg');
  if (titleEl) {
    if (sess.state === 'connected') {
      titleEl.textContent = sess.label || 'MistStream';
    } else if (sess.state === 'reconnecting') {
      titleEl.textContent = tr('connecting2');
    } else if (isError) {
      titleEl.textContent = tr('connectionLost');
    } else {
      titleEl.textContent = tr('connecting2');
    }
  }
  if (msgEl) {
    if (sess.state === 'connected') {
      msgEl.textContent = tr('mistExternalWindowHint');
    } else {
      msgEl.textContent = sess.message || sess.targetDisplay || '';
    }
  }
}

function closeMistTab(sid, sendDisconnect = true) {
  if (!sid) return;
  const hadSession = mistState.sessions.has(sid);
  const tabIdx = state.tabs.findIndex((t) => t.id === sid && t.type === 'mist_stream');
  if (!hadSession && tabIdx < 0) return;

  if (typeof markAppActivity === 'function') markAppActivity();
  if (mistState.activeAuth?.sessionId === sid) {
    closeMistAuthDialog(sid);
  }
  if (sendDisconnect && hadSession) {
    invoke?.('mist_disconnect_session', { sessionId: sid }).catch(() => {});
  }
  mistState.sessions.delete(sid);
  mistState.pendingSessions.delete(sid);
  mistState.earlyEvents.delete(sid);

  if (tabIdx >= 0) {
    state.tabs.splice(tabIdx, 1);
  }
  if (state.activeTabId === sid) {
    const nextTab = state.tabs[Math.max(0, Math.min(tabIdx - 1, state.tabs.length - 1))];
    selectTab(nextTab ? nextTab.id : 'home');
  } else {
    renderTabs();
    syncMistEmbedLayout();
  }
}

function retryMistTab(sid) {
  const sess = mistState.sessions.get(sid);
  if (!sess?.req) return;
  const req = { ...sess.req };
  closeMistTab(sid, true);
  launchMistConnect(req);
}

function normalizeMistDigits(raw) {
  return String(raw || '').replace(/[\s\-_]/g, '');
}

function isMistDeviceIdInput(raw) {
  const s = normalizeMistDigits(raw);
  return /^\d{8}$/.test(s) || /^\d{6}$/.test(s);
}

function isMistDirectInput(raw) {
  return /^mist:\/\//i.test(raw) || /^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(raw)
    || /^\[[\da-f:%]+\]:\d+$/i.test(raw);
}

function formatMistDeviceId(raw) {
  if (!isMistDeviceIdInput(raw)) return String(raw || '');
  const digits = normalizeMistDigits(raw);
  if (digits.length === 8) return `${digits.slice(0, 4)} ${digits.slice(4)}`;
  if (digits.length === 6) return `${digits.slice(0, 3)} ${digits.slice(3)}`;
  return String(raw || '');
}

function setQuickProto(proto, manual = false) {
  mistState.quickProto = proto === 'mist_stream' ? 'mist_stream' : 'rdp';
  if (manual) mistState.quickProtoManual = true;
  const isMist = mistState.quickProto === 'mist_stream';
  document.querySelectorAll('#quickProtoToggle [data-proto]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.proto === mistState.quickProto);
  });
  $('quickSep')?.classList.toggle('hidden', isMist);
  $('quickPort')?.classList.toggle('hidden', isMist);
  $('quickRes')?.classList.toggle('hidden', isMist);
  $('quickMistRelay')?.classList.toggle('hidden', !isMist);
  const addr = $('quickAddr');
  if (addr) {
    addr.placeholder = isMist ? tr('mistIdOrDirect') : tr('hostIpDomain');
  }
}

function autoDetectQuickProto(val) {
  const trimmed = String(val || '').trim();
  if (!trimmed) {
    mistState.quickProtoManual = false;
    return;
  }
  if (isMistDeviceIdInput(trimmed) || /^mist:\/\//i.test(trimmed)) {
    setQuickProto('mist_stream');
  } else if (!mistState.quickProtoManual) {
    setQuickProto(isMistDirectInput(trimmed) ? 'mist_stream' : 'rdp');
  }
}

// ── Interactive Post-Connect Auth Dialog (#mistAuthDialog) ──────────────────

function clearMistAuthTimer() {
  if (mistState.activeAuth?.timerId) {
    clearInterval(mistState.activeAuth.timerId);
    mistState.activeAuth.timerId = null;
  }
}

function startMistAuthCountdown(secs) {
  clearMistAuthTimer();
  const auth = mistState.activeAuth;
  if (!auth || !secs || secs <= 0) {
    $('mistAuthCountdown')?.classList.add('hidden');
    return;
  }
  auth.remainingSecs = secs;
  const update = () => {
    const el = $('mistAuthCountdown');
    if (!el || !mistState.activeAuth) return;
    el.textContent = tr('mistAuthCountdown', { secs: Math.max(0, auth.remainingSecs) });
    el.classList.remove('hidden');
  };
  update();
  auth.timerId = setInterval(() => {
    if (!mistState.activeAuth) {
      clearMistAuthTimer();
      return;
    }
    auth.remainingSecs = Math.max(0, auth.remainingSecs - 1);
    update();
    if (auth.remainingSecs <= 0) clearMistAuthTimer();
  }, 1000);
}

function openMistAuthDialog(sessionId, meta) {
  clearMistAuthTimer();
  const dlg = $('mistAuthDialog');
  if (!dlg) return;

  const targetDisp = meta.targetDisplay || formatMistDeviceId(meta.target || '');
  mistState.activeAuth = {
    sessionId,
    target: meta.target || '',
    targetDisplay: targetDisp,
    label: meta.label || targetDisp || 'MistStream',
    hostId: meta.host_id || null,
    vaultId: meta.vault_id || null,
    relay: meta.relay || null,
    timerId: null,
    remainingSecs: 0,
    submittedPwd: null,
    submittedUnlock: null,
    wantRemember: false,
    closingInternally: false,
  };

  $('mistAuthTitle').textContent = mistState.activeAuth.label;
  $('mistAuthTarget').textContent = targetDisp;
  $('mistAuthBadge').textContent = tr('connecting');
  $('mistAuthBadge').className = 'mist-badge warn';
  $('mistAuthStatusMsg').textContent = tr('mistAuthConnecting');
  $('mistAuthSpinner').classList.remove('hidden');
  $('mistAuthWaitRow').classList.remove('hidden');
  $('mistAuthCountdown').classList.add('hidden');
  $('mistAuthPwdWrap').classList.add('hidden');
  $('mistAuthUnlockWrap').classList.add('hidden');
  $('mistAuthRememberWrap').classList.add('hidden');
  $('btnMistAuthSubmit').classList.add('hidden');
  $('btnMistAuthSubmit').disabled = false;
  $('mistAuthPwd').value = '';
  $('mistAuthPwd').disabled = false;
  $('mistAuthUnlock').value = '';
  $('mistAuthUnlock').disabled = false;
  $('mistAuthRemember').checked = Boolean(meta.host_id);
  $('mistAuthError').textContent = '';
  $('mistAuthError').classList.add('hidden');

  if (!dlg.open) {
    dlg.showModal();
    setModalOpenFlag(true);
  }
}

function closeMistAuthDialog(sessionId = null) {
  if (sessionId && mistState.activeAuth && mistState.activeAuth.sessionId !== sessionId) {
    return;
  }
  clearMistAuthTimer();
  const dlg = $('mistAuthDialog');
  if (mistState.activeAuth) {
    mistState.activeAuth.closingInternally = true;
  }
  mistState.activeAuth = null;
  if (dlg?.open) {
    dlg.close();
  }
  setModalOpenFlag(false);
}

async function persistRememberedMistPassword(auth) {
  if (!invoke || !auth?.wantRemember || !auth?.submittedPwd) return;
  try {
    if (auth.hostId) {
      const vid = auth.vaultId || LOCAL_VAULT;
      if (!getVault(vid)?.data) return;
      const data = await invoke('vault_update_host_credentials', {
        ...vaultArgs(vid),
        hostId: auth.hostId,
        username: null,
        password: auth.submittedPwd,
      });
      applyVaultData(data, vid);
      return;
    }
    const targetVault = unlockedVaults().find((v) => v.id === state.activeVault) || unlockedVaults()[0];
    if (!targetVault) return;
    const normTarget = isMistDeviceIdInput(auth.target) ? normalizeMistDigits(auth.target) : auth.target;
    const data = await invoke('vault_save_host', {
      ...vaultArgs(targetVault.id),
      input: {
        id: null,
        name: auth.hostName || auth.label || formatMistDeviceId(normTarget),
        address: normTarget,
        port: 3389,
        group_id: null,
        username: '',
        domain: '',
        save_password: true,
        password: auth.submittedPwd,
        width: 0,
        height: 0,
        clipboard_enabled: true,
        keyboard_hook_enabled: true,
        audio_enabled: true,
        shared_folder: '',
        protocol: 'mist_stream',
        mist_relay: auth.relay || '',
        mist_unlock_secret: auth.submittedUnlock || null,
        clear_mist_unlock_secret: false,
      },
    });
    applyVaultData(data, targetVault.id);
    const created = [...(data?.hosts || [])]
      .filter((h) => h.protocol === 'mist_stream' && normalizeMistDigits(h.address) === normalizeMistDigits(normTarget))
      .sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0))[0];
    if (created) {
      linkRecentSessionToHost(normTarget, created.id, targetVault.id, created.mist_relay || '');
    }
  } catch (err) {
    console.warn('[mist-auth] remember password failed:', err);
  }
}

function ensureMistAuthDialogOpen(sessionId) {
  if (mistState.activeAuth && mistState.activeAuth.sessionId === sessionId) {
    return mistState.activeAuth;
  }
  const meta = mistState.pendingSessions.get(sessionId) || mistState.sessions.get(sessionId)?.meta;
  if (!meta) return null;
  openMistAuthDialog(sessionId, meta);
  return mistState.activeAuth;
}

async function launchMistConnect(req) {
  if (!invoke) return;
  const rawTarget = String(req.target || '').trim();
  if (!rawTarget) {
    notify(tr('enterHostAddress'), true);
    return;
  }
  const savedHost = req.host_id && req.vault_id && typeof hostById === 'function'
    ? hostById(req.vault_id, req.host_id)
    : null;
  const explicitRelay = String(req.relay || savedHost?.mist_relay || '').trim();
  const defaultRelay = getEffectiveDefaultMistRelay(req.vault_id || null);
  const isDeviceIdTarget = !rawTarget.includes(':') && isMistDeviceIdInput(rawTarget);
  if (isDeviceIdTarget && !explicitRelay && !defaultRelay) {
    openMistRelayPrompt(req);
    return;
  }

  const launchKey = req.host_id ? `host:${req.vault_id || ''}:${req.host_id}` : `target:${normalizeMistDigits(rawTarget)}`;
  if (mistState.launchingTargets.has(launchKey)) return;
  mistState.launchingTargets.add(launchKey);

  try {
    const targetDisplay = formatMistDeviceId(rawTarget);
    const label = req.label || targetDisplay || 'MistStream';
    const relayForInvoke = req.host_id
      ? (String(req.relay || '').trim() || null)
      : (explicitRelay || defaultRelay || null);
    const sessionId = await invoke('mist_connect', {
      req: {
        host_id: req.host_id || null,
        vault_id: req.vault_id ? vaultArgs(req.vault_id).vaultId : null,
        target: rawTarget || null,
        password: req.password || null,
        unlock_secret: req.unlock_secret || null,
        relay: relayForInvoke,
        label,
        clipboard_enabled: req.clipboard_enabled ?? null,
        no_punch: false,
        force_sw: false,
      },
    });
    const recentRelay = explicitRelay && explicitRelay !== defaultRelay ? explicitRelay : '';
    const meta = {
      ...req,
      relay: recentRelay,
      target: rawTarget,
      targetDisplay,
      label,
      startedAt: Date.now(),
    };
    const sess = {
      id: sessionId,
      state: 'connecting',
      label,
      targetDisplay,
      message: tr('mistEvtConnecting', { label, target: targetDisplay || rawTarget }),
      code: null,
      viewOnly: false,
      req: { ...req },
      meta,
    };
    mistState.sessions.set(sessionId, sess);
    mistState.pendingSessions.set(sessionId, meta);
    state.tabs.push({ id: sessionId, type: 'mist_stream', title: label });
    selectTab(sessionId);

    const queued = mistState.earlyEvents.get(sessionId);
    if (queued && queued.length) {
      mistState.earlyEvents.delete(sessionId);
      for (const evt of queued) {
        handleMistStreamEvent(evt);
      }
    }
  } catch (err) {
    notify(String(err), true);
  } finally {
    mistState.launchingTargets.delete(launchKey);
  }
}

// ── Recent Sessions Strip (localStorage, never stores secrets) ──────────────

function loadRecentSessions() {
  try {
    const raw = localStorage.getItem(RECENT_SESSIONS_KEY);
    const arr = JSON.parse(raw || '[]');
    return Array.isArray(arr) ? arr : [];
  } catch (_) {
    return [];
  }
}

function saveRecentSessions(list) {
  try {
    localStorage.setItem(RECENT_SESSIONS_KEY, JSON.stringify(list.slice(0, MAX_RECENT_SESSIONS)));
  } catch (_) {}
}

function recordRecentSession(entry) {
  const protocol = entry.protocol === 'mist_stream' ? 'mist_stream' : 'rdp';
  const target = String(entry.target || '').trim();
  if (!target) return;
  const port = protocol === 'rdp' ? (entry.port || 3389) : null;
  const normKey = protocol === 'mist_stream'
    ? `mist:${normalizeMistDigits(target)}`
    : `rdp:${target.toLowerCase()}:${port}`;

  const list = loadRecentSessions().filter((item) => item.key !== normKey);
  list.unshift({
    key: normKey,
    protocol,
    target: protocol === 'mist_stream' && isMistDeviceIdInput(target) ? normalizeMistDigits(target) : target,
    port,
    label: String(entry.label || '').trim() || (protocol === 'mist_stream' ? formatMistDeviceId(target) : target),
    hostId: entry.hostId || null,
    vaultId: entry.vaultId || null,
    relay: entry.relay || '',
    lastUsedAt: Date.now(),
  });
  saveRecentSessions(list);
  renderRecentSessions();
}

function clearRecentSessions() {
  saveRecentSessions([]);
  renderRecentSessions();
}

function removeRecentSession(idx) {
  const list = loadRecentSessions();
  if (idx < 0 || idx >= list.length) return;
  list.splice(idx, 1);
  saveRecentSessions(list);
  renderRecentSessions();
}

function updateRecentSessionRelay(target, relay) {
  const norm = `mist:${normalizeMistDigits(target)}`;
  const list = loadRecentSessions();
  let changed = false;
  const trimmed = String(relay || '').trim();
  const def = getEffectiveDefaultMistRelay();
  for (const item of list) {
    if (item.key === norm) {
      item.relay = trimmed && trimmed !== def ? trimmed : '';
      changed = true;
    }
  }
  if (changed) {
    saveRecentSessions(list);
    renderRecentSessions();
  }
}

function linkRecentSessionToHost(target, hostId, vaultId, relay = '') {
  const norm = `mist:${normalizeMistDigits(target)}`;
  const list = loadRecentSessions();
  let changed = false;
  for (const item of list) {
    if (item.key === norm && !item.hostId) {
      item.hostId = hostId;
      item.vaultId = vaultId;
      if (relay) item.relay = relay;
      changed = true;
    }
  }
  if (changed) {
    saveRecentSessions(list);
    renderRecentSessions();
  }
}

function formatRelativeTime(ts) {
  const diffSec = Math.max(0, Math.floor((Date.now() - (ts || 0)) / 1000));
  if (diffSec < 60) return tr('justNow');
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return tr('minsAgo', { n: mins });
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return tr('hoursAgo', { n: hrs });
  const days = Math.floor(hrs / 24);
  return tr('daysAgo', { n: days });
}

function renderRecentSessions() {
  const section = $('recentSessionsSection');
  const listEl = $('recentSessionsList');
  if (!section || !listEl) return;
  const items = loadRecentSessions();
  if (!items.length) {
    section.classList.add('hidden');
    listEl.innerHTML = '';
    return;
  }
  section.classList.remove('hidden');
  listEl.innerHTML = items.map((item, idx) => {
    const isMist = item.protocol === 'mist_stream';
    const addrText = isMist
      ? formatMistDeviceId(item.target)
      : (item.port && item.port !== 3389 ? `${item.target}:${item.port}` : item.target);
    const savedHost = item.hostId && item.vaultId ? hostById(item.vaultId, item.hostId) : null;
    const canSave = !savedHost && unlockedVaults().length > 0;
    const defaultRelay = isMist ? getEffectiveDefaultMistRelay(item.vaultId || null) : '';
    const customRelay = isMist && item.relay && item.relay !== defaultRelay ? item.relay : '';
    return `
      <div class="recent-card" data-recent-idx="${idx}">
        <div class="recent-card-top">
          <span class="recent-proto ${isMist ? 'mist' : 'rdp'}">${isMist ? 'MistStream' : 'RDP'}</span>
          <span class="recent-card-top-right">
            <span class="recent-time">${escapeHtml(formatRelativeTime(item.lastUsedAt))}</span>
            <button type="button" class="recent-remove-btn" data-recent-remove="${idx}" title="${escapeHtml(tr('removeRecent'))}" aria-label="${escapeHtml(tr('removeRecent'))}">×</button>
          </span>
        </div>
        <div class="recent-label" title="${escapeHtml(item.label)}">${escapeHtml(item.label)}</div>
        <div class="recent-addr mono">${escapeHtml(addrText)}</div>
        ${customRelay ? `<div class="recent-relay mono" title="${escapeHtml(customRelay)}">${escapeHtml(customRelay)}</div>` : ''}
        <div class="recent-actions">
          <button type="button" class="btn btn-sm btn-primary" data-recent-connect="${idx}">${escapeHtml(tr('connect'))}</button>
          ${canSave ? `<button type="button" class="btn btn-sm" data-recent-save="${idx}">${escapeHtml(tr('saveToVault'))}</button>` : ''}
        </div>
      </div>
    `;
  }).join('');
}

function connectRecentSession(item) {
  if (!item) return;
  const saved = item.hostId && item.vaultId ? hostById(item.vaultId, item.hostId) : null;
  if (saved) {
    initiateHostConnect(saved);
    return;
  }
  if (item.protocol === 'mist_stream') {
    launchMistConnect({
      target: item.target,
      relay: item.relay || null,
      label: item.label || formatMistDeviceId(item.target),
    });
  } else {
    const [w, h] = resolveRequestedSize(0, 0);
    initiateHostConnect({
      id: 'quick',
      name: item.label || item.target,
      address: item.target,
      port: item.port || 3389,
      protocol: 'rdp',
      username: '',
      has_password: false,
      width: w,
      height: h,
      clipboard_enabled: true,
      keyboard_hook_enabled: true,
      audio_enabled: true,
      shared_folder: '',
    });
  }
}

function openSaveRecentModal(item) {
  if (!item || typeof openHostModal !== 'function') return;
  if (typeof unlockedVaults === 'function' && unlockedVaults().length === 0) {
    notify(tr('unlockTargetFirst'), true);
    return;
  }
  openHostModal(null);
  $('hostProtocol').value = item.protocol === 'mist_stream' ? 'mist_stream' : 'rdp';
  $('hostName').value = item.label || '';
  $('hostAddr').value = item.protocol === 'mist_stream' ? formatMistDeviceId(item.target) : item.target;
  if (item.port && $('hostPort')) $('hostPort').value = item.port;
  if ($('hostMistRelay')) {
    const def = getEffectiveDefaultMistRelay();
    $('hostMistRelay').value = item.relay && item.relay !== def ? item.relay : '';
  }
  syncHostModalProtocol($('hostProtocol').value, null);
}

// ── Local Windows Host Card ─────────────────────────────────────────────────

function renderMistHostCard() {
  const card = $('mistHostCard');
  if (!card) return;
  const st = mistState.hostStatus;
  if (!st || !st.supported) {
    card.classList.add('hidden');
    return;
  }
  card.classList.remove('hidden');

  $('mistHostDeviceId').textContent = st.formatted_device_id || '---- ----';
  const lan = $('mistHostLanAddresses');
  const addresses = st.lan_addresses || [];
  lan.classList.toggle('hidden', addresses.length === 0);
  lan.textContent = tr('mistHostLanAddresses', { addresses: addresses.join(', ') });

  const badge = $('mistHostStatusBadge');
  let badgeText = tr('mistSvcStopped');
  let badgeClass = 'mist-badge muted';
  if (!st.service_installed) {
    badgeText = tr('mistSvcNotInstalled');
    badgeClass = 'mist-badge muted';
  } else if (!st.service_is_unified || st.service_needs_upgrade) {
    badgeText = tr('mistSvcNeedsUpgrade');
    badgeClass = 'mist-badge warn';
  } else if (!st.service_running) {
    badgeText = tr('mistSvcStopped');
    badgeClass = 'mist-badge muted';
  } else if (st.id_in_use) {
    badgeText = tr('mistIdConflict');
    badgeClass = 'mist-badge danger';
  } else if (st.relay_online) {
    badgeText = tr('mistRelayOnline');
    badgeClass = 'mist-badge ok';
  } else if (!st.relay?.trim() && st.lan_listening) {
    badgeText = tr('mistLanOnline');
    badgeClass = 'mist-badge ok';
  } else if (!st.relay?.trim()) {
    badgeText = tr('mistRelayUnconfigured');
    badgeClass = 'mist-badge muted';
  } else {
    badgeText = tr('mistRelayConnecting');
    badgeClass = 'mist-badge warn';
  }
  badge.textContent = badgeText;
  badge.className = badgeClass;

  const btnInstall = $('btnMistSvcInstall');
  const btnStart = $('btnMistSvcStart');
  const btnStop = $('btnMistSvcStop');
  const showInstall = !st.service_installed || !st.service_is_unified || Boolean(st.service_needs_upgrade);
  btnInstall.classList.toggle('hidden', !showInstall);
  btnInstall.textContent = !st.service_installed ? tr('mistEnableHost') : tr('mistUpgradeHost');
  btnStart.classList.toggle('hidden', showInstall || st.service_running);
  btnStop.classList.toggle('hidden', showInstall || !st.service_running);

  const policySel = $('mistHostPolicy');
  if (policySel && document.activeElement !== policySel) {
    policySel.value = st.access_policy || 'consent_or_password';
  }

  const pwdTag = $('mistHostPwdTag');
  if (pwdTag) {
    pwdTag.textContent = st.has_password ? tr('mistHomePwdSet') : tr('mistHomePwdUnset');
    pwdTag.classList.toggle('accent', Boolean(st.has_password));
  }

  const viewerBanner = $('mistActiveViewerBanner');
  if (viewerBanner) {
    if (st.active_viewer) {
      const modeLabel = st.active_viewer.view_only ? tr('mistViewOnly') : tr('mistFullControl');
      viewerBanner.textContent = tr('mistActiveViewer', {
        name: st.active_viewer.client_name || 'Client',
        ip: st.active_viewer.peer_ip || '',
        mode: modeLabel,
      });
      viewerBanner.classList.remove('hidden');
    } else {
      viewerBanner.classList.add('hidden');
    }
  }

  for (const id of ['btnMistSvcInstall', 'btnMistSvcStart', 'btnMistSvcStop', 'mistHostPolicy', 'btnMistHostSettings']) {
    const el = $(id);
    if (el) el.disabled = mistState.hostBusy;
  }
  syncMistRelayHints();
}

async function refreshMistHostStatus(silent = true) {
  if (!invoke || appGate.locked || state.platform !== 'windows') return;
  try {
    mistState.hostStatus = await invoke('mist_host_status');
    renderMistHostCard();
  } catch (err) {
    if (!silent) notify(String(err), true);
  }
}

async function runMistHostAction(action) {
  if (!invoke || mistState.hostBusy) return;
  mistState.hostBusy = true;
  renderMistHostCard();
  try {
    mistState.hostStatus = await invoke('mist_host_service_action', { action });
    renderMistHostCard();
    notify(tr('mistSvcActionDone'));
  } catch (err) {
    notify(String(err), true);
  } finally {
    mistState.hostBusy = false;
    renderMistHostCard();
  }
}

function openMistHostSettingsDialog() {
  const st = mistState.hostStatus;
  if (!st) return;
  const dlg = $('mistHostDialog');
  $('mistDlgPwd').value = '';
  $('mistDlgPwd').placeholder = st.has_password ? tr('passwordSavedKeep') : tr('mistHomePwdPlaceholder');
  $('mistDlgClearPwd').checked = false;
  $('mistDlgClearPwdWrap').classList.toggle('hidden', !st.has_password);
  $('mistDlgRelay').value = st.relay || '';
  $('mistDlgLockOnDisc').checked = Boolean(st.lock_on_disconnect);
  $('mistDlgBlockLocal').checked = Boolean(st.block_local_input);
  $('mistDlg444').checked = Boolean(st.enable_444);
  $('mistDlgVdd').checked = Boolean(st.enable_vdd);
  $('mistDlgFeedback').textContent = '';
  setRelayFeedback($('mistDlgRelayFeedback'), '');
  syncMistRelayHints();
  dlg.showModal();
  setModalOpenFlag(true);
  $('mistDlgPwd').focus();
}

function syncHostModalProtocol(protocol, host = null) {
  const isMist = protocol === 'mist_stream';
  $('hostPortWrap')?.classList.toggle('hidden', isMist);
  $('hostRdpResShareRow')?.classList.toggle('hidden', isMist);
  $('hostCustomResRow')?.classList.toggle('hidden', isMist || $('hostResPreset').value !== 'custom');
  $('hostSharePathWrap')?.classList.toggle('hidden', isMist || $('hostSharePreset').value !== '__custom__');
  $('hostUserWrap')?.classList.toggle('hidden', isMist);
  $('hostHookSwitchWrap')?.classList.toggle('hidden', isMist);
  $('hostAudioSwitchWrap')?.classList.toggle('hidden', isMist);
  $('hostMistExtras')?.classList.toggle('hidden', !isMist);

  const addrLabel = $('hostAddrLabel');
  if (addrLabel) addrLabel.textContent = isMist ? tr('mistDeviceIdLabel') : tr('address');
  const addrInput = $('hostAddr');
  if (addrInput) addrInput.placeholder = isMist ? tr('mistIdOrDirect') : tr('ipOrDomain');

  const pwdLabel = $('hostPwdLabel');
  if (pwdLabel) pwdLabel.textContent = isMist ? tr('mistHomePwdOptional') : tr('password');

  const clearUnlockWrap = $('hostClearMistUnlockWrap');
  const unlockInput = $('hostMistUnlock');
  if (clearUnlockWrap && unlockInput) {
    const hasUnlock = Boolean(host?.has_mist_unlock_secret);
    clearUnlockWrap.classList.toggle('hidden', !isMist || !hasUnlock);
    unlockInput.placeholder = hasUnlock ? tr('passwordSavedKeep') : tr('mistUnlockPlaceholder');
  }
}

function wireMistUi() {
  // Quick connect protocol toggle & smart auto-detect
  $('quickProtoToggle')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-proto]');
    if (!btn) return;
    setQuickProto(btn.dataset.proto, true);
    $('quickAddr')?.focus();
  });
  $('quickAddr')?.addEventListener('input', (e) => {
    autoDetectQuickProto(e.target.value);
  });

  // Recent sessions delegation
  $('btnClearRecent')?.addEventListener('click', clearRecentSessions);
  $('recentSessionsList')?.addEventListener('click', (e) => {
    const removeBtn = e.target.closest('[data-recent-remove]');
    if (removeBtn) {
      removeRecentSession(Number(removeBtn.dataset.recentRemove));
      return;
    }
    const connBtn = e.target.closest('[data-recent-connect]');
    if (connBtn) {
      const items = loadRecentSessions();
      connectRecentSession(items[Number(connBtn.dataset.recentConnect)]);
      return;
    }
    const saveBtn = e.target.closest('[data-recent-save]');
    if (saveBtn) {
      const items = loadRecentSessions();
      openSaveRecentModal(items[Number(saveBtn.dataset.recentSave)]);
    }
  });
  renderRecentSessions();

  // Interactive Auth Dialog events
  const authDlg = $('mistAuthDialog');
  if (authDlg) {
    const cancelAuth = async () => {
      const auth = mistState.activeAuth;
      if (auth && !auth.closingInternally) {
        const sid = auth.sessionId;
        closeMistAuthDialog(sid);
        try {
          await invoke('mist_auth_cancel', { sessionId: sid });
        } catch (_) {
          closeMistTab(sid, false);
        }
      }
    };
    $('btnMistAuthCancel')?.addEventListener('click', cancelAuth);
    authDlg.addEventListener('cancel', (e) => {
      e.preventDefault();
      cancelAuth();
    });
    $('mistAuthForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const auth = mistState.activeAuth;
      if (!auth || !invoke) return;
      const pwd = $('mistAuthPwd').value;
      if (!pwd) {
        $('mistAuthPwd').focus();
        return;
      }
      const unlock = $('mistAuthUnlock')?.value || '';
      auth.submittedPwd = pwd;
      auth.submittedUnlock = unlock || null;
      auth.wantRemember = Boolean($('mistAuthRemember')?.checked);
      $('mistAuthError').classList.add('hidden');
      $('btnMistAuthSubmit').disabled = true;
      $('mistAuthBadge').textContent = tr('mistAuthVerifying');
      $('mistAuthBadge').className = 'mist-badge warn';
      try {
        await invoke('mist_auth_submit_password', {
          sessionId: auth.sessionId,
          password: pwd,
          unlockSecret: unlock || null,
        });
      } catch (err) {
        $('mistAuthError').textContent = String(err);
        $('mistAuthError').classList.remove('hidden');
        $('btnMistAuthSubmit').disabled = false;
      }
    });
  }

  // Host modal protocol change & relay test buttons
  $('hostProtocol')?.addEventListener('change', () => {
    const editingId = $('hostId').value;
    const vaultId = $('hostVault').value;
    const existing = editingId ? hostById(vaultId, editingId) : null;
    syncHostModalProtocol($('hostProtocol').value, existing);
    syncMistRelayHints();
  });
  $('btnHostRelayTest')?.addEventListener('click', () => {
    testMistRelay($('hostMistRelay'), $('btnHostRelayTest'), $('hostRelayFeedback'));
  });
  $('btnMistDlgRelayTest')?.addEventListener('click', () => {
    testMistRelay($('mistDlgRelay'), $('btnMistDlgRelayTest'), $('mistDlgRelayFeedback'));
  });

  // Missing-relay prompt dialog
  const promptDlg = $('mistRelayPromptDialog');
  if (promptDlg) {
    promptDlg.onclose = () => {
      mistState.pendingRelayPrompt = null;
      setModalOpenFlag(false);
    };
    $('btnMistPromptCancel')?.addEventListener('click', () => promptDlg.close());
    $('btnMistPromptRelayTest')?.addEventListener('click', () => {
      testMistRelay($('mistPromptRelay'), $('btnMistPromptRelayTest'), $('mistPromptRelayFeedback'));
    });
    $('mistRelayPromptForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const pending = mistState.pendingRelayPrompt;
      if (!pending) return;
      const relay = $('mistPromptRelay')?.value.trim() || '';
      if (!relay) {
        setRelayFeedback($('mistPromptRelayFeedback'), tr('mistRelayEnterFirst'), 'err');
        $('mistPromptRelay')?.focus();
        return;
      }
      const btn = $('btnMistPromptSubmit');
      if (btn?.disabled) return;
      if (btn) btn.disabled = true;
      try {
        if ($('mistPromptSaveDefault')?.checked) {
          await saveDefaultMistRelay(relay, pending.vault_id || null);
        }
        updateRecentSessionRelay(pending.target, relay);
        const nextReq = { ...pending, relay };
        promptDlg.close();
        launchMistConnect(nextReq);
      } catch (err) {
        setRelayFeedback($('mistPromptRelayFeedback'), String(err), 'err');
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  // Local Host card controls
  $('btnMistCopyId')?.addEventListener('click', async () => {
    const id = mistState.hostStatus?.formatted_device_id || mistState.hostStatus?.device_id;
    if (!id) return;
    try {
      await navigator.clipboard.writeText(id);
      notify(tr('mistIdCopied', { id }));
    } catch (_) {
      notify(id);
    }
  });

  $('mistHostPolicy')?.addEventListener('change', async () => {
    if (!invoke || mistState.hostBusy) return;
    mistState.hostBusy = true;
    renderMistHostCard();
    try {
      mistState.hostStatus = await invoke('mist_host_save_config', {
        input: { access_policy: $('mistHostPolicy').value },
      });
      renderMistHostCard();
      notify(tr('saved'));
    } catch (err) {
      notify(String(err), true);
      await refreshMistHostStatus(true);
    } finally {
      mistState.hostBusy = false;
      renderMistHostCard();
    }
  });

  $('btnMistSvcInstall')?.addEventListener('click', () => runMistHostAction('install'));
  $('btnMistSvcStart')?.addEventListener('click', () => runMistHostAction('start'));
  $('btnMistSvcStop')?.addEventListener('click', () => runMistHostAction('stop'));
  $('btnMistHostSettings')?.addEventListener('click', openMistHostSettingsDialog);

  const dlg = $('mistHostDialog');
  if (dlg) {
    dlg.onclose = () => {
      $('mistDlgPwd').value = '';
      setModalOpenFlag(false);
    };
    $('btnMistDlgCancel').onclick = () => dlg.close();
    $('btnMistDlgReinstall').onclick = async () => {
      dlg.close();
      await runMistHostAction('install');
    };
    const regenBtn = $('btnMistDlgRegenId');
    if (regenBtn) {
      regenBtn.onclick = async () => {
        if (!invoke || regenBtn.disabled) return;
        if (!window.confirm(tr('mistRegenIdConfirm'))) return;
        regenBtn.disabled = true;
        $('mistDlgFeedback').textContent = '';
        try {
          mistState.hostStatus = await invoke('mist_host_regenerate_id');
          renderMistHostCard();
          const newId = mistState.hostStatus?.formatted_device_id || mistState.hostStatus?.device_id || '';
          dlg.close();
          notify(tr('mistIdRegenerated', { id: newId }));
        } catch (err) {
          $('mistDlgFeedback').textContent = String(err);
        } finally {
          regenBtn.disabled = false;
        }
      };
    }
    $('mistHostForm').onsubmit = async (e) => {
      e.preventDefault();
      const btn = $('btnMistDlgSave');
      if (btn.disabled) return;
      btn.disabled = true;
      $('mistDlgFeedback').textContent = '';
      try {
        const pwdVal = $('mistDlgPwd').value;
        const clearPwd = $('mistDlgClearPwd').checked;
        mistState.hostStatus = await invoke('mist_host_save_config', {
          input: {
            new_password: clearPwd ? null : (pwdVal ? pwdVal : null),
            clear_password: clearPwd,
            relay: $('mistDlgRelay').value.trim(),
            lock_on_disconnect: $('mistDlgLockOnDisc').checked,
            block_local_input: $('mistDlgBlockLocal').checked,
            enable_444: $('mistDlg444').checked,
            enable_vdd: $('mistDlgVdd').checked,
          },
        });
        renderMistHostCard();
        dlg.close();
        notify(tr('saved'));
      } catch (err) {
        $('mistDlgFeedback').textContent = String(err);
      } finally {
        btn.disabled = false;
      }
    };
  }

  // MistStream tab stage actions
  $('btnMistStageClose')?.addEventListener('click', () => closeMistTab(state.activeTabId, true));
  $('btnMistStageRetry')?.addEventListener('click', () => retryMistTab(state.activeTabId));
  window.addEventListener('i18n-changed', () => {
    syncMistRelayHints();
    renderRecentSessions();
    if (mistState.sessions.has(state.activeTabId)) {
      renderActiveMistStage(state.activeTabId);
    }
  });
  syncMistRelayHints();

  // Listen to viewer subprocess status events
  window.__TAURI__?.event?.listen?.('mist-stream-event', (ev) => {
    const p = ev.payload || {};
    const sid = p.session_id;
    if (sid && !mistState.sessions.has(sid) && !mistState.pendingSessions.has(sid) && (!mistState.activeAuth || mistState.activeAuth.sessionId !== sid)) {
      if (
        p.event === 'connecting'
        || p.event === 'auth_challenge'
        || p.event === 'waiting_consent'
        || p.event === 'password_error'
        || p.event === 'unlocking'
        || p.event === 'connected'
        || p.event === 'error'
        || p.event === 'closed'
      ) {
        let q = mistState.earlyEvents.get(sid);
        if (!q) {
          q = [];
          mistState.earlyEvents.set(sid, q);
          setTimeout(() => mistState.earlyEvents.delete(sid), 30000);
        }
        if (q.length < 16) q.push(p);
        return;
      }
    }
    handleMistStreamEvent(p);
  });

  // Periodic Host status refresh while on Home tab
  if (invoke && !mistState.pollTimer) {
    mistState.pollTimer = setInterval(() => {
      if (state.workspaceLoaded && !appGate.locked && state.activeTabId === 'home' && state.platform === 'windows') {
        refreshMistHostStatus(true);
      }
    }, 5000);
  }
}

function updateMistSessionTabTitle(sid, nextTitle) {
  if (!nextTitle) return;
  const sess = mistState.sessions.get(sid);
  if (sess && (!sess.meta?.host_id || sess.label === sess.targetDisplay)) {
    sess.label = nextTitle;
    const tab = state.tabs.find((t) => t.id === sid && t.type === 'mist_stream');
    if (tab) tab.title = nextTitle;
  }
}

function handleMistStreamEvent(p) {
    const sid = p.session_id;
    const sess = mistState.sessions.get(sid);
    const label = p.label || sess?.label || p.target_display || 'MistStream';
    const isCurrentAuth = Boolean(mistState.activeAuth && mistState.activeAuth.sessionId === sid);

    switch (p.event) {
      case 'connecting': {
        const msg = tr('mistEvtConnecting', {
          label,
          target: p.target || p.target_display || '',
        });
        if (sess) {
          sess.state = 'connecting';
          sess.message = msg;
          renderTabs();
          if (state.activeTabId === sid) renderActiveMistStage(sid);
          syncMistEmbedLayout();
        }
        if (isCurrentAuth) {
          $('mistAuthStatusMsg').textContent = msg;
        }
        break;
      }

      case 'auth_challenge': {
        const auth = ensureMistAuthDialogOpen(sid);
        if (p.host_name) updateMistSessionTabTitle(sid, p.host_name);
        if (auth) {
          if (p.host_name) {
            auth.hostName = p.host_name;
            $('mistAuthTitle').textContent = p.host_name;
          }
          const canPwd = Boolean(p.can_password);
          const canConsent = Boolean(p.can_consent);
          const hostLocked = Boolean(p.host_locked);
          const msgKey = canPwd && canConsent
            ? 'mistAuthPromptBoth'
            : (canPwd ? 'mistAuthPromptPwdOnly' : 'mistAuthPromptConsentOnly');
          let msg = tr(msgKey);
          if (hostLocked) {
            msg += ' ' + tr('mistAuthHostLockedHint');
          }
          if (sess) {
            sess.message = msg;
            renderTabs();
            if (state.activeTabId === sid) renderActiveMistStage(sid);
          }
          $('mistAuthStatusMsg').textContent = msg;
          $('mistAuthSpinner').classList.toggle('hidden', !canConsent);
          $('mistAuthBadge').textContent = canConsent ? tr('mistConsentMode') : tr('mistHomePwdSaved');
          $('mistAuthBadge').className = 'mist-badge warn';
          $('mistAuthPwdWrap').classList.toggle('hidden', !canPwd);
          $('btnMistAuthSubmit').classList.toggle('hidden', !canPwd);
          $('btnMistAuthSubmit').disabled = false;
          $('mistAuthUnlockWrap').classList.toggle('hidden', !(canPwd && hostLocked));
          const canRemember = canPwd && unlockedVaults().length > 0;
          $('mistAuthRememberWrap').classList.toggle('hidden', !canRemember);
          startMistAuthCountdown(p.timeout_secs || 60);
          if (canPwd) {
            setTimeout(() => $('mistAuthPwd')?.focus(), 30);
          }
        }
        break;
      }

      case 'waiting_consent': {
        const msg = tr('mistEvtWaitingConsent', {
          label,
          secs: p.timeout_secs || 60,
        });
        if (sess) {
          sess.message = msg;
          if (state.activeTabId === sid) renderActiveMistStage(sid);
        }
        const auth = ensureMistAuthDialogOpen(sid);
        if (auth) {
          $('mistAuthStatusMsg').textContent = msg;
          $('mistAuthSpinner').classList.remove('hidden');
          startMistAuthCountdown(p.timeout_secs || 60);
        } else {
          notify(msg);
        }
        break;
      }

      case 'password_error': {
        const auth = ensureMistAuthDialogOpen(sid);
        if (auth) {
          const errEl = $('mistAuthError');
          errEl.textContent = p.message || tr('badCredentials');
          errEl.classList.remove('hidden');
          $('mistAuthBadge').textContent = tr('mistHomePwdSaved');
          $('mistAuthBadge').className = 'mist-badge danger';
          $('mistAuthPwdWrap').classList.remove('hidden');
          $('btnMistAuthSubmit').classList.remove('hidden');
          $('btnMistAuthSubmit').disabled = p.lockout_secs > 0;
          const pwdInput = $('mistAuthPwd');
          if (pwdInput) {
            pwdInput.focus();
            pwdInput.select();
          }
        } else {
          notify(`${label}：${p.message || p.code || 'Error'}`, true);
        }
        break;
      }

      case 'unlocking': {
        const msg = tr('mistEvtUnlocking', { label });
        if (sess) {
          sess.message = msg;
          if (state.activeTabId === sid) renderActiveMistStage(sid);
        }
        if (isCurrentAuth) {
          clearMistAuthTimer();
          $('mistAuthCountdown').classList.add('hidden');
          $('mistAuthStatusMsg').textContent = msg;
          $('mistAuthSpinner').classList.remove('hidden');
          $('mistAuthBadge').textContent = tr('mistAutoUnlockTag');
          $('mistAuthBadge').className = 'mist-badge ok';
          $('mistAuthPwd').disabled = true;
          $('btnMistAuthSubmit').disabled = true;
        } else {
          notify(msg);
        }
        break;
      }

      case 'connected': {
        const meta = mistState.pendingSessions.get(sid) || sess?.meta;
        const authSnap = isCurrentAuth ? { ...mistState.activeAuth, hostName: p.host_name || mistState.activeAuth.hostName } : null;
        if (isCurrentAuth) {
          closeMistAuthDialog(sid);
        }
        if (authSnap) {
          persistRememberedMistPassword(authSnap);
        }
        if (p.host_name) updateMistSessionTabTitle(sid, p.host_name);
        if (sess) {
          sess.state = 'connected';
          sess.code = null;
          sess.viewOnly = Boolean(p.view_only);
          sess.message = '';
          renderTabs();
          if (state.activeTabId === sid) renderActiveMistStage(sid);
        }
        if (meta) {
          recordRecentSession({
            protocol: 'mist_stream',
            target: meta.target,
            label: p.host_name || meta.label || label,
            hostId: meta.host_id || null,
            vaultId: meta.vault_id || null,
            relay: meta.relay || '',
          });
        }
        syncMistEmbedLayout();
        notify(tr(p.view_only ? 'mistEvtConnectedViewOnly' : 'mistEvtConnected', {
          label: p.host_name || label,
        }));
        break;
      }

      case 'reconnecting': {
        const msg = tr('mistEvtReconnecting', {
          label,
          delay: p.delay_secs || 1,
          attempt: p.attempt || 1,
          max: p.max_attempts || 5,
        });
        if (sess) {
          sess.state = 'reconnecting';
          sess.message = msg;
          renderTabs();
          if (state.activeTabId === sid) renderActiveMistStage(sid);
          syncMistEmbedLayout();
        }
        notify(msg);
        break;
      }

      case 'error':
        mistState.pendingSessions.delete(sid);
        mistState.earlyEvents.delete(sid);
        if (isCurrentAuth) {
          closeMistAuthDialog(sid);
        }
        if (p.code === 'cancelled') {
          closeMistTab(sid, false);
        } else {
          const errMsg = p.message || p.code || 'Error';
          if (sess) {
            sess.state = 'error';
            sess.code = p.code || 'error';
            sess.message = errMsg;
            renderTabs();
            if (state.activeTabId === sid) renderActiveMistStage(sid);
            syncMistEmbedLayout();
          }
          notify(`${label}：${errMsg}`, true);
        }
        break;

      case 'closed': {
        mistState.pendingSessions.delete(sid);
        mistState.earlyEvents.delete(sid);
        if (isCurrentAuth) {
          closeMistAuthDialog(sid);
        }
        // Keep the tab open if it already transitioned to an error state so user can read it or click Retry.
        if (sess && sess.state === 'error') {
          syncMistEmbedLayout();
          break;
        }
        const reason = p.reason || '';
        const normalClose = !reason
          || reason === 'window_closed'
          || reason === 'viewer_closed'
          || reason === 'normal'
          || reason === 'session closed'
          || reason === 'disconnected'
          || reason === 'cancelled';
        if (normalClose) {
          closeMistTab(sid, false);
        } else {
          if (sess) {
            sess.state = 'error';
            sess.code = 'closed';
            sess.message = reason;
            renderTabs();
            if (state.activeTabId === sid) renderActiveMistStage(sid);
            syncMistEmbedLayout();
          }
          notify(`${label}：${reason}`);
        }
        break;
      }
    }
}
