// MistStream client, local sharing and global relay controls

const RECENT_SESSIONS_KEY = 'mistrdp.recentSessions.v1';
const MAX_RECENT_SESSIONS = 8;

const mistState = {
  hostStatus: null,
  hostBusy: false,
  pollTimer: null,
  sessions: new Map(),
  pendingSessions: new Map(),
  earlyEvents: new Map(),
  launchingTargets: new Set(),
  relayRows: [],
  relayProbed: true,
  relayIntervalSecs: 180,
  relayBusy: false,
  relayProbe: null,
  relayUpdates: 0,
  hostRefresh: 0,
  vddAutoUpgradeAttempted: false,
  activeAuth: null,
};

function hasOpenModalOrDialog() {
  if (state.modalOpen || appGate.locked || state.gateVisible) return true;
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
  const topInsetCss = state.isFullscreen ? 0 : Math.round(titlebar?.getBoundingClientRect().height || 40);
  invoke('mist_sync_embed_layout', {
    activeSessionId: isMistTab ? tab.id : null,
    topInsetCss,
    suppressed,
  }).catch(() => {});
}

// Restoring focus to the embedded MistStream viewer must not interrupt a titlebar click,
// tab switch, HUD/input use, or a native resize/drag. The viewer re-checks visibility and
// foreground ownership on its side before taking focus.
const mistViewerFocusRestore = {
  timer: null,
  guardsInstalled: false,
  lastChromePointerAt: -Infinity,
  lastGeometryChangeAt: -Infinity,
};

function installMistViewerFocusGuards() {
  if (mistViewerFocusRestore.guardsInstalled) return;
  mistViewerFocusRestore.guardsInstalled = true;
  document.addEventListener('pointerdown', () => {
    const tab = state.tabs.find((t) => t.id === state.activeTabId);
    if (tab?.type === 'mist_stream') mistViewerFocusRestore.lastChromePointerAt = Date.now();
  }, true);
  window.addEventListener('resize', () => {
    mistViewerFocusRestore.lastGeometryChangeAt = Date.now();
  });
  window.addEventListener('blur', () => {
    clearTimeout(mistViewerFocusRestore.timer);
    mistViewerFocusRestore.timer = null;
  });
}

function activeMistTabReadyForFocus() {
  if (state.platform !== 'windows' || !invoke) return null;
  if (hasOpenModalOrDialog()) return null;
  const tab = state.tabs.find((t) => t.id === state.activeTabId);
  if (!tab || tab.type !== 'mist_stream') return null;
  const sess = mistState.sessions.get(tab.id);
  return sess && sess.state === 'connected' ? tab : null;
}

function requestActiveMistViewerFocus() {
  installMistViewerFocusGuards();
  const restore = mistViewerFocusRestore;
  clearTimeout(restore.timer);
  restore.timer = null;
  if (!activeMistTabReadyForFocus()) return;
  const requestedAt = Date.now();
  const schedule = (delay) => {
    restore.timer = setTimeout(() => {
      restore.timer = null;
      const tab = activeMistTabReadyForFocus();
      if (!tab) return;
      // Pointer press on the owner's chrome around the focus event (titlebar maximize/restore,
      // tabs, HUD, inputs) wins; never steal that click or a drag that follows it.
      if (restore.lastChromePointerAt >= requestedAt - 200) return;
      // Native border resize and maximize animations keep producing resize events: wait for
      // a quiet gap so focus is never pulled away mid-drag.
      if (Date.now() - restore.lastGeometryChangeAt < 180) {
        schedule(120);
        return;
      }
      invoke?.('mist_focus_active_viewer', { sessionId: tab.id }).catch(() => {});
    }, delay);
  };
  schedule(180);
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
  if (state.workspaceLoaded && !appGate.locked) renderHosts();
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

function mistAddressKey(address) {
  return isMistDeviceIdInput(address) ? normalizeMistDigits(address) : String(address || '').toLowerCase();
}

function formatMistDeviceId(raw) {
  if (!isMistDeviceIdInput(raw)) return String(raw || '');
  const digits = normalizeMistDigits(raw);
  if (digits.length === 8) return `${digits.slice(0, 4)} ${digits.slice(4)}`;
  if (digits.length === 6) return `${digits.slice(0, 3)} ${digits.slice(3)}`;
  return String(raw || '');
}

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
        protocol: 'mist_stream',
      });
      applyVaultData(data, vid);
      return;
    }
    const targetVault = unlockedVaults().find((v) => v.id === state.activeVault) || unlockedVaults()[0];
    if (!targetVault) return;
    const normTarget = isMistDeviceIdInput(auth.target) ? normalizeMistDigits(auth.target) : auth.target;
    const matching = targetVault.data.hosts.find((h) => (
      mistAddressKey(hostAddresses(h).mist_stream) === mistAddressKey(normTarget)
    ));
    if (matching) {
      const data = await invoke('vault_update_host_credentials', {
        ...vaultArgs(targetVault.id),
        hostId: matching.id,
        username: null,
        password: auth.submittedPwd,
        protocol: 'mist_stream',
      });
      applyVaultData(data, targetVault.id);
      linkRecentSessionToHost(normTarget, matching.id, targetVault.id);
      return;
    }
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
        mist_unlock_secret: auth.submittedUnlock || null,
        clear_mist_unlock_secret: false,
      },
    });
    applyVaultData(data, targetVault.id);
    const created = [...(data?.hosts || [])]
      .filter((h) => h.protocol === 'mist_stream' && mistAddressKey(h.address) === mistAddressKey(normTarget))
      .sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0))[0];
    if (created) {
      linkRecentSessionToHost(normTarget, created.id, targetVault.id);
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
  const launchKey = req.host_id ? `host:${req.vault_id || ''}:${req.host_id}` : `target:${mistAddressKey(rawTarget)}`;
  if (mistState.launchingTargets.has(launchKey)) return;
  mistState.launchingTargets.add(launchKey);

  try {
    const targetDisplay = formatMistDeviceId(rawTarget);
    const label = req.label || targetDisplay || 'MistStream';
    const sessionId = await invoke('mist_connect', {
      req: {
        host_id: req.host_id || null,
        vault_id: req.vault_id ? vaultArgs(req.vault_id).vaultId : null,
        target: rawTarget || null,
        password: req.password || null,
        unlock_secret: req.unlock_secret || null,
        label,
        clipboard_enabled: req.clipboard_enabled ?? null,
        no_punch: false,
        force_sw: false,
      },
    });
    const meta = {
      ...req,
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
    if (!Array.isArray(arr)) return [];
    return arr.map((entry) => entry.protocol === 'mist_stream'
      ? { ...entry, key: `mist:${mistAddressKey(entry.target)}` }
      : entry);
  } catch (_) {
    return [];
  }
}

function saveRecentSessions(list) {
  try {
    localStorage.setItem(RECENT_SESSIONS_KEY, JSON.stringify(list.slice(0, MAX_RECENT_SESSIONS)));
  } catch (_) {}
  if (state.workspaceLoaded && !appGate.locked) renderHosts();
}

function recordRecentSession(entry) {
  const protocol = entry.protocol === 'mist_stream' ? 'mist_stream' : 'rdp';
  const target = String(entry.target || '').trim();
  if (!target) return;
  const port = protocol === 'rdp' ? (entry.port || 3389) : null;
  const normKey = protocol === 'mist_stream'
    ? `mist:${mistAddressKey(target)}`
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
    lastUsedAt: Date.now(),
  });
  saveRecentSessions(list);
}

function clearRecentSessions() {
  saveRecentSessions([]);
}

function removeRecentSession(idx) {
  const list = loadRecentSessions();
  if (idx < 0 || idx >= list.length) return;
  list.splice(idx, 1);
  saveRecentSessions(list);
}

function linkRecentSessionToHost(target, hostId, vaultId) {
  const norm = `mist:${mistAddressKey(target)}`;
  const list = loadRecentSessions();
  let changed = false;
  for (const item of list) {
    if (item.key === norm && !item.hostId) {
      item.hostId = hostId;
      item.vaultId = vaultId;
      changed = true;
    }
  }
  if (changed) {
    saveRecentSessions(list);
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

function renderMistRelayList() {
  const rows = Array.isArray(mistState.relayRows) ? mistState.relayRows : [];
  const probed = mistState.relayProbed !== false;
  const intervalSecs = Number(mistState.relayIntervalSecs) > 0 ? mistState.relayIntervalSecs : 180;
  const mins = Math.max(1, Math.round(intervalSecs / 60));
  const availableCount = rows.filter((entry) => Number.isFinite(entry.rtt_ms)).length;
  const activeIndex = rows.findIndex((entry) => Number.isFinite(entry.rtt_ms));
  const pending = rows.length > 0 && !probed;

  let dotClass = 'dotsm o';
  let statusText = tr('mistRelayDirect');
  let buttonTitle = tr('mistRelayTitleDirect');
  let summaryText = tr('mistRelayPopoverDirect');
  if (rows.length) {
    if (pending) {
      dotClass = 'dotsm pending';
      statusText = tr('mistRelayStatusConnecting');
      buttonTitle = tr('mistRelayTitlePending', { mins });
      summaryText = tr('mistRelayPopoverProbing', { mins });
    } else if (activeIndex >= 0) {
      const primary = rows[activeIndex];
      dotClass = 'dotsm';
      statusText = tr('mistRelayConnectedRtt', { ms: primary.rtt_ms });
      buttonTitle = tr('mistRelayTitleConnected', {
        address: primary.address,
        available: availableCount,
        total: rows.length,
        mins,
      });
      summaryText = tr('mistRelayPopoverConnected', {
        available: availableCount,
        total: rows.length,
        mins,
      });
    } else {
      dotClass = 'dotsm err';
      statusText = tr('mistRelayOffline');
      buttonTitle = tr('mistRelayTitleOffline', { mins });
      summaryText = tr('mistRelayPopoverOffline', { mins });
    }
  }

  const status = $('mistRelayStatus');
  if (status) status.textContent = statusText;
  const dot = $('mistRelayDot');
  if (dot) {
    dot.className = dotClass;
    dot.setAttribute('aria-hidden', 'true');
  }
  const button = $('btnMistRelays');
  if (button) button.title = buttonTitle;
  const summary = $('mistRelayPopoverSummary');
  if (summary) summary.textContent = summaryText;

  const list = $('mistRelayList');
  if (!list) return;
  if (!rows.length) {
    const empty = document.createElement('p');
    empty.className = 'relay-empty';
    empty.textContent = tr('relayListEmpty');
    list.replaceChildren(empty);
    return;
  }
  list.replaceChildren(...rows.map(({ address, rtt_ms }, index) => {
    const usable = Number.isFinite(rtt_ms);
    const row = document.createElement('div');
    row.className = 'rr';
    const rowDot = document.createElement('span');
    if (pending) rowDot.className = 'dotsm pending';
    else if (index === activeIndex) rowDot.className = 'dotsm';
    else if (usable) rowDot.className = 'dotsm standby';
    else rowDot.className = 'dotsm err';
    rowDot.setAttribute('aria-hidden', 'true');
    const label = document.createElement('span');
    label.className = 'mono';
    label.textContent = address;
    const rtt = document.createElement('span');
    rtt.className = 'ms';
    rtt.textContent = usable
      ? `${rtt_ms} ms`
      : pending ? tr('mistRelayProbingShort') : tr('mistRelayUnavailable');
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'tb';
    remove.dataset.removeRelay = address;
    remove.title = tr('mistRelayRemove', { address });
    remove.setAttribute('aria-label', remove.title);
    remove.textContent = '×';
    remove.disabled = mistState.relayBusy;
    row.append(rowDot, label, rtt, remove);
    return row;
  }));
}

function setMistRelayState(payload) {
  let rows;
  let probed;
  let intervalSecs;
  if (Array.isArray(payload)) {
    rows = payload;
    probed = true;
  } else if (payload && Array.isArray(payload.nodes)) {
    rows = payload.nodes;
    probed = payload.probed !== false;
    intervalSecs = Number(payload.interval_secs);
  } else {
    return;
  }
  mistState.relayUpdates += 1;
  mistState.relayRows = rows;
  mistState.relayProbed = probed;
  if (Number.isFinite(intervalSecs) && intervalSecs > 0) {
    mistState.relayIntervalSecs = intervalSecs;
  }
  renderMistRelayList();
}

function setMistRelayRows(payload) {
  setMistRelayState(payload);
}

function setMistRelayFeedback(message, error = false) {
  const feedback = $('mistRelayFeedback');
  if (!feedback) return;
  feedback.textContent = message;
  feedback.classList.toggle('err', error);
}

async function loadMistRelays() {
  if (!invoke) return;
  const updates = mistState.relayUpdates;
  try {
    const snapshot = await invoke('mist_relay_list');
    if (updates === mistState.relayUpdates) setMistRelayState(snapshot);
  } catch (err) {
    setMistRelayFeedback(String(err), true);
  }
}

async function probeMistRelays() {
  if (!invoke || mistState.relayProbe) return;
  const updates = mistState.relayUpdates;
  const feedback = tr('mistRelayTesting');
  setMistRelayFeedback(feedback);
  mistState.relayProbe = invoke('mist_relay_refresh');
  try {
    const snapshot = await mistState.relayProbe;
    if (updates === mistState.relayUpdates) setMistRelayState(snapshot);
    if ($('mistRelayFeedback')?.textContent === feedback) setMistRelayFeedback('');
  } catch (err) {
    setMistRelayFeedback(tr('mistRelayTestFail', { error: String(err) }), true);
  } finally {
    mistState.relayProbe = null;
  }
}

async function mutateMistRelays(command, address) {
  if (!invoke || !address || mistState.relayBusy) return false;
  mistState.relayBusy = true;
  const form = $('mistRelayForm');
  const submit = form?.querySelector('[type="submit"]');
  if (submit) submit.disabled = true;
  renderMistRelayList();
  try {
    setMistRelayState(await invoke(command, { address }));
    setMistRelayFeedback('');
    return true;
  } catch (err) {
    setMistRelayFeedback(String(err), true);
    return false;
  } finally {
    mistState.relayBusy = false;
    if (submit) submit.disabled = false;
    renderMistRelayList();
  }
}

const MIST_POPOVERS = [
  ['mistHostPopover', ['btnMistHostSummary']],
  ['mistRelayPopover', ['btnMistRelays', 'btnRelaySettings']],
];

function showMistPopover(activeId = null) {
  for (const [id, openers] of MIST_POPOVERS) {
    const visible = id === activeId;
    const panel = $(id);
    panel?.classList.toggle('hidden', !visible);
    panel?.classList.toggle('show', visible);
    for (const opener of openers) $(opener)?.setAttribute('aria-expanded', String(visible));
  }
}

function wireMistRelays() {
  window.__TAURI__?.event?.listen?.('mist-relays-updated', ({ payload }) => setMistRelayState(payload));
  loadMistRelays();
  $('mistRelayForm')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const field = $('mistRelayAddress');
    const address = field.value.trim();
    if (!address) {
      setMistRelayFeedback(tr('mistRelayEnterFirst'), true);
      field.focus();
      return;
    }
    if (await mutateMistRelays('mist_relay_add', address) && field.value.trim() === address) {
      field.value = '';
    }
  });
  $('mistRelayList')?.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-remove-relay]');
    if (!button) return;
    await mutateMistRelays('mist_relay_remove', button.dataset.removeRelay);
    $('mistRelayAddress')?.focus();
  });

  let openedBy = null;
  for (const [id, openers] of MIST_POPOVERS) {
    for (const opener of openers) {
      $(opener)?.addEventListener('click', (event) => {
        const panel = $(id);
        if (!panel) return;
        const show = panel.classList.contains('hidden') || openedBy !== event.currentTarget;
        openedBy = show ? event.currentTarget : null;
        showMistPopover(show ? id : null);
        if (show && id === 'mistRelayPopover') probeMistRelays();
      });
    }
  }
  document.addEventListener('click', (event) => {
    const insidePopover = event.composedPath().some((element) => MIST_POPOVERS.some(
      ([id, openers]) => element.id === id || openers.includes(element.id),
    ));
    if (!insidePopover) {
      showMistPopover();
      openedBy = null;
    }
  });
  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape' || !openedBy) return;
    event.preventDefault();
    showMistPopover();
    openedBy.focus();
    openedBy = null;
  });
}

const MIST_PRIVACY_CONTROLS = {
  chkMistHostBlockLocal: 'block_local_input',
  chkMistHostLockOnDisc: 'lock_on_disconnect',
  chkMistHostScreenOff: 'monitor_off',
};

function renderMistHostCard() {
  const card = $('mistHostCard');
  if (!card) return;
  const st = mistState.hostStatus;
  if (!st || !st.supported) {
    card.classList.add('hidden');
    return;
  }
  card.classList.remove('hidden');

  const share = $('btnMistShare');
  const sharing = Boolean(st.service_running && st.service_is_unified && !st.service_needs_upgrade);
  if (share) {
    share.classList.toggle('on', sharing);
    share.setAttribute('aria-checked', String(sharing));
    share.disabled = mistState.hostBusy;
  }
  $('mistHostDeviceId').textContent = st.formatted_device_id || '—';
  const copy = $('btnMistCopyId');
  if (copy) {
    copy.classList.toggle('off', !sharing);
    copy.disabled = !st.device_id;
  }
  for (const [id, field] of Object.entries(MIST_PRIVACY_CONTROLS)) {
    const control = $(id);
    if (!control) continue;
    control.checked = Boolean(st[field]);
    control.disabled = mistState.hostBusy;
  }
  const summary = $('mistHostSummary');
  const activePrivacy = Object.values(MIST_PRIVACY_CONTROLS).filter((field) => st[field]).length;
  if (summary) {
    const access = tr(st.access_policy === 'password_only' ? 'mistQuickSharePassword' : 'mistQuickShareConsent');
    const privacy = activePrivacy ? tr('mistQuickSharePrivacyOn', { count: activePrivacy }) : tr('mistQuickSharePrivacyOff');
    summary.textContent = sharing ? `${access} · ${privacy}` : tr('mistQuickShareOff');
  }
  const lan = $('mistHostLanAddresses');
  const addresses = st.lan_addresses || [];
  lan.classList.toggle('hidden', addresses.length === 0);
  lan.textContent = tr('mistHostLanAddresses', { addresses: addresses.join(', ') });

  const copyLan = $('btnMistCopyLan');
  const lanPrimary = $('mistHostLanPrimary');
  if (copyLan && lanPrimary) {
    copyLan.classList.toggle('hidden', addresses.length === 0);
    if (addresses.length) {
      lanPrimary.textContent = addresses.length > 1
        ? `${addresses[0]} +${addresses.length - 1}`
        : addresses[0];
      copyLan.title = addresses.join(', ');
      copyLan.setAttribute('aria-label', tr('mistCopyLan'));
    } else {
      lanPrimary.textContent = '';
      copyLan.removeAttribute('title');
    }
  }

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
  if (policySel) {
    policySel.value = st.access_policy || 'consent_or_password';
  }

  const pwdTag = $('mistHostPwdTag');
  if (pwdTag) {
    pwdTag.textContent = st.has_password ? tr('mistHomePwdSet') : tr('mistHomePwdUnset');
    pwdTag.classList.toggle('accent', Boolean(st.has_password));
  }

  const vddTag = $('mistHostVddTag');
  const btnVdd = $('btnMistVddInstall');
  const bundledVdd = st.vdd_bundled_version || '';
  if (vddTag) {
    vddTag.classList.remove('hidden');
    if (st.vdd_device_disabled) {
      vddTag.textContent = tr('mistVddStatusDisabled');
      vddTag.classList.remove('accent');
    } else if (st.vdd_needs_upgrade) {
      vddTag.textContent = tr('mistVddStatusNeedsUpgrade', { version: bundledVdd });
      vddTag.classList.remove('accent');
    } else if (st.vdd_installed) {
      vddTag.textContent = tr('mistVddStatusOk', { version: st.vdd_version || bundledVdd });
      vddTag.classList.add('accent');
    } else {
      vddTag.textContent = tr('mistVddStatusNotInstalled');
      vddTag.classList.remove('accent');
    }
  }
  if (btnVdd) {
    const showVddBtn = Boolean(!st.vdd_device_disabled && (st.vdd_needs_upgrade || !st.vdd_installed));
    btnVdd.classList.toggle('hidden', !showVddBtn);
    btnVdd.textContent = st.vdd_needs_upgrade ? tr('mistVddUpgrade') : tr('mistVddInstall');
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

  for (const id of ['btnMistSvcInstall', 'btnMistSvcStart', 'btnMistSvcStop', 'btnMistVddInstall', 'mistHostPolicy', 'btnMistHostSettings']) {
    const el = $(id);
    if (el) el.disabled = mistState.hostBusy;
  }
}

function maybeAutoUpgradeMistVdd(status) {
  if (!status?.supported || !status.vdd_needs_upgrade || !status.window_visible) return;
  if (mistState.vddAutoUpgradeAttempted || mistState.hostBusy || appGate.locked || state.gateVisible) return;
  mistState.vddAutoUpgradeAttempted = true;
  runMistVddInstall(true);
}

async function runMistVddInstall(isAuto = false) {
  if (!invoke || mistState.hostBusy) return;
  const targetVersion = mistState.hostStatus?.vdd_bundled_version || '';
  if (isAuto && targetVersion) {
    notify(tr('mistVddAutoUpgrading', { version: targetVersion }));
  }
  mistState.hostRefresh += 1;
  mistState.hostBusy = true;
  renderMistHostCard();
  try {
    mistState.hostStatus = await invoke('mist_vdd_install');
    renderMistHostCard();
    const st = mistState.hostStatus;
    if (st?.vdd_installed && !st?.vdd_needs_upgrade) {
      const installedVer = st.vdd_version || st.vdd_bundled_version || targetVersion;
      notify(tr('mistVddInstalled', { version: installedVer }));
    } else {
      notify(tr('mistVddInstallPending'), true);
    }
  } catch (err) {
    notify(String(err), true);
  } finally {
    mistState.hostBusy = false;
    renderMistHostCard();
  }
}

async function refreshMistHostStatus(silent = true) {
  if (!invoke || mistState.hostBusy || appGate.locked || state.platform !== 'windows') return;
  const generation = ++mistState.hostRefresh;
  try {
    const status = await invoke('mist_host_status');
    if (generation === mistState.hostRefresh) {
      mistState.hostStatus = status;
      renderMistHostCard();
      maybeAutoUpgradeMistVdd(status);
    }
  } catch (err) {
    if (!silent) notify(String(err), true);
  }
}

async function runMistHostAction(action) {
  if (!invoke || mistState.hostBusy) return;
  mistState.hostRefresh += 1;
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

async function saveMistHostControls(input) {
  if (!invoke || mistState.hostBusy) return;
  if (input.monitor_off && !mistState.hostStatus?.enable_vdd) {
    notify(tr('mistPrivacyNeedsVdd'), true);
    renderMistHostCard();
    return;
  }
  mistState.hostRefresh += 1;
  mistState.hostBusy = true;
  renderMistHostCard();
  try {
    mistState.hostStatus = await invoke('mist_host_save_config', { input });
    notify(tr('saved'));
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
  $('mistDlgLockOnDisc').checked = Boolean(st.lock_on_disconnect);
  $('mistDlgBlockLocal').checked = Boolean(st.block_local_input);
  if ($('mistDlgScreenOff')) $('mistDlgScreenOff').checked = Boolean(st.monitor_off);
  $('mistDlg444').checked = Boolean(st.enable_444);
  $('mistDlgVdd').checked = Boolean(st.enable_vdd);
  $('mistDlgFeedback').textContent = '';
  dlg.showModal();
  setModalOpenFlag(true);
  $('mistDlgPwd').focus();
}

function wireMistUi() {
  installMistViewerFocusGuards();
  wireMistRelays();
  wireLanDiscoveryUi();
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

  // Local Host card controls
  $('btnMistCopyId')?.addEventListener('click', async () => {
    const id = mistState.hostStatus?.formatted_device_id || mistState.hostStatus?.device_id;
    if (!id) return;
    try {
      await navigator.clipboard.writeText(id);
      const copy = $('btnMistCopyId');
      copy.classList.remove('pulse');
      void copy.offsetWidth;
      copy.classList.add('pulse');
      notify(tr('mistIdCopied', { id }));
    } catch (_) {
      notify(id);
    }
  });

  $('btnMistCopyLan')?.addEventListener('click', async () => {
    const address = (mistState.hostStatus?.lan_addresses || [])[0];
    if (!address) return;
    try {
      await navigator.clipboard.writeText(address);
      pulseHomeElement($('btnMistCopyLan'));
      notify(tr('mistLanCopied', { address }));
    } catch (_) {
      notify(address);
    }
  });

  $('mistHostPolicy')?.addEventListener('change', (event) => {
    saveMistHostControls({ access_policy: event.currentTarget.value });
  });
  for (const [id, field] of Object.entries(MIST_PRIVACY_CONTROLS)) {
    $(id)?.addEventListener('change', (event) => {
      saveMistHostControls({ [field]: event.currentTarget.checked });
    });
  }
  $('btnMistShare')?.addEventListener('click', () => {
    const status = mistState.hostStatus;
    if (!status?.supported) return;
    const install = !status.service_installed || !status.service_is_unified || status.service_needs_upgrade;
    runMistHostAction(install ? 'install' : status.service_running ? 'stop' : 'start');
  });

  $('btnMistSvcInstall')?.addEventListener('click', () => runMistHostAction('install'));
  $('btnMistSvcStart')?.addEventListener('click', () => runMistHostAction('start'));
  $('btnMistSvcStop')?.addEventListener('click', () => runMistHostAction('stop'));
  $('btnMistVddInstall')?.addEventListener('click', () => runMistVddInstall(false));
  $('btnMistHostSettings')?.addEventListener('click', openMistHostSettingsDialog);
  const recheckVddOnShow = () => {
    if (mistState.vddAutoUpgradeAttempted || state.platform !== 'windows') return;
    // Only re-probe after focus/visibility when the initial check ran while hidden (tray autostart)
    // or already reported a pending MistVDD upgrade — never re-enumerate SetupAPI on normal Alt-Tab.
    if (mistState.hostStatus && mistState.hostStatus.window_visible && !mistState.hostStatus.vdd_needs_upgrade) return;
    refreshMistHostStatus(true);
  };
  window.addEventListener('focus', recheckVddOnShow);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') recheckVddOnShow();
  });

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
        const screenOff = $('mistDlgScreenOff')?.checked ?? null;
        const enableVdd = $('mistDlgVdd').checked;
        if (screenOff && !enableVdd) {
          $('mistDlgFeedback').textContent = tr('mistPrivacyNeedsVdd');
          return;
        }
        mistState.hostRefresh += 1;
        mistState.hostStatus = await invoke('mist_host_save_config', {
          input: {
            new_password: clearPwd ? null : (pwdVal ? pwdVal : null),
            clear_password: clearPwd,
            lock_on_disconnect: $('mistDlgLockOnDisc').checked,
            block_local_input: $('mistDlgBlockLocal').checked,
            monitor_off: screenOff,
            enable_444: $('mistDlg444').checked,
            enable_vdd: enableVdd,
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
    renderMistHostCard();
    renderMistRelayList();
    renderLanHosts();
    if (mistState.sessions.has(state.activeTabId)) {
      renderActiveMistStage(state.activeTabId);
    }
  });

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
          if (state.workspaceLoaded && !appGate.locked) renderHosts();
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
          const errMsg = p.code === 'privacy_display_unavailable'
            ? tr('mistPrivacyDisplayUnavailable')
            : p.message || p.code || 'Error';
          if (sess) {
            sess.state = 'error';
            sess.code = p.code || 'error';
            sess.message = errMsg;
            renderTabs();
            if (state.activeTabId === sid) renderActiveMistStage(sid);
            syncMistEmbedLayout();
            if (state.workspaceLoaded && !appGate.locked) renderHosts();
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
            if (state.workspaceLoaded && !appGate.locked) renderHosts();
          }
          notify(`${label}：${reason}`);
        }
        break;
      }
    }
}

// ── Nearby LAN Discovery (MistStream UDP Broadcast) ─────────────────────────

const mistLanScanner = typeof MistLanDiscovery !== 'undefined'
  ? MistLanDiscovery.createLanScanner({
      getInvoke: () => invoke,
      onStateChange: () => {
        renderLanBadge();
        renderLanHosts();
      },
    })
  : null;

function renderLanBadge() {
  const badge = $('navLanCount');
  if (!badge || !mistLanScanner) return;
  const count = mistLanScanner.getState().hosts.length;
  badge.textContent = String(count);
  badge.classList.toggle('hidden', count === 0);
}

function findLanHostForRow(row) {
  if (!row || !mistLanScanner) return null;
  const key = row.dataset.lanKey || '';
  const addr = row.dataset.lanAddr || '';
  return mistLanScanner.getState().hosts.find(
    (h) => (key && (h.device_id === key || h.addr === key)) || (addr && h.addr === addr),
  ) || null;
}

function connectLanHost(lanHost) {
  if (!lanHost || typeof MistLanDiscovery === 'undefined') return;
  const savedMatch = MistLanDiscovery.findSavedVaultHost(lanHost, unlockedVaults());
  const plan = MistLanDiscovery.buildLanConnectTarget(lanHost, savedMatch);
  if (plan.mode === 'vault') {
    initiateHostConnect(plan.host, plan.protocol);
  } else {
    launchMistConnect(plan.req);
  }
}

function renderLanHosts() {
  renderLanBadge();
  if (appGate.locked || state.activeNav !== 'lan' || !mistLanScanner || typeof MistLanDiscovery === 'undefined') return;
  $('btnNewHost')?.classList.toggle('hidden', unlockedVaults().length === 0);
  const snap = mistLanScanner.getState();
  const rescanBtn = $('btnRescanLan');
  if (rescanBtn) {
    rescanBtn.disabled = Boolean(snap.scanning);
    rescanBtn.textContent = tr(snap.scanning ? 'lanScanning' : 'lanRescan');
  }
  const query = $('quickAddr')?.value.trim() || '';
  const filtered = MistLanDiscovery.filterLanHosts(snap.hosts, query);
  const listEl = $('lanHostList');
  const emptyEl = $('lanEmpty');
  if (!listEl || !emptyEl) return;

  if (!filtered.length) {
    listEl.innerHTML = '';
    emptyEl.classList.remove('hidden');
    if (snap.scanning && !snap.hasScanned) {
      emptyEl.textContent = tr('lanScanningHosts');
    } else if (query && snap.hosts.length > 0) {
      emptyEl.textContent = tr('lanEmptyNoMatch');
    } else {
      emptyEl.textContent = tr('lanEmptyNoDevices');
    }
    return;
  }

  const vaults = unlockedVaults();
  const ageText = MistLanDiscovery.formatDiscoveryAge(snap.lastScannedAt, Date.now(), tr);
  const metaText = escapeHtml(tr('lanDirectMeta', { time: ageText }));
  const inVaultLabel = escapeHtml(tr('lanInVault'));
  const saveLabel = escapeHtml(tr('lanSaveToVault'));
  const connectLabel = escapeHtml(tr('connect'));

  listEl.innerHTML = filtered.map((host) => {
    const savedMatch = MistLanDiscovery.findSavedVaultHost(host, vaults);
    const displayName = escapeHtml(host.name || host.formatted_device_id || host.addr);
    const idChip = host.formatted_device_id
      ? `<span class="lan-chip lan-chip-id">MS · ${escapeHtml(host.formatted_device_id)}</span>`
      : '';
    const addrChip = host.addr
      ? `<span class="lan-chip">${escapeHtml(host.addr)}</span>`
      : '';
    const savedChip = savedMatch
      ? `<span class="lan-chip lan-chip-saved">${inVaultLabel}</span>`
      : '';
    const saveBtn = savedMatch
      ? ''
      : `<button type="button" class="lan-op-save" data-lan-action="save">${saveLabel}</button>`;
    const keyAttr = escapeHtml(host.device_id || host.addr);
    return `<article class="lan-row" data-lan-key="${keyAttr}" data-lan-addr="${escapeHtml(host.addr)}">
      <div class="lan-who">
        <span class="lan-dot" aria-hidden="true"></span>
        <div class="lan-who-text">
          <div class="lan-host-name" title="${displayName}">${displayName}</div>
          <div class="lan-host-meta">${metaText}</div>
        </div>
      </div>
      <div class="lan-chips">${idChip}${addrChip}${savedChip}</div>
      <div class="lan-ops">${saveBtn}<button type="button" class="lan-op-connect" data-lan-action="connect">${connectLabel}</button></div>
    </article>`;
  }).join('');
  emptyEl.classList.add('hidden');
}

async function triggerLanScan({ silent = false } = {}) {
  if (!invoke || appGate.locked || !mistLanScanner) return null;
  const res = await mistLanScanner.scan({ silent });
  if (!res.ok && !res.stale && !res.skipped && !res.silent && res.error) {
    notify(res.error, true);
  }
  return res;
}

function wireLanDiscoveryUi() {
  $('btnRescanLan')?.addEventListener('click', () => triggerLanScan({ silent: false }));
  $('lanHostList')?.addEventListener('click', (event) => {
    const button = event.target.closest('[data-lan-action]');
    const row = button?.closest('.lan-row');
    const host = findLanHostForRow(row);
    if (!button || !host) return;
    const action = button.dataset.lanAction;
    if (action === 'connect') {
      pulseHomeElement(row);
      connectLanHost(host);
    } else if (action === 'save') {
      if (!unlockedVaults().length) {
        notify(tr('lanUnlockVaultToSave'));
        openVaultGate();
        return;
      }
      openHostModal(null, MistLanDiscovery.buildHostModalDraft(host));
    }
  });
  $('lanHostList')?.addEventListener('dblclick', (event) => {
    if (event.target.closest('button')) return;
    const row = event.target.closest('.lan-row');
    const host = findLanHostForRow(row);
    if (!host) return;
    pulseHomeElement(row);
    connectLanHost(host);
  });
}
