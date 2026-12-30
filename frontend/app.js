const invoke = window.__TAURI__?.core?.invoke;

function setSwitchState(button, checked) {
  button.classList.toggle('on', Boolean(checked));
  button.setAttribute('aria-checked', String(Boolean(checked)));
}

const RESOLUTION_PRESETS = [
  { value: 'auto', get label() { return tr('auto'); }, w: 0, h: 0 },
  { value: '1280x720', label: '1280 × 720', w: 1280, h: 720 },
  { value: '1366x768', label: '1366 × 768', w: 1366, h: 768 },
  { value: '1600x900', label: '1600 × 900', w: 1600, h: 900 },
  { value: '1920x1080', label: '1920 × 1080', w: 1920, h: 1080 },
  { value: '2560x1440', label: '2560 × 1440', w: 2560, h: 1440 },
  { value: '2560x1600', label: '2560 × 1600', w: 2560, h: 1600 },
  { value: '3840x2160', label: '3840 × 2160', w: 3840, h: 2160 },
];

const state = {
  platform: 'windows',
  wsPort: 0,
  wsToken: '',
  ws: null,
  vaults: new Map(),
  expandedVaults: new Set(),
  inlineUnlockVault: null,
  activeVault: null,
  settingsVault: 'local',
  gateVisible: false,
  workspaceLoaded: false,
  sharePresets: [],
  activeNav: 'hosts',
  activeGroup: null,
  tabs: [{ id: 'home', type: 'home', title: tr('home') }],
  activeTabId: 'home',
  sessions: new Map(),
  pendingPrompt: null,
  gateRemember: false,
  hostSavePwd: true,
  hostClip: true,
  hostHook: true,
  hostAudio: true,
  promptUpdatePwd: true,
  isMaximized: false,
  isFullscreen: false,
  hudPinned: localStorage.getItem('mistrdp.hudPinned') === '1',
  hudHovering: false,
  hudFocusInside: false,
  hudDragging: false,
  autostartStatus: null,
  automationStatus: null
};

// Complete PS/2 Set-1 scancode map [scancode, extended]
const SCANCODE_MAP = {
  Escape: [0x01, false],
  Digit1: [0x02, false], Digit2: [0x03, false], Digit3: [0x04, false], Digit4: [0x05, false],
  Digit5: [0x06, false], Digit6: [0x07, false], Digit7: [0x08, false], Digit8: [0x09, false],
  Digit9: [0x0a, false], Digit0: [0x0b, false], Minus: [0x0c, false], Equal: [0x0d, false],
  Backspace: [0x0e, false], Tab: [0x0f, false],
  KeyQ: [0x10, false], KeyW: [0x11, false], KeyE: [0x12, false], KeyR: [0x13, false],
  KeyT: [0x14, false], KeyY: [0x15, false], KeyU: [0x16, false], KeyI: [0x17, false],
  KeyO: [0x18, false], KeyP: [0x19, false], BracketLeft: [0x1a, false], BracketRight: [0x1b, false],
  Enter: [0x1c, false], ControlLeft: [0x1d, false],
  KeyA: [0x1e, false], KeyS: [0x1f, false], KeyD: [0x20, false], KeyF: [0x21, false],
  KeyG: [0x22, false], KeyH: [0x23, false], KeyJ: [0x24, false], KeyK: [0x25, false],
  KeyL: [0x26, false], Semicolon: [0x27, false], Quote: [0x28, false], Backquote: [0x29, false],
  ShiftLeft: [0x2a, false], Backslash: [0x2b, false],
  KeyZ: [0x2c, false], KeyX: [0x2d, false], KeyC: [0x2e, false], KeyV: [0x2f, false],
  KeyB: [0x30, false], KeyN: [0x31, false], KeyM: [0x32, false], Comma: [0x33, false],
  Period: [0x34, false], Slash: [0x35, false], ShiftRight: [0x36, false],
  NumpadMultiply: [0x37, false], AltLeft: [0x38, false], Space: [0x39, false], CapsLock: [0x3a, false],
  F1: [0x3b, false], F2: [0x3c, false], F3: [0x3d, false], F4: [0x3e, false],
  F5: [0x3f, false], F6: [0x40, false], F7: [0x41, false], F8: [0x42, false],
  F9: [0x43, false], F10: [0x44, false], NumLock: [0x45, false], ScrollLock: [0x46, false],
  Numpad7: [0x47, false], Numpad8: [0x48, false], Numpad9: [0x49, false], NumpadSubtract: [0x4a, false],
  Numpad4: [0x4b, false], Numpad5: [0x4c, false], Numpad6: [0x4d, false], NumpadAdd: [0x4e, false],
  Numpad1: [0x4f, false], Numpad2: [0x50, false], Numpad3: [0x51, false], Numpad0: [0x52, false],
  NumpadDecimal: [0x53, false], IntlBackslash: [0x56, false], F11: [0x57, false], F12: [0x58, false],
  NumpadEnter: [0x1c, true], ControlRight: [0x1d, true], NumpadDivide: [0x35, true],
  PrintScreen: [0x37, true], AltRight: [0x38, true],
  Home: [0x47, true], ArrowUp: [0x48, true], PageUp: [0x49, true],
  ArrowLeft: [0x4b, true], ArrowRight: [0x4d, true],
  End: [0x4f, true], ArrowDown: [0x50, true], PageDown: [0x51, true],
  Insert: [0x52, true], Delete: [0x53, true],
  MetaLeft: [0x5b, true], MetaRight: [0x5c, true], ContextMenu: [0x5d, true]
};

const $ = (id) => document.getElementById(id);

let toastTimer;
function notify(msg, danger = false) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.toggle('danger', danger);
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), danger ? 3800 : 2200);
}

function populateResolutionSelects() {
  const baseOpts = RESOLUTION_PRESETS.map(
    (p) => `<option value="${p.value}">${p.label}</option>`
  ).join('');
  if ($('quickRes')) $('quickRes').innerHTML = baseOpts;
  $('hudResSelect').innerHTML = baseOpts;
  $('hostResPreset').innerHTML = baseOpts + `<option value="custom">${tr('custom')}</option>`;
}

function populateSharePresets() {
  const opts = [`<option value="">${tr('notShared')}</option>`];
  for (const p of state.sharePresets) {
    opts.push(`<option value="${escapeHtml(p.path)}">${escapeHtml(p.label)}</option>`);
  }
  opts.push(`<option value="__custom__">${tr('customPath')}</option>`);
  $('hostSharePreset').innerHTML = opts.join('');
}

function calcAutoResolution() {
  const deck = $('canvasDeck');
  const dpr = window.devicePixelRatio || 1;
  const rawW = deck.clientWidth || window.innerWidth;
  const rawH = deck.clientHeight || (window.innerHeight - (state.isFullscreen ? 0 : 44));
  const w = Math.max(800, Math.min(4096, Math.floor(rawW * dpr))) & ~1;
  const h = Math.max(600, Math.min(2160, Math.floor(rawH * dpr))) & ~1;
  return [w, h];
}

// Desktop scale (percent) sent to the server. In auto-size mode the remote desktop is as large as
// the window in physical pixels, so on a HiDPI display (Retina, 150% Windows) the server must be
// told to draw its UI at that scale, as mstsc / Windows App do; otherwise everything looks tiny.
// Fixed resolutions stay at 100%.
function desktopScaleFor(sess) {
  if (sess && (sess.requestedW || sess.requestedH)) return 100;
  const pct = Math.round(((window.devicePixelRatio || 1) * 100) / 25) * 25;
  return Math.max(100, Math.min(500, pct));
}

function resolveRequestedSize(w, h) {
  if (w >= 640 && h >= 480) {
    return [Math.min(4096, w) & ~1, Math.min(2160, h) & ~1];
  }
  return calcAutoResolution();
}

function resolutionLabel(w, h) {
  return w >= 640 && h >= 480 ? `${w}×${h}` : tr('auto');
}

function presetForSize(w, h) {
  if (!w || !h) return 'auto';
  const match = RESOLUTION_PRESETS.find((p) => p.w === w && p.h === h);
  return match ? match.value : 'custom';
}

// ── Anti-stuck modifier release ───────────────────────────────────────────────

function releaseSessionModifiers(sid) {
  if (!sid || sid === 'home') return;
  if (state.sessions.has(sid)) {
    invoke?.('rdp_release_modifiers', { sessionId: sid });
  }
}

function releaseActiveSessionModifiers() {
  releaseSessionModifiers(state.activeTabId);
}

function setModalOpenFlag(open) {
  state.modalOpen = Boolean(open);
  invoke?.('set_modal_open', { open: state.modalOpen });
  if (typeof syncMistEmbedLayout === 'function') syncMistEmbedLayout();
}

function syncHookToggleUi(sess) {
  const titleBtn = $('btnTitlebarHook');
  const titleLabel = $('titlebarHookLabel');
  if (!sess) {
    titleBtn?.classList.add('hidden');
    return;
  }
  const on = Boolean(sess.hookEnabled);
  titleBtn?.classList.remove('hidden');
  titleBtn?.classList.toggle('on', on);
  if (titleLabel) titleLabel.textContent = on ? tr('shortcutsRemote') : tr('hotkeyLocal');
  if (titleBtn) {
    titleBtn.title = on
      ? tr('systemShortcutsAltTab')
      : tr('hotkeyLocalTip');
  }
}

const AUDIO_SVG_ON = '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/>';
const AUDIO_SVG_OFF = '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/>';

function syncLosslessToggleUi(sess) {
  const btn = $('btnHudLossless');
  if (!btn || !sess) return;
  const on = Boolean(sess.losslessQuality);
  btn.classList.toggle('on', on);
  btn.title = on
    ? tr('lossless32BitQuality')
    : tr('lossyTip');
}

function syncAudioToggleUi(sess) {
  const btn = $('btnHudAudio');
  const icon = $('hudAudioIcon');
  const text = $('hudAudioText');
  if (!btn || !sess) return;
  const on = Boolean(sess.audioEnabled);
  btn.classList.toggle('on', on);
  btn.title = on ? tr('soundOnTip') : tr('soundOffTip');
  if (icon) icon.innerHTML = on ? AUDIO_SVG_ON : AUDIO_SVG_OFF;
  if (text) text.textContent = on ? tr('sound') : tr('muted');
}

async function toggleActiveLosslessMode() {
  const sess = state.sessions.get(state.activeTabId);
  if (!sess) return;
  sess.losslessQuality = !sess.losslessQuality;
  syncLosslessToggleUi(sess);

  if (sess.qualitySwitchRunning) return;
  sess.qualitySwitchRunning = true;
  try {
    let requested;
    do {
      requested = sess.losslessQuality;
      let changedInPlace = false;
      try {
        changedInPlace = await invoke('rdp_set_quality', { sessionId: sess.id, lossless: requested });
      } catch (_) {}
      if (state.sessions.get(sess.id) !== sess) return;
      if (sess.losslessQuality !== requested) continue;

      if (changedInPlace) {
        notify(requested ? tr('losslessOn') : tr('lossyOn'));
      } else {
        notify(tr('rdpQualityReconnect'));
        await reconnectSessionInPlace(sess);
      }
      if (sess.losslessQuality !== requested || state.sessions.get(sess.id) !== sess) continue;

      const owner = getVault(sess.params.vault_id || LOCAL_VAULT);
      if (owner?.data) {
        try {
          const next = { ...owner.data.settings, lossless_quality: requested };
          const data = await invoke('vault_update_settings', { ...vaultArgs(owner.id), settings: next });
          applyVaultData(data, owner.id);
        } catch (_) {}
      }
    } while (state.sessions.get(sess.id) === sess && sess.losslessQuality !== requested);
  } finally {
    sess.qualitySwitchRunning = false;
  }
}

function toggleActiveAudio() {
  const sess = state.sessions.get(state.activeTabId);
  if (!sess) return;
  sess.audioEnabled = !sess.audioEnabled;
  invoke?.('rdp_set_audio_enabled', { sessionId: sess.id, enabled: sess.audioEnabled });
  syncAudioToggleUi(sess);
  notify(sess.audioEnabled ? tr('remoteSoundOn') : tr('remoteSoundOff'));
  setTimeout(() => focusRdpCanvas(sess), 10);
}

function toggleActiveHookMode() {
  const sess = state.sessions.get(state.activeTabId);
  if (!sess) return;
  sess.hookEnabled = !sess.hookEnabled;
  invoke?.('set_keyboard_hook', { enabled: sess.hookEnabled });
  syncHookToggleUi(sess);
  notify(sess.hookEnabled ? tr('hotkeysRemoteNow') : tr('hotkeysLocalNow'));
  setTimeout(() => focusRdpCanvas(sess), 10);
}

// ── HUD Auto-Hide & Pin ───────────────────────────────────────────────────────

let hudHideTimer = null;
let hudLayout = null;

function shouldAllowHudCollapse() {
  if (state.hudPinned || state.hudHovering || state.hudFocusInside || state.hudDragging) return false;
  if (state.activeTabId === 'home') return false;
  const sess = state.sessions.get(state.activeTabId);
  return Boolean(sess && sess.state === 'connected');
}

function showHud() {
  clearTimeout(hudHideTimer);
  $('rdpHudZone').classList.remove('collapsed');
}

function scheduleHudCollapse(delayMs = 850) {
  clearTimeout(hudHideTimer);
  if (!shouldAllowHudCollapse()) {
    $('rdpHudZone').classList.remove('collapsed');
    return;
  }
  hudHideTimer = setTimeout(() => {
    if (shouldAllowHudCollapse()) {
      $('rdpHudZone').classList.add('collapsed');
    }
  }, delayMs);
}

function syncHudPinUi() {
  $('btnHudPin').classList.toggle('on', state.hudPinned);
  $('btnHudPin').title = state.hudPinned ? tr('hudPinned') : tr('hudAuto');
  if (state.hudPinned) {
    showHud();
  } else {
    scheduleHudCollapse(500);
  }
}

function wireHudAutoHide() {
  const zone = $('rdpHudZone');
  const handle = $('hudHandle');

  zone.addEventListener('mouseenter', () => {
    state.hudHovering = true;
    showHud();
  });
  zone.addEventListener('mouseleave', () => {
    state.hudHovering = false;
    scheduleHudCollapse(800);
  });
  handle.addEventListener('mouseenter', () => {
    state.hudHovering = true;
    showHud();
  });
  handle.addEventListener('click', () => {
    showHud();
  });

  // Also reveal when cursor touches the top 8px edge of the RDP stage
  $('viewRdp').addEventListener('mousemove', (e) => {
    if (e.clientY <= (state.isFullscreen ? 8 : 52) && zone.classList.contains('collapsed')) {
      showHud();
      scheduleHudCollapse(1600);
    }
  });

  const resSelect = $('hudResSelect');
  resSelect.addEventListener('focus', () => {
    state.hudFocusInside = true;
    showHud();
  });
  resSelect.addEventListener('blur', () => {
    state.hudFocusInside = false;
    scheduleHudCollapse(700);
  });
}

// ── Dynamic Auto-Resize Observer ──────────────────────────────────────────────

let autoResizeTimer = null;

// Ask the server to match the visible area when the active session is set to "自動".
// Safe to call at any time: it does nothing when the remote size already matches.
function applyAutoResize() {
  if (state.activeTabId === 'home') return;
  const sess = state.sessions.get(state.activeTabId);
  if (!sess || sess.state !== 'connected') return;
  // Only auto-resize sessions configured to "自動" (requestedW === 0 && requestedH === 0)
  if (sess.requestedW !== 0 || sess.requestedH !== 0) return;

  const [w, h] = calcAutoResolution();
  if (Math.abs(w - sess.fbW) <= 4 && Math.abs(h - sess.fbH) <= 4) return;
  // Do not repeat the same request in a burst, but do repeat it later: the remote size still
  // differing means the earlier request never took effect.
  const last = sess.lastAutoResize;
  if (last && last[0] === w && last[1] === h && Date.now() - last[2] < 3000) return;

  sess.lastAutoResize = [w, h, Date.now()];
  invoke?.('rdp_resize', { sessionId: sess.id, width: w, height: h, scale: desktopScaleFor(sess) });
}

function scheduleAutoResize(delay = 350) {
  const activeSess = state.sessions.get(state.activeTabId);
  if (activeSess) refreshSessionPointerCursor(activeSess);
  clearTimeout(autoResizeTimer);
  autoResizeTimer = setTimeout(applyAutoResize, delay);
}

function setupAutoResizeObserver() {
  const deck = $('canvasDeck');
  if (typeof ResizeObserver === 'undefined' || !deck) return;

  const observer = new ResizeObserver(() => scheduleAutoResize());
  observer.observe(deck);
}

// ── Bootstrap & WebSocket Framebuffer Stream ──────────────────────────────────

async function bootstrap() {
  populateResolutionSelects();
  wireWindowControls();
  wireUiEvents();
  wireAppSecurity();
  wireHudAutoHide();
  if (typeof MistHudLayout !== 'undefined') {
    hudLayout = MistHudLayout.mount({
      onDragStart: () => {
        state.hudDragging = true;
        showHud();
      },
      onDragEnd: ({ hovered } = {}) => {
        state.hudDragging = false;
        state.hudHovering = Boolean(hovered);
        scheduleHudCollapse(850);
      }
    });
  }
  wireFullscreenSync();
  setupAutoResizeObserver();
  syncHudPinUi();

  window.addEventListener('blur', releaseActiveSessionModifiers);
  window.__TAURI__?.event?.listen?.('hook-state-changed', (ev) => {
    const enabled = Boolean(ev.payload);
    const sess = state.sessions.get(state.activeTabId);
    if (sess) {
      sess.hookEnabled = enabled;
      syncHookToggleUi(sess);
      notify(enabled ? tr('hotkeysRemoteNow') : tr('hotkeysBackLocal'));
    }
  });
  window.__TAURI__?.event?.listen?.('show-hud', () => {
    if (state.activeTabId !== 'home') {
      showHud();
      scheduleHudCollapse(2600);
    }
  });
  window.__TAURI__?.event?.listen?.('window-focused', () => {
    const activeId = state.activeTabId;
    if (activeId === 'home') return;
    if (document.querySelector('.modal-backdrop.open')) return;
    const tab = state.tabs.find((t) => t.id === activeId);
    if (tab?.type === 'mist_stream') {
      // Leaving an RDP canvas focused while its tab is hidden lets WebView restore DOM focus
      // to that old canvas when the window returns. Drop it, then hand focus to the active
      // MistStream viewer only after the user is no longer interacting with the chrome.
      blurInactiveRdpCanvases();
      invoke?.('set_canvas_focused', { focused: false });
      if (typeof requestActiveMistViewerFocus === 'function') requestActiveMistViewerFocus();
      return;
    }
    const sess = state.sessions.get(activeId);
    if (sess) {
      sess.locksSynced = false;
      setTimeout(() => {
        if (state.activeTabId !== activeId || state.sessions.get(activeId) !== sess) return;
        if (focusRdpCanvas(sess)) {
          invoke?.('set_canvas_focused', { focused: true });
        }
      }, 10);
    }
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      releaseActiveSessionModifiers();
      presentHiddenRdpFrames();
    }
  });

  if (!invoke) return;
  const [secStatus, bioStatus] = await Promise.all([
    invoke('app_security_status'),
    invoke('biometric_status').catch(() => ({ supported: false, enabled: false, has_saved_secrets: false })),
  ]);
  updateBiometricStatus(bioStatus);
  updateAppSecurity(secStatus);
  if (appGate.locked) {
    $('appUnlockPassword').focus();
    if (biometricState.supported && biometricState.enabled) {
      await unlockAppWithBiometrics({ silentCancel: true });
    }
  } else {
    await loadWorkspace();
  }
}

async function loadWorkspace() {
  if (state.workspaceLoaded) return;
  const [info, presets, profiles] = await Promise.all([
    invoke('get_bootstrap_info'),
    invoke('get_default_share_folders').catch(() => []),
    invoke('webdav_profiles')
  ]);
  state.platform = info.platform;
  state.wsPort = info.ws_port;
  state.wsToken = info.ws_token;
  state.sharePresets = Array.isArray(presets) ? presets : [];
  populateSharePresets();
  connectStreamWs();
  renderTabs();
  await initializeVaults(info.vault_status, profiles);
  state.workspaceLoaded = true;
  if (!state.updateUiReady) { state.updateUiReady = true; initUpdateUi(); }
  await loadAutostartStatus();
  await loadAutomationStatus();
  renderVaultGate();
  if (typeof refreshMistHostStatus === 'function') refreshMistHostStatus(true);
  if (typeof triggerLanScan === 'function') triggerLanScan({ silent: true });
}

const wsTextDecoder = new TextDecoder();
const wsTextEncoder = new TextEncoder();
const POINTER_CACHE_MAX = 64;
const pointerCache = new Map();
let pointerCanvas = null;
let pointerCtx = null;
let pointerScaleCanvas = null;
let pointerScaleCtx = null;

function hashPointerBitmap(w, h, hotX, hotY, rgba) {
  let hash = 0x811c9dc5;
  const mix = (v) => {
    hash ^= v & 0xff;
    hash = Math.imul(hash, 0x01000193);
  };
  mix(w); mix(w >> 8);
  mix(h); mix(h >> 8);
  mix(hotX); mix(hotX >> 8);
  mix(hotY); mix(hotY >> 8);
  for (let i = 0; i < rgba.length; i++) {
    hash ^= rgba[i];
    hash = Math.imul(hash, 0x01000193);
  }
  return `${w}x${h}@${hotX},${hotY}:${(hash >>> 0).toString(16)}`;
}

function getSessionPointerScale(sess) {
  const dpr = window.devicePixelRatio || 1;
  if (sess && sess.canvas && sess.fbW > 0 && sess.fbH > 0) {
    const rect = sess.canvas.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      const s = Math.min(rect.width / sess.fbW, rect.height / sess.fbH);
      if (Number.isFinite(s) && s > 0) return s;
    }
  }
  return 1 / dpr;
}

function buildPointerCssCursor(w, h, hotX, hotY, rgba, displayScale = 1) {
  // Remote RDP pointer bitmaps are sized in framebuffer pixels (e.g. 64x64 at 200% Retina DPI).
  // CSS cursor `url(...)` draws in CSS pixels, so we scale by canvas/framebuffer ratio to match
  // the remote desktop scale and prevent 2x/4x bloated cursors on macOS Retina & Windows HiDPI.
  const MAX_CSS_CURSOR = 64;
  let scale = Math.max(0.35, Math.min(1.0, Number.isFinite(displayScale) && displayScale > 0 ? displayScale : 1));
  if (w * scale > MAX_CSS_CURSOR || h * scale > MAX_CSS_CURSOR) {
    scale = Math.min(MAX_CSS_CURSOR / w, MAX_CSS_CURSOR / h);
  }
  const outW = Math.max(1, Math.round(w * scale));
  const outH = Math.max(1, Math.round(h * scale));

  const key = `${hashPointerBitmap(w, h, hotX, hotY, rgba)}->${outW}x${outH}`;
  const cached = pointerCache.get(key);
  if (cached) {
    pointerCache.delete(key);
    pointerCache.set(key, cached);
    return cached;
  }

  if (!pointerCanvas) {
    pointerCanvas = document.createElement('canvas');
    pointerCtx = pointerCanvas.getContext('2d');
  }
  if (pointerCanvas.width !== w || pointerCanvas.height !== h) {
    pointerCanvas.width = w;
    pointerCanvas.height = h;
  }
  const clamped = new Uint8ClampedArray(rgba);
  pointerCtx.putImageData(new ImageData(clamped, w, h), 0, 0);

  let targetCanvas = pointerCanvas;
  let outHotX = Math.max(0, Math.min(w - 1, hotX));
  let outHotY = Math.max(0, Math.min(h - 1, hotY));

  if (outW !== w || outH !== h) {
    outHotX = Math.max(0, Math.min(outW - 1, Math.round(outHotX * (outW / w))));
    outHotY = Math.max(0, Math.min(outH - 1, Math.round(outHotY * (outH / h))));
    if (!pointerScaleCanvas) {
      pointerScaleCanvas = document.createElement('canvas');
      pointerScaleCtx = pointerScaleCanvas.getContext('2d');
    }
    pointerScaleCanvas.width = outW;
    pointerScaleCanvas.height = outH;
    pointerScaleCtx.clearRect(0, 0, outW, outH);
    pointerScaleCtx.imageSmoothingEnabled = true;
    pointerScaleCtx.imageSmoothingQuality = 'high';
    pointerScaleCtx.drawImage(pointerCanvas, 0, 0, outW, outH);
    targetCanvas = pointerScaleCanvas;
  }

  const dataUrl = targetCanvas.toDataURL('image/png');
  const css = `url("${dataUrl}") ${outHotX} ${outHotY}, default`;
  pointerCache.set(key, css);
  if (pointerCache.size > POINTER_CACHE_MAX) {
    pointerCache.delete(pointerCache.keys().next().value);
  }
  return css;
}

function applySessionCursor(sess, cssCursor) {
  if (sess.lastCursor === cssCursor) return;
  sess.lastCursor = cssCursor;
  sess.canvas.style.cursor = cssCursor;
}

function refreshSessionPointerCursor(sess) {
  if (!sess || !sess.lastPointerRaw) return;
  const p = sess.lastPointerRaw;
  const css = buildPointerCssCursor(p.w, p.h, p.hotX, p.hotY, p.rgba, getSessionPointerScale(sess));
  applySessionCursor(sess, css);
}

function markDirtyRect(sess, x, y, w, h) {
  if (w <= 0 || h <= 0) return;
  const x0 = Math.max(0, x);
  const y0 = Math.max(0, y);
  const x1 = Math.min(sess.fbW, x + w);
  const y1 = Math.min(sess.fbH, y + h);
  if (x1 <= x0 || y1 <= y0) return;
  if (!sess.dirty) {
    sess.dirty = true;
    sess.dirtyMinX = x0;
    sess.dirtyMinY = y0;
    sess.dirtyMaxX = x1;
    sess.dirtyMaxY = y1;
  } else {
    if (x0 < sess.dirtyMinX) sess.dirtyMinX = x0;
    if (y0 < sess.dirtyMinY) sess.dirtyMinY = y0;
    if (x1 > sess.dirtyMaxX) sess.dirtyMaxX = x1;
    if (y1 > sess.dirtyMaxY) sess.dirtyMaxY = y1;
  }
}

// Keyboard input goes over the ordered loopback socket (IPC calls can reorder or stall).
function sendInputFrame(kind, sid, body) {
  const ws = state.ws;
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  const sidBytes = wsTextEncoder.encode(sid);
  const frame = new Uint8Array(3 + sidBytes.length + body.length);
  frame[0] = kind;
  frame[1] = sidBytes.length & 0xff;
  frame[2] = sidBytes.length >> 8;
  frame.set(sidBytes, 3);
  frame.set(body, 3 + sidBytes.length);
  ws.send(frame);
  return true;
}

function sendKey(sid, scancode, extended, pressed) {
  if (state.activeTabId !== sid) return;
  const flags = (extended ? 1 : 0) | (pressed ? 2 : 0);
  if (!sendInputFrame(0x10, sid, [scancode, flags])) {
    invoke?.('rdp_key', { sessionId: sid, scancode, extended, pressed });
  }
}

function sendUnicode(sid, codeUnit, pressed) {
  if (state.activeTabId !== sid) return;
  if (!sendInputFrame(0x11, sid, [codeUnit & 0xff, codeUnit >> 8, pressed ? 1 : 0])) {
    invoke?.('rdp_unicode', { sessionId: sid, codeUnit, pressed });
  }
}

const MOUSE_ACTIONS = { move: 0, down: 1, up: 2, wheel: 3, hwheel: 4 };
function sendMouse(sid, x, y, button, action, wheelDelta) {
  if (state.activeTabId !== sid) return;
  const d = wheelDelta & 0xffff;
  if (!sendInputFrame(0x12, sid, [x & 0xff, x >> 8, y & 0xff, y >> 8, button, MOUSE_ACTIONS[action], d & 0xff, d >> 8])) {
    invoke?.('rdp_mouse', { sessionId: sid, x, y, button, action, wheelDelta });
  }
}

function connectStreamWs() {
  const url = `ws://127.0.0.1:${state.wsPort}/?token=${state.wsToken}`;
  const ws = new WebSocket(url);
  ws.binaryType = 'arraybuffer';
  state.ws = ws;

  ws.onmessage = (ev) => {
    if (state.ws !== ws) return;
    const buf = ev.data;
    if (!(buf instanceof ArrayBuffer) || buf.byteLength < 1) return;
    const view = new DataView(buf);
    const kind = view.getUint8(0);

    if (kind === 0x02) {
      if (buf.byteLength < 13) return;
      const sidLen = view.getUint16(1, true);
      if (buf.byteLength < 13 + sidLen) return;
      const sidBytes = new Uint8Array(buf, 3, sidLen);
      const sid = wsTextDecoder.decode(sidBytes);
      let off = 3 + sidLen;
      const fbW = view.getUint16(off, true); off += 2;
      const fbH = view.getUint16(off, true); off += 2;

      const rectCount = view.getUint16(off, true); off += 2;
      const ack = new Uint8Array(buf, off, 4); off += 4;
      const acknowledge = () => {
        if (state.ws === ws) sendInputFrame(0x13, sid, ack);
      };
      const sess = state.sessions.get(sid);
      if (!sess) {
        acknowledge();
        return;
      }
      if (sess.backCanvas.width !== fbW || sess.backCanvas.height !== fbH) {
        sess.backCanvas.width = fbW;
        sess.backCanvas.height = fbH;
        sess.canvas.width = fbW;
        sess.canvas.height = fbH;
        sess.fbW = fbW;
        sess.fbH = fbH;
        markDirtyRect(sess, 0, 0, fbW, fbH);
      }

      let updated = false;
      for (let i = 0; i < rectCount; i++) {
        if (off + 8 > buf.byteLength) break;
        const left = view.getUint16(off, true); off += 2;
        const top = view.getUint16(off, true); off += 2;
        const rw = view.getUint16(off, true); off += 2;
        const rh = view.getUint16(off, true); off += 2;
        const expected = rw * rh * 4;
        if (rw > 0 && rh > 0 && off + expected <= buf.byteLength) {
          const rgba = new Uint8ClampedArray(buf, off, expected);
          const img = new ImageData(rgba, rw, rh);
          sess.backCtx.putImageData(img, left, top);
          markDirtyRect(sess, left, top, rw, rh);
          updated = true;
        }
        off += expected;
      }
      if (updated) {
        sess.acknowledgeFrame = acknowledge;
        schedulePresent(sess);
      } else {
        acknowledge();
      }
    } else if (kind === 0x03) {
      const jsonBytes = new Uint8Array(buf, 1);
      try {
        const payload = JSON.parse(wsTextDecoder.decode(jsonBytes));
        handleSessionStatus(payload);
      } catch (_) {}
    } else if (kind === 0x04) {
      if (buf.byteLength < 4) return;
      const sidLen = view.getUint16(1, true);
      if (3 + sidLen + 1 > buf.byteLength) return;
      const sidBytes = new Uint8Array(buf, 3, sidLen);
      const sid = wsTextDecoder.decode(sidBytes);
      const sess = state.sessions.get(sid);
      if (!sess) return;
      let off = 3 + sidLen;
      const subkind = view.getUint8(off); off += 1;
      if (subkind === 0) {
        sess.lastPointerRaw = null;
        applySessionCursor(sess, 'default');
      } else if (subkind === 1) {
        sess.lastPointerRaw = null;
        applySessionCursor(sess, 'none');
      } else if (subkind === 2) {
        if (off + 8 > buf.byteLength) return;
        const pw = view.getUint16(off, true); off += 2;
        const ph = view.getUint16(off, true); off += 2;
        const hotX = view.getUint16(off, true); off += 2;
        const hotY = view.getUint16(off, true); off += 2;
        const expected = pw * ph * 4;
        if (pw === 0 || ph === 0 || off + expected > buf.byteLength) {
          sess.lastPointerRaw = null;
          applySessionCursor(sess, 'none');
          return;
        }
        const rgba = new Uint8Array(buf, off, expected);
        sess.lastPointerRaw = { w: pw, h: ph, hotX, hotY, rgba: new Uint8Array(rgba) };
        const css = buildPointerCssCursor(pw, ph, hotX, hotY, rgba, getSessionPointerScale(sess));
        applySessionCursor(sess, css);
      }
    }
  };

  ws.onclose = () => {
    setTimeout(() => {
      if (state.ws === ws) connectStreamWs();
    }, 1000);
  };
}

function schedulePresent(sess) {
  if (!sess.dirty || sess.presentRaf) return;
  if (document.hidden) {
    presentSession(sess);
  } else {
    sess.presentRaf = requestAnimationFrame(() => presentSession(sess));
  }
}

function presentHiddenRdpFrames() {
  for (const sess of state.sessions.values()) {
    if (sess.presentRaf) cancelAnimationFrame(sess.presentRaf);
    presentSession(sess);
  }
}

function presentSession(sess) {
  sess.presentRaf = 0;
  if (!sess.dirty) return;
  const x = sess.dirtyMinX;
  const y = sess.dirtyMinY;
  const w = sess.dirtyMaxX - x;
  const h = sess.dirtyMaxY - y;
  sess.dirty = false;
  if (w > 0 && h > 0) {
    sess.ctx.drawImage(sess.backCanvas, x, y, w, h, x, y, w, h);
  }
  const acknowledge = sess.acknowledgeFrame;
  sess.acknowledgeFrame = null;
  acknowledge?.();
}

function handleSessionStatus(payload) {
  const sess = state.sessions.get(payload.session_id);
  if (!sess) return;
  const wasConnected = sess.state === 'connected';
  sess.state = payload.state;
  if (payload.state === 'connected' && !sess.recentRecorded) {
    sess.recentRecorded = true;
    const opts = sess.params;
    recordRecentSession({
      protocol: 'rdp', target: opts.host, port: opts.port || 3389,
      label: opts.title || opts.host, hostId: opts.host_id || null, vaultId: opts.vault_id || null
    });
  } else if (wasConnected !== (payload.state === 'connected')) {
    renderHosts();
  }
  sess.code = payload.code || null;
  sess.message = payload.message || '';
  if (payload.width) sess.fbW = payload.width;
  if (payload.height) sess.fbH = payload.height;
  if (payload.rtt_ms != null) sess.rttMs = payload.rtt_ms;

  if (payload.state === 'error' && payload.code === 'AUTH_FAILED') {
    notify(payload.message || tr('badCredentials'), true);
  }

  renderTabs();
  if (state.activeTabId === payload.session_id) {
    renderActiveRdpChrome(sess);
    if (payload.state === 'connected' && !document.querySelector('.modal-backdrop.open')) {
      sess.locksSynced = false;
      setTimeout(() => {
        if (focusRdpCanvas(sess)) {
          invoke?.('set_canvas_focused', { focused: true });
        }
      }, 20);
    }
    // The window may have been resized while this session was still connecting (the observer
    // skips sessions that are not connected yet), so re-check once the session is up.
    if (payload.state === 'connected') scheduleAutoResize(250);
  }
}

// ── Custom Window Controls & Fullscreen ───────────────────────────────────────

function wireWindowControls() {
  const startDrag = (e) => {
    if (e.button !== 0) return;
    if (e.detail === 2) {
      toggleMaximize();
    } else {
      invoke?.('win_start_drag');
    }
  };
  $('dragBrand').addEventListener('mousedown', startDrag);
  $('dragSpacer').addEventListener('mousedown', startDrag);

  $('btnWinMin').onclick = () => invoke?.('win_minimize');
  $('btnWinMax').onclick = toggleMaximize;
  $('btnWinClose').onclick = () => invoke?.('win_close');
}

async function toggleMaximize() {
  if (!invoke) return;
  state.isMaximized = await invoke('win_toggle_maximize');
}

function applyFullscreenUi(fs) {
  state.isFullscreen = Boolean(fs);
  document.body.classList.toggle('is-fullscreen', state.isFullscreen);
  $('btnHudFullscreen').classList.toggle('on', state.isFullscreen);
  $('btnHudFullscreen').title = state.isFullscreen ? tr('exitFullscreen') : tr('fullscreen');
  if (typeof syncMistEmbedLayout === 'function') syncMistEmbedLayout();
  hudLayout?.refresh();
}

async function toggleFullscreen() {
  if (!invoke) return;
  try {
    const fs = await invoke('win_toggle_fullscreen');
    applyFullscreenUi(fs);
  } catch (e) {
    notify(String(e), true);
  }
}

async function ensureExitFullscreen() {
  if (!state.isFullscreen || !invoke) return;
  try {
    await invoke('win_set_fullscreen', { fullscreen: false });
  } catch (_) {}
  applyFullscreenUi(false);
}

let fsSyncTimer = null;
function wireFullscreenSync() {
  window.__TAURI__?.event?.listen?.('fullscreen-changed', (ev) => {
    if (typeof ev.payload === 'boolean' && ev.payload !== state.isFullscreen) {
      applyFullscreenUi(ev.payload);
    }
  });
  window.addEventListener('resize', () => {
    if (!invoke) return;
    clearTimeout(fsSyncTimer);
    fsSyncTimer = setTimeout(async () => {
      try {
        const fs = await invoke('win_is_fullscreen');
        if (typeof fs === 'boolean' && fs !== state.isFullscreen) {
          applyFullscreenUi(fs);
        }
      } catch (_) {}
    }, 140);
  });
}

function renderTabs() {
  $('tabStrip').innerHTML = state.tabs.map((t) => {
    let dot = '';
    if (t.type === 'rdp') {
      const s = state.sessions.get(t.id);
      const cls = s?.state === 'connected' ? '' : s?.state === 'error' ? 'error' : 'connecting';
      dot = `<span class="tab-dot ${cls}"></span>`;
    } else if (t.type === 'mist_stream') {
      const ms = typeof mistState !== 'undefined' ? mistState.sessions?.get(t.id) : null;
      const cls = ms?.state === 'connected' ? 'mist' : ms?.state === 'error' ? 'error' : 'connecting';
      dot = `<span class="tab-dot ${cls}"></span>`;
    } else {
      dot = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>`;
    }
    const closable = t.type === 'rdp' || t.type === 'mist_stream';
    return `
      <div class="tab ${t.id === state.activeTabId ? 'active' : ''}" data-tab="${t.id}">
        ${dot}
        <span class="tab-label">${escapeHtml(t.title)}</span>
        ${closable ? `<span class="tab-close" data-close-tab="${t.id}">×</span>` : ''}
      </div>
    `;
  }).join('');
}

function rdpCanvasTabActive(sid) {
  if (state.activeTabId !== sid) return false;
  const tab = state.tabs.find((t) => t.id === sid);
  return Boolean(tab && tab.type === 'rdp' && state.sessions.has(sid));
}

function blurInactiveRdpCanvases() {
  let blurred = false;
  for (const [sid, sess] of state.sessions.entries()) {
    if (sid === state.activeTabId) continue;
    if (typeof sess.canvas?.blur === 'function') {
      sess.canvas.blur();
      blurred = true;
    }
  }
  return blurred;
}

// Delayed focus calls must re-check the tab that is selected when the timer actually fires.
function focusRdpCanvas(sess) {
  if (!sess || state.sessions.get(sess.id) !== sess) return false;
  if (!rdpCanvasTabActive(sess.id)) return false;
  if (typeof appGate !== 'undefined' && appGate.locked) return false;
  if (state.gateVisible) return false;
  if (typeof document.querySelector === 'function'
    && document.querySelector('dialog[open], .modal-backdrop.open')) return false;
  if (!sess.canvas?.classList?.contains('active')) return false;
  sess.canvas.focus();
  return document.activeElement === sess.canvas;
}

function selectTab(id) {
  if (appGate.locked) return;
  const prevId = state.activeTabId;
  const prevSess = state.sessions.get(prevId);
  if (prevId !== 'home' && prevId !== id) {
    releaseSessionModifiers(prevId);
  }
  // Blur synchronously while the window still has focus. Merely dropping .active relies on
  // the next style/layout pass, which may not run before an embedded viewer takes foreground.
  if (prevId !== id && prevSess) {
    prevSess.canvas?.blur?.();
  }

  state.activeTabId = id;
  renderTabs();

  const tab = state.tabs.find((t) => t.id === id);
  const isHome = !tab || tab.type === 'home';
  const isMist = tab?.type === 'mist_stream';
  if (isHome || isMist) {
    ensureExitFullscreen();
  }
  renderVaultGate();

  for (const [sid, sess] of state.sessions.entries()) {
    sess.canvas.classList.toggle('active', sid === id);
  }

  if (isHome) {
    invoke?.('set_canvas_focused', { focused: false });
    invoke?.('set_active_rdp_tab', { sessionId: null });
    syncHookToggleUi(null);
  } else if (isMist) {
    invoke?.('set_canvas_focused', { focused: false });
    invoke?.('set_active_rdp_tab', { sessionId: null });
    syncHookToggleUi(null);
    if (typeof renderActiveMistStage === 'function') {
      renderActiveMistStage(id);
    }
  } else {
    const sess = state.sessions.get(id);
    if (sess) {
      sess.locksSynced = false;
      invoke?.('set_canvas_focused', { focused: false });
      invoke?.('set_active_rdp_tab', { sessionId: id });
      invoke?.('set_keyboard_hook', { enabled: sess.hookEnabled });
      renderActiveRdpChrome(sess);
      scheduleAutoResize(250);
      setTimeout(() => {
        if (focusRdpCanvas(sess)) {
          invoke?.('set_canvas_focused', { focused: true });
        }
      }, 20);
    }
  }
  if (typeof syncMistEmbedLayout === 'function') syncMistEmbedLayout();
  hudLayout?.refresh();
}

function renderActiveRdpChrome(sess) {
  syncHookToggleUi(sess);
  syncLosslessToggleUi(sess);
  syncAudioToggleUi(sess);
  $('hudShareBadge').classList.toggle('hidden', !sess.sharedFolder);
  if (sess.sharedFolder) {
    $('hudShareBadge').title = sess.sharedFolder;
  }

  const hudSelect = $('hudResSelect');
  const presetVal = presetForSize(sess.requestedW, sess.requestedH);
  if ([...hudSelect.options].some((o) => o.value === presetVal)) {
    hudSelect.value = presetVal;
  } else {
    hudSelect.value = 'auto';
  }

  const rtt = sess.rttMs != null ? ` · ${sess.rttMs}ms` : '';
  $('hudTelemetry').textContent =
    sess.state === 'connected' ? `${sess.fbW}×${sess.fbH}${rtt}` : (sess.state === 'connecting' ? tr('connecting') : tr('disconnectedState'));

  const overlay = $('sessionOverlay');
  const card = $('overlayCard');
  if (sess.state === 'connected') {
    overlay.classList.add('hidden');
    scheduleHudCollapse(1200);
  } else {
    overlay.classList.remove('hidden');
    showHud();
    const isConnecting = sess.state === 'connecting';
    const isAuthError = sess.state === 'error' && sess.code === 'AUTH_FAILED';
    card.classList.toggle('auth-error', isAuthError);
    $('overlaySpinner').classList.toggle('hidden', !isConnecting);
    $('overlayActions').classList.toggle('hidden', isConnecting);
    $('btnOverlayReprompt').classList.toggle('hidden', !isAuthError);
    $('btnOverlayRetry').classList.toggle('hidden', isAuthError);
    $('overlayTitle').textContent = isConnecting
      ? tr('connecting2')
      : (isAuthError ? (sess.message || tr('badCredentials')) : tr('connectionLost'));
    $('overlayMsg').textContent = isAuthError ? `${sess.params.host}${sess.params.port !== 3389 ? ':' + sess.params.port : ''}` : (sess.message || '');
  }
  hudLayout?.refresh();
}

function initiateHostConnect(host, protocol = host.protocol || 'rdp') {
  const target = hostAddresses(host)[protocol];
  if (!target) return;
  if (protocol === 'mist_stream') {
    launchMistConnect({
      host_id: host.id && host.id !== 'quick' ? host.id : null,
      vault_id: host.vault_id || null,
      target,
      label: host.name || target,
      clipboard_enabled: host.clipboard_enabled ?? true
    });
    return;
  }
  host = { ...host, address: target };
  const [w, h] = resolveRequestedSize(host.width || 0, host.height || 0);
  const needUser = !host.username;
  const needPwd = !hostHasPassword(host, 'rdp');

  if (needUser || needPwd) {
    openPromptModal({
      title: host.name || host.address,
      errorMsg: '',
      needUser,
      defaultUser: host.domain && host.username ? `${host.domain}\\${host.username}` : (host.username || ''),
      canUpdateSaved: false,
      onSubmit: ({ username, password }) => {
        launchRdpSession({
          title: host.name || host.address,
          host_id: host.id && host.id !== 'quick' ? host.id : null,
          vault_id: host.vault_id,
          host: host.address,
          port: host.port || 3389,
          username: username || host.username || null,
          password,
          width: w,
          height: h,
          requestedW: host.width || 0,
          requestedH: host.height || 0,
          clipboard_enabled: host.clipboard_enabled ?? true,
          hook_enabled: host.keyboard_hook_enabled ?? true,
          audio_enabled: host.audio_enabled ?? true,
          shared_folder: host.shared_folder || ''
        });
      }
    });
    return;
  }

  launchRdpSession({
    title: host.name || host.address,
    host_id: host.id,
    vault_id: host.vault_id,
    host: host.address,
    port: host.port || 3389,
    username: host.username,
    password: null,
    width: w,
    height: h,
    requestedW: host.width || 0,
    requestedH: host.height || 0,
    clipboard_enabled: host.clipboard_enabled ?? true,
    hook_enabled: host.keyboard_hook_enabled ?? true,
    audio_enabled: host.audio_enabled ?? true,
    shared_folder: host.shared_folder || ''
  });
}

async function launchRdpSession(opts) {
  const sid = `rdp-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
  const canvas = document.createElement('canvas');
  canvas.className = 'rdp-canvas';
  canvas.tabIndex = 0;
  canvas.width = opts.width;
  canvas.height = opts.height;
  bindCanvasInput(canvas, sid);
  $('canvasDeck').appendChild(canvas);

  // Offscreen backbuffer paired with rAF atomic swap eliminates scanlines/tearing
  const backCanvas = document.createElement('canvas');
  backCanvas.width = opts.width;
  backCanvas.height = opts.height;

  const sess = {
    id: sid,
    canvas,
    ctx: canvas.getContext('2d', { alpha: false, desynchronized: false }),
    backCanvas,
    backCtx: backCanvas.getContext('2d', { alpha: false }),
    dirty: false,
    dirtyMinX: 0,
    dirtyMinY: 0,
    dirtyMaxX: 0,
    dirtyMaxY: 0,
    lastCursor: 'default',
    presentRaf: 0,
    fbW: opts.width,
    fbH: opts.height,
    requestedW: opts.requestedW || 0,
    requestedH: opts.requestedH || 0,
    lastAutoResize: null,
    state: 'connecting',
    code: null,
    message: `${opts.host}${opts.port !== 3389 ? ':' + opts.port : ''}`,
    rttMs: null,
    hookEnabled: opts.hook_enabled ?? true,
    clipEnabled: opts.clipboard_enabled ?? true,
    audioEnabled: opts.audio_enabled ?? true,
    losslessQuality: opts.lossless_quality ?? (getVault(opts.vault_id)?.data?.settings.lossless_quality ?? currentPreferences().lossless_quality),
    sharedFolder: opts.shared_folder || '',
    params: opts
  };
  state.sessions.set(sid, sess);
  state.tabs.push({ id: sid, type: 'rdp', title: opts.title });
  selectTab(sid);

  await connectSessionTransport(sess, opts.width, opts.height);
}

async function connectSessionTransport(sess, width, height) {
  const opts = sess.params;
  try {
    await invoke('rdp_connect', {
      req: {
        session_id: sess.id,
        host_id: opts.host_id || null,
        vault_id: vaultArgs(opts.vault_id || LOCAL_VAULT).vaultId,
        host: opts.host,
        port: opts.port || 3389,
        username: opts.username || null,
        domain: null,
        password: opts.password || null,
        width,
        height,
        clipboard_enabled: sess.clipEnabled,
        audio_enabled: sess.audioEnabled,
        lossless_quality: sess.losslessQuality,
        shared_folder: sess.sharedFolder || null,
        scale: desktopScaleFor(sess)
      }
    });
  } catch (err) {
    sess.state = 'error';
    const msg = String(err);
    sess.code = (msg === 'NEED_PASSWORD' || msg === 'NEED_CREDENTIALS') ? 'AUTH_FAILED' : 'ERROR';
    sess.message = msg === 'NEED_PASSWORD' ? tr('enterPassword') : msg;
    renderTabs();
    if (state.activeTabId === sess.id) {
      renderActiveRdpChrome(sess);
    }
  }
}

async function reconnectSessionInPlace(sess) {
  const [w, h] = sess.fbW >= 640 && sess.fbH >= 480
    ? [sess.fbW, sess.fbH]
    : resolveRequestedSize(sess.requestedW || 0, sess.requestedH || 0);
  sess.state = 'connecting';
  sess.code = null;
  sess.message = `${sess.params.host}${sess.params.port !== 3389 ? ':' + sess.params.port : ''}`;
  sess.locksSynced = false;
  sess.lastPointerRaw = null;
  applySessionCursor(sess, 'default');
  renderTabs();
  if (state.activeTabId === sess.id) {
    renderActiveRdpChrome(sess);
  }
  await connectSessionTransport(sess, w, h);
}

function closeRdpTab(sid) {
  if (!state.sessions.has(sid)) return;
  markAppActivity();
  invoke?.('rdp_disconnect', { sessionId: sid });
  const sess = state.sessions.get(sid);
  if (sess) {
    if (sess.presentRaf) cancelAnimationFrame(sess.presentRaf);
    sess.canvas.remove();
    state.sessions.delete(sid);
    renderHosts();
  }
  const idx = state.tabs.findIndex((t) => t.id === sid);
  if (idx > 0) state.tabs.splice(idx, 1);
  if (state.activeTabId === sid) {
    selectTab(state.tabs[Math.max(0, idx - 1)].id);
  } else {
    renderTabs();
  }
}

// ── Keyboard & Mouse Input ────────────────────────────────────────────────────

function bindCanvasInput(canvas, sid) {
  const mapCoords = (e) => {
    const rect = canvas.getBoundingClientRect();
    const sess = state.sessions.get(sid);
    if (!sess || rect.width <= 0 || rect.height <= 0) return [0, 0];
    const scale = Math.min(rect.width / sess.fbW, rect.height / sess.fbH);
    const drawW = sess.fbW * scale;
    const drawH = sess.fbH * scale;
    const offX = (rect.width - drawW) / 2;
    const offY = (rect.height - drawH) / 2;
    const x = Math.round(((e.clientX - rect.left - offX) / drawW) * sess.fbW);
    const y = Math.round(((e.clientY - rect.top - offY) / drawH) * sess.fbH);
    return [
      Math.max(0, Math.min(sess.fbW - 1, x)),
      Math.max(0, Math.min(sess.fbH - 1, y))
    ];
  };

  canvas.addEventListener('contextmenu', (e) => e.preventDefault());
  canvas.addEventListener('auxclick', (e) => {
    e.preventDefault();
    if (e.button >= 3) e.stopPropagation();
  });
  canvas.addEventListener('focus', () => {
    if (!rdpCanvasTabActive(sid) || !canvas.classList.contains('active')) {
      canvas.blur();
      return;
    }
    invoke?.('set_canvas_focused', { focused: true });
  });
  canvas.addEventListener('blur', () => {
    const now = document.activeElement;
    if (now && now !== canvas && now.classList?.contains('rdp-canvas') && now.classList.contains('active')) {
      return;
    }
    invoke?.('set_canvas_focused', { focused: false });
  });

  let lastMove = 0;
  canvas.addEventListener('mousemove', (e) => {
    const now = performance.now();
    if (now - lastMove < 8) return;
    lastMove = now;
    const [x, y] = mapCoords(e);
    sendMouse(sid, x, y, 0, 'move', 0);
  });

  canvas.addEventListener('mousedown', (e) => {
    e.preventDefault();
    if (rdpCanvasTabActive(sid)) canvas.focus();
    const [x, y] = mapCoords(e);
    sendMouse(sid, x, y, e.button, 'down', 0);
  });

  canvas.addEventListener('mouseup', (e) => {
    e.preventDefault();
    const [x, y] = mapCoords(e);
    sendMouse(sid, x, y, e.button, 'up', 0);
  });

  let wheelAccY = 0;
  let wheelAccX = 0;
  let wheelLastTs = 0;
  canvas.addEventListener('wheel', (e) => {
    e.preventDefault();
    const modeScale = e.deltaMode === 1 ? 33 : (e.deltaMode === 2 ? 300 : 1);
    const dyPx = (e.deltaY || 0) * modeScale;
    const dxPx = (e.deltaX || 0) * modeScale;
    if (dyPx === 0 && dxPx === 0) return;

    const now = performance.now();
    if (now - wheelLastTs > 250) {
      wheelAccY = 0;
      wheelAccX = 0;
    }
    wheelLastTs = now;

    const [x, y] = mapCoords(e);
    // 100 CSS px ~= 120 Windows WHEEL_DELTA units (1 notch).
    // High-frequency macOS trackpad deltas (1..8 px/frame) accumulate smoothly instead of
    // firing a full +-120 notch per event; discrete Windows mouse wheels (~100 px) emit +-120 immediately.
    const UNITS_PER_PX = 1.2;
    const MIN_EMIT_UNITS = 15;
    const MAX_STEP_UNITS = 240;

    if (Math.abs(dyPx) >= Math.abs(dxPx)) {
      const addY = -dyPx * UNITS_PER_PX;
      if (wheelAccY !== 0 && Math.sign(wheelAccY) !== Math.sign(addY)) wheelAccY = 0;
      wheelAccY += addY;
      if (Math.abs(wheelAccY) >= MIN_EMIT_UNITS) {
        const step = Math.max(-MAX_STEP_UNITS, Math.min(MAX_STEP_UNITS, Math.trunc(wheelAccY)));
        wheelAccY -= step;
        if (step !== 0) sendMouse(sid, x, y, 0, 'wheel', step);
      }
    } else {
      const addX = dxPx * UNITS_PER_PX;
      if (wheelAccX !== 0 && Math.sign(wheelAccX) !== Math.sign(addX)) wheelAccX = 0;
      wheelAccX += addX;
      if (Math.abs(wheelAccX) >= MIN_EMIT_UNITS) {
        const step = Math.max(-MAX_STEP_UNITS, Math.min(MAX_STEP_UNITS, Math.trunc(wheelAccX)));
        wheelAccX -= step;
        if (step !== 0) sendMouse(sid, x, y, 0, 'hwheel', step);
      }
    }
  }, { passive: false });

  const resolveScancode = (e) => {
    const code = e.code || '';
    if (state.platform === 'macos' && (getVault(state.sessions.get(sid)?.params.vault_id)?.data?.settings || currentPreferences()).mac_cmd_to_ctrl) {
      if (code === 'MetaLeft') return [0x1d, false];
      if (code === 'MetaRight') return [0x1d, true];
    }
    if (code && SCANCODE_MAP[code]) {
      return SCANCODE_MAP[code];
    }
    // Fallback for Chromium/WebView2 on Windows 11 with Microsoft IME (Chromium #380704156),
    // where Right Shift reports e.code === "" and e.location === 0 while Left Shift reports ShiftLeft/1.
    if (e.key === 'Shift' || e.keyCode === 16) {
      return e.location === 1 ? [0x2a, false] : [0x36, false];
    }
    if (e.key === 'Control' || e.keyCode === 17) {
      return e.location === 2 ? [0x1d, true] : [0x1d, false];
    }
    if (e.key === 'Alt' || e.keyCode === 18) {
      return e.location === 2 ? [0x38, true] : [0x38, false];
    }
    return null;
  };

  const isPureModifierKey = (e) =>
    e.key === 'Shift' || e.key === 'Control' || e.key === 'Alt' || e.key === 'Meta'
    || e.keyCode === 16 || e.keyCode === 17 || e.keyCode === 18;

  canvas.addEventListener('keydown', (e) => {
    if (!rdpCanvasTabActive(sid)) return;
    if (e.isComposing && !isPureModifierKey(e)) return;

    // On macOS (or non-Windows), sync CapsLock/NumLock/ScrollLock state on first keypress after focus
    const sess = state.sessions.get(sid);
    if (state.platform !== 'windows' && sess && !sess.locksSynced && typeof e.getModifierState === 'function') {
      sess.locksSynced = true;
      invoke?.('rdp_sync_locks', {
        sessionId: sid,
        scroll: Boolean(e.getModifierState('ScrollLock')),
        num: Boolean(e.getModifierState('NumLock')),
        caps: Boolean(e.getModifierState('CapsLock'))
      });
    }

    // Native mstsc meta-shortcut fallbacks (active on macOS or when OS hook isn't active)
    if (e.ctrlKey && e.altKey && !e.metaKey) {
      if (e.code === 'End') {
        e.preventDefault();
        invoke?.('rdp_ctrl_alt_del', { sessionId: sid });
        return;
      }
      if (e.code === 'Home') {
        e.preventDefault();
        showHud();
        scheduleHudCollapse(2600);
        return;
      }
      if (e.code === 'Pause') {
        e.preventDefault();
        toggleFullscreen();
        return;
      }
      if (e.code === 'NumpadSubtract') {
        e.preventDefault();
        invoke?.('rdp_remote_action', { sessionId: sid, action: 'screenshot_window' });
        return;
      }
      if (e.code === 'NumpadAdd') {
        e.preventDefault();
        invoke?.('rdp_remote_action', { sessionId: sid, action: 'screenshot_screen' });
        return;
      }
    }
    if (e.altKey && !e.ctrlKey && !e.metaKey) {
      if (e.code === 'Home') {
        e.preventDefault();
        invoke?.('rdp_remote_action', { sessionId: sid, action: 'start_menu' });
        return;
      }
      if (e.code === 'Delete') {
        e.preventDefault();
        invoke?.('rdp_remote_action', { sessionId: sid, action: 'window_menu' });
        return;
      }
      if (e.code === 'Insert') {
        e.preventDefault();
        invoke?.('rdp_remote_action', { sessionId: sid, action: 'cycle_order' });
        return;
      }
      if (e.code === 'PageUp') {
        e.preventDefault();
        invoke?.('rdp_remote_action', { sessionId: sid, action: 'switch_app_next' });
        return;
      }
      if (e.code === 'PageDown') {
        e.preventDefault();
        invoke?.('rdp_remote_action', { sessionId: sid, action: 'switch_app_prev' });
        return;
      }
    }
    if (e.code === 'Pause') {
      e.preventDefault();
      invoke?.('rdp_pause', { sessionId: sid });
      return;
    }

    const sc = resolveScancode(e);
    if (!sc) return;
    e.preventDefault();
    sendKey(sid, sc[0], sc[1], true);
  });

  canvas.addEventListener('keyup', (e) => {
    if (!rdpCanvasTabActive(sid)) return;
    if (e.isComposing && !isPureModifierKey(e)) return;
    if (e.code === 'Pause') {
      e.preventDefault();
      return;
    }
    const sc = resolveScancode(e);
    if (!sc) return;
    e.preventDefault();
    sendKey(sid, sc[0], sc[1], false);
  });

  canvas.addEventListener('compositionend', (e) => {
    if (!rdpCanvasTabActive(sid)) return;
    const text = e.data || '';
    for (let i = 0; i < text.length; i++) {
      const cu = text.charCodeAt(i);
      sendUnicode(sid, cu, true);
      sendUnicode(sid, cu, false);
    }
  });
}

// ── UI Event Wiring ───────────────────────────────────────────────────────────

function wireUiEvents() {
  wireVaultUi();
  if (typeof wireMistUi === 'function') wireMistUi();
  const closeAnyTab = (id) => {
    if (state.sessions.has(id)) {
      closeRdpTab(id);
    } else if (typeof closeMistTab === 'function') {
      closeMistTab(id);
    }
  };
  const tabs = $('tabStrip');
  tabs.onclick = (event) => {
    const close = event.target.closest('[data-close-tab]');
    const tab = event.target.closest('[data-tab]');
    if (close) closeAnyTab(close.dataset.closeTab);
    else if (tab) selectTab(tab.dataset.tab);
  };
  const middleTab = (event) => {
    const id = event.target.closest('[data-tab]')?.dataset.tab;
    const isClosable = state.sessions.has(id) || (typeof mistState !== 'undefined' && mistState.sessions?.has(id));
    return event.button === 1 && isClosable ? id : null;
  };
  tabs.onmousedown = (event) => { if (middleTab(event)) event.preventDefault(); };
  tabs.onauxclick = (event) => {
    const id = middleTab(event);
    if (id) {
      event.preventDefault();
      closeAnyTab(id);
    }
  };

  $('btnGateImport').onclick = () => { $('importModal').classList.add('open'); setModalOpenFlag(true); };

  document.querySelectorAll('[data-nav]').forEach((el) => {
    el.onclick = () => {
      state.activeNav = el.dataset.nav;
      state.activeVault = null;
      state.activeGroup = null;
      state.inlineUnlockVault = null;
      renderVaultWorkspace();
      if (el.dataset.nav === 'settings') { loadAutostartStatus(); loadAutomationStatus(); }
      if (el.dataset.nav === 'lan' && typeof triggerLanScan === 'function') {
        triggerLanScan({ silent: false });
      }
    };
  });

  $('btnNewGroup').onclick = () => openGroupDialog('create');
  $('btnRenameGroup').onclick = () => openGroupDialog('rename');
  $('btnDeleteGroup').onclick = () => openGroupDialog('delete');
  $('btnGroupCancel').onclick = () => $('groupDialog').close();
  $('groupDialog').oncancel = (e) => { if ($('btnGroupSubmit').disabled) e.preventDefault(); };
  $('groupDialog').onclose = () => setModalOpenFlag(false);
  $('groupForm').onsubmit = async (e) => {
    e.preventDefault();
    const dialog = $('groupDialog');
    const btn = $('btnGroupSubmit');
    const err = $('groupError');
    if (btn.disabled) return;
    err.classList.add('hidden');
    btn.disabled = true;
    $('btnGroupCancel').disabled = true;
    try {
      const vaultId = dialog.dataset.vault;
      const data = await invoke('vault_change_group', {
        ...vaultArgs(vaultId),
        id: dialog.dataset.id || null,
        name: dialog.dataset.action === 'delete' ? null : $('groupName').value
      });
      applyVaultData(data,vaultId);
      dialog.close();
    } catch (error) {
      err.textContent = String(error);
      err.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      $('btnGroupCancel').disabled = false;
    }
  };

  // Quick Connect
  $('btnQuickConnect').onclick = doQuickConnect;
  $('quickAddr').addEventListener('input', () => {
    cancelQuickDetection();
    updateQuickKind();
    renderHosts();
    if (typeof renderLanHosts === 'function') renderLanHosts();
  });
  $('quickPort')?.addEventListener('input', () => {
    cancelQuickDetection();
    updateQuickKind();
  });
  $('quickAddr').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.isComposing) {
      e.preventDefault();
      doQuickConnect();
    } else if (e.key === 'Escape' && getQuickDetector().isBusy()) {
      e.preventDefault();
      cancelQuickDetection();
    }
  });
  $('btnQuickProtoCancel').onclick = () => {
    cancelQuickDetection();
    $('quickAddr')?.focus();
  };
  $('btnQuickProtoRdp').onclick = () => chooseQuickProtocol('rdp');
  $('btnQuickProtoMist').onclick = () => chooseQuickProtocol('mist_stream');
  $('btnQuickProtoRdp').addEventListener('focus', () => selectQuickProtoOption('rdp'));
  $('btnQuickProtoMist').addEventListener('focus', () => selectQuickProtoOption('mist_stream'));
  $('quickProtoDialog').addEventListener('keydown', (e) => {
    if (!quickChoice) return;
    const options = ['rdp', 'mist_stream'];
    const active = document.activeElement?.closest?.('.quick-proto-option')?.dataset.protocol;
    const index = options.indexOf(active);
    let next = null;
    if (e.key === 'ArrowDown' || e.key === 'ArrowRight') next = (index + 1 + options.length) % options.length;
    else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') next = (index - 1 + options.length) % options.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = options.length - 1;
    if (next != null) {
      e.preventDefault();
      selectQuickProtoOption(options[next], true);
    } else if (e.key === 'Enter' || e.key === ' ') {
      const protocol = document.activeElement?.closest?.('.quick-proto-option')?.dataset.protocol;
      if (protocol) {
        e.preventDefault();
        chooseQuickProtocol(protocol);
      }
    }
  });
  $('quickProtoDialog').addEventListener('cancel', (e) => {
    e.preventDefault();
    cancelQuickDetection();
    $('quickAddr')?.focus();
  });
  $('quickProtoDialog').addEventListener('close', () => {
    if (!document.querySelector('dialog[open], .modal-backdrop.open')) setModalOpenFlag(false);
  });
  document.querySelectorAll('[data-settings-tab]').forEach((button) => {
    button.onclick = () => {
      const selected = button.dataset.settingsTab;
      document.querySelectorAll('[data-settings-tab]').forEach((tab) => {
        const active = tab.dataset.settingsTab === selected;
        tab.classList.toggle('active', active);
        tab.setAttribute('aria-pressed', String(active));
      });
      document.querySelectorAll('[data-settings-panel]').forEach((panel) => {
        panel.classList.toggle('hidden', panel.dataset.settingsPanel !== selected);
      });
      if (selected === 'general') loadAutostartStatus();
      if (selected === 'advanced') loadAutomationStatus();
    };
  });
  if ($('toggleAutostart')) {
    $('toggleAutostart').onclick = () => saveAutostartSettings({ enabled: !$('toggleAutostart').classList.contains('on') });
    $('toggleAutostartMinimized').onclick = () => saveAutostartSettings({ start_minimized: !$('toggleAutostartMinimized').classList.contains('on') });
    $('toggleCloseToTray').onclick = () => saveAutostartSettings({ close_to_tray: !$('toggleCloseToTray').classList.contains('on') });
  }
  if ($('toggleAutomationApi')) {
    $('toggleAutomationApi').onclick = () => toggleAutomationApi();
    $('btnCopyAutomationFile').onclick = async () => {
      const path = state.automationStatus?.token_file;
      if (!path) return;
      try {
        await navigator.clipboard.writeText(path);
        notify(tr('automationPathCopied'));
      } catch (_) {
        notify(path);
      }
    };
    $('btnRotateAutomationToken').onclick = () => rotateAutomationToken();
  }
  $('btnAddTab').onclick = () => {
    state.activeNav = 'hosts';
    state.activeVault = null;
    state.activeGroup = null;
    renderVaultWorkspace();
    selectTab('home');
    $('quickAddr').focus();
  };

  // Host Modal
  $('btnNewHost').onclick = () => openHostModal(null);
  const closeHostModal = () => {
    $('hostModal').classList.remove('open');
    setModalOpenFlag(false);
    hostModalDrag?.reset();
  };
  $('btnHostCancel').onclick = closeHostModal;
  $('btnHostClose').onclick = closeHostModal;
  hostModalDrag = initDraggableModal($('hostModal'), $('hostModalCard'), document.querySelector('#hostModalCard .modal-head'));
  $('hostResPreset').onchange = () => {
    $('hostCustomResRow').classList.toggle('hidden', $('hostResPreset').value !== 'custom');
  };
  $('hostSharePreset').onchange = () => {
    const val = $('hostSharePreset').value;
    $('hostSharePathWrap').classList.toggle('hidden', val !== '__custom__');
    if (val === '__custom__') {
      $('hostSharePath').focus();
    }
  };
  $('toggleHostSavePwd').onclick = () => {
    state.hostSavePwd = !state.hostSavePwd;
    syncHostPwdToggle();
  };
  $('toggleHostClip').onclick = () => {
    state.hostClip = !state.hostClip;
    setSwitchState($('toggleHostClip'), state.hostClip);
  };
  $('toggleHostHook').onclick = () => {
    state.hostHook = !state.hostHook;
    setSwitchState($('toggleHostHook'), state.hostHook);
  };
  $('toggleHostAudio').onclick = () => {
    state.hostAudio = !state.hostAudio;
    setSwitchState($('toggleHostAudio'), state.hostAudio);
  };
  $('btnHostSave').onclick = saveHostModal;

  // Prompt Modal
  $('btnPromptCancel').onclick = () => {
    $('promptModal').classList.remove('open');
    setModalOpenFlag(false);
    state.pendingPrompt = null;
  };
  $('togglePromptUpdate').onclick = () => {
    state.promptUpdatePwd = !state.promptUpdatePwd;
    setSwitchState($('togglePromptUpdate'), state.promptUpdatePwd);
  };
  $('btnPromptConfirm').onclick = submitPromptModal;
  $('promptPwd').addEventListener('keydown', (e) => { if (e.key === 'Enter') submitPromptModal(); });

  // Export / Import Vault
  $('btnExportVault').onclick = exportVault;
  $('btnImportVault').onclick = () => { $('importModal').classList.add('open'); setModalOpenFlag(true); };
  $('btnImportCancel').onclick = () => { $('importModal').classList.remove('open'); setModalOpenFlag(false); };
  $('btnImportConfirm').onclick = confirmImportVault;

  // Settings Toggles
  // RDP HUD controls
  $('btnHudPin').onclick = () => {
    state.hudPinned = !state.hudPinned;
    localStorage.setItem('mistrdp.hudPinned', state.hudPinned ? '1' : '0');
    syncHudPinUi();
  };
  $('btnTitlebarHook').onclick = toggleActiveHookMode;
  $('btnHudLossless').onclick = toggleActiveLosslessMode;
  $('btnHudAudio').onclick = toggleActiveAudio;
  $('btnHudCad').onclick = () => {
    if (state.activeTabId !== 'home') {
      invoke?.('rdp_ctrl_alt_del', { sessionId: state.activeTabId });
    }
  };
  $('btnHudScreenshot').onclick = () => {
    if (state.activeTabId !== 'home') {
      invoke?.('rdp_remote_action', { sessionId: state.activeTabId, action: 'snip_screenshot' });
      const sess = state.sessions.get(state.activeTabId);
      setTimeout(() => focusRdpCanvas(sess), 20);
    }
  };
  $('hudResSelect').onchange = () => {
    const sess = state.sessions.get(state.activeTabId);
    if (!sess) return;
    const val = $('hudResSelect').value;
    const preset = RESOLUTION_PRESETS.find((p) => p.value === val);
    const [w, h] = preset && preset.w > 0 ? [preset.w, preset.h] : calcAutoResolution();
    sess.requestedW = preset ? preset.w : 0;
    sess.requestedH = preset ? preset.h : 0;
    sess.lastAutoResize = null;
    invoke?.('rdp_resize', { sessionId: sess.id, width: w, height: h, scale: desktopScaleFor(sess) });
    notify(tr('resolutionValue', { w, h }));
    setTimeout(() => focusRdpCanvas(sess), 20);
  };
  $('btnHudMinimize').onclick = () => {
    releaseActiveSessionModifiers();
    invoke?.('win_minimize');
  };
  $('btnHudFullscreen').onclick = toggleFullscreen;
  $('btnHudDisconnect').onclick = () => {
    if (state.activeTabId !== 'home') closeRdpTab(state.activeTabId);
  };
  $('btnOverlayClose').onclick = () => {
    if (state.activeTabId !== 'home') closeRdpTab(state.activeTabId);
  };
  $('btnOverlayRetry').onclick = () => {
    const sess = state.sessions.get(state.activeTabId);
    if (!sess) return;
    const params = sess.params;
    closeRdpTab(sess.id);
    launchRdpSession(params);
  };
  $('btnOverlayReprompt').onclick = () => {
    const sess = state.sessions.get(state.activeTabId);
    if (!sess) return;
    const params = { ...sess.params };
    const savedHost = params.host_id
      ? hostById(params.vault_id || LOCAL_VAULT,params.host_id)
      : null;

    openPromptModal({
      title: params.title,
      errorMsg: sess.message || tr('badCredentials'),
      needUser: true,
      defaultUser: params.username || savedHost?.username || '',
      canUpdateSaved: Boolean(savedHost && savedHost.save_password),
      onSubmit: async ({ username, password, updateSaved }) => {
        if (updateSaved && savedHost) {
          try {
            const data = await invoke('vault_update_host_credentials', { protocol: 'rdp',
              ...vaultArgs(params.vault_id || LOCAL_VAULT),
              hostId: savedHost.id,
              username: username || null,
              password
            });
            applyVaultData(data,params.vault_id || LOCAL_VAULT);
          } catch (_) {}
        }
        closeRdpTab(sess.id);
        launchRdpSession({
          ...params,
          username: username || params.username,
          password
        });
      }
    });
  };
}

function updateNavPanels() {
  document.querySelectorAll('[data-nav]').forEach((button) => {
    const active = button.dataset.nav === state.activeNav && !state.activeVault;
    button.classList.toggle('active', active);
    if (active) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  });
  const settings = state.activeNav === 'settings';
  const lan = state.activeNav === 'lan';
  $('panelHosts').classList.toggle('hidden', settings || lan);
  $('panelLan')?.classList.toggle('hidden', !lan);
  $('panelSettings').classList.toggle('hidden', !settings);
  $('quickCommandBar')?.classList.toggle('hidden', settings);
}

function otherDeviceProtocol(protocol) {
  return protocol === 'mist_stream' ? 'rdp' : 'mist_stream';
}

function hostAddresses(host) {
  const primary = host.protocol || 'rdp';
  return {
    [primary]: host.address || '',
    [otherDeviceProtocol(primary)]: host.alternate_address || '',
  };
}

function hostHasPassword(host, protocol) {
  return Boolean((host.protocol || 'rdp') === protocol ? host.has_password : host.has_alternate_password);
}

function formatDeviceAddress(address, protocol, port) {
  if (!address) return '';
  if (protocol === 'mist_stream') {
    return /^(?:\d[\s-]*){6}(?:(?:\d[\s-]*){2})?$/.test(address)
      ? formatMistDeviceId(address)
      : address;
  }
  return port && port !== 3389 ? (address.includes(':') ? '[' + address + ']:' + port : address + ':' + port) : address;
}

function parseQuickAddress(raw) {
  return MistQuickProtocol.parseQuickAddress(raw);
}

function pulseHomeElement(element) {
  if (!element) return;
  element.classList.remove('pulse');
  void element.offsetWidth;
  element.classList.add('pulse');
}

let quickDetector = null;
let quickChoice = null;

function getQuickDetector() {
  if (!quickDetector) {
    quickDetector = MistQuickProtocol.createQuickDetector({
      invoke: (cmd, args) => invoke(cmd, args),
      onStart: () => updateQuickKind(),
      onResolved: (request, outcome) => handleQuickDetection(request, outcome),
      onIdle: () => updateQuickKind(),
    });
  }
  return quickDetector;
}

function closeQuickProtoDialog() {
  const dialog = $('quickProtoDialog');
  if (dialog?.open) dialog.close();
}

function cancelQuickDetection() {
  const wasBusy = getQuickDetector().cancel();
  quickChoice = null;
  closeQuickProtoDialog();
  updateQuickKind();
  return wasBusy;
}

function updateQuickKind() {
  const label = $('quickKind');
  if (!label) return;
  const detecting = Boolean(quickDetector?.isBusy());
  const parsed = parseQuickAddress($('quickAddr').value);
  const protocol = parsed?.protocol || '';
  const auto = Boolean(parsed?.detect);
  const kind = detecting ? 'detecting' : auto ? 'auto' : protocol;
  if (kind && label.dataset.protocol !== kind) pulseHomeElement($('quickField'));
  label.dataset.protocol = kind;
  label.replaceChildren();
  if (detecting) {
    const spinner = document.createElement('span');
    spinner.className = 'quick-kind-spinner';
    spinner.setAttribute('aria-hidden', 'true');
    label.append(spinner, tr('quickDetecting'));
  } else if (auto) {
    const fragment = document.createRange().createContextualFragment(deviceProtocolIcon('auto'));
    label.append(fragment, tr('autoDetectProtocol'));
  } else if (protocol) {
    const icon = deviceProtocolIcon(protocol);
    const fragment = document.createRange().createContextualFragment(icon);
    label.append(fragment, tr(protocol === 'mist_stream' ? 'mistStreamLabel' : 'rdpLabel'));
  }
  label.classList.toggle('show', detecting || auto || Boolean(protocol));
  label.setAttribute('aria-busy', String(detecting));
  $('quickField')?.classList.toggle('detecting', detecting);
}

function selectedRdpPort(id) {
  const port = Number($(id)?.value);
  return Number.isInteger(port) && port > 0 && port <= 65535 ? port : 3389;
}

function quickDetectionRequest(parsed) {
  const targets = MistQuickProtocol.detectionTargets(parsed, selectedRdpPort('quickPort'));
  if (!targets) return null;
  const preset = RESOLUTION_PRESETS.find((item) => item.value === $('quickRes')?.value);
  return {
    ...targets,
    parsed,
    input: $('quickAddr').value.trim(),
    width: preset?.w || 0,
    height: preset?.h || 0,
  };
}

function quickRequestIsCurrent(request) {
  if ($('quickAddr').value.trim() !== request.input) return false;
  const targets = MistQuickProtocol.detectionTargets(parseQuickAddress(request.input), selectedRdpPort('quickPort'));
  return Boolean(targets && targets.host === request.host
    && targets.rdpPort === request.rdpPort && targets.mistPort === request.mistPort);
}

function launchQuickDetected(request, protocol) {
  const parsed = request.parsed;
  if (protocol === 'mist_stream') {
    const target = MistQuickProtocol.addressForProtocol(parsed, protocol);
    initiateHostConnect({
      id: 'quick', protocol, name: formatDeviceAddress(target, protocol), address: target,
      width: request.width, height: request.height,
    });
    return;
  }
  initiateHostConnect({
    id: 'quick', protocol, name: formatDeviceAddress(parsed.address, protocol), address: parsed.address,
    port: request.rdpPort, width: request.width, height: request.height,
  });
}

function handleQuickDetection(request, outcome) {
  if (!quickRequestIsCurrent(request)) { updateQuickKind(); return; }
  if (outcome.action === 'connect') {
    launchQuickDetected(request, outcome.protocol);
    updateQuickKind();
    return;
  }
  openQuickProtoDialog(request, outcome);
  updateQuickKind();
}

function selectQuickProtoOption(protocol, focus = false) {
  for (const [proto, id] of [['rdp', 'btnQuickProtoRdp'], ['mist_stream', 'btnQuickProtoMist']]) {
    const button = $(id);
    if (!button) continue;
    const selected = proto === protocol;
    button.setAttribute('aria-checked', String(selected));
    button.tabIndex = 0;
    if (selected && focus) button.focus();
  }
}

function renderQuickProtoDialog() {
  const choice = quickChoice;
  if (!choice) return;
  const { request, outcome } = choice;
  $('quickProtoTarget').textContent = request.host;
  $('quickProtoHint').textContent = tr(outcome.both ? 'quickProtoBothHint' : 'quickProtoNoneHint');
  for (const [protocol, id, metaKey, labelKey, port] of [
    ['rdp', 'btnQuickProtoRdp', 'quickProtoRdpMeta', 'rdpLabel', request.rdpPort],
    ['mist_stream', 'btnQuickProtoMist', 'quickProtoMistMeta', 'mistStreamLabel', request.mistPort],
  ]) {
    const button = $(id);
    if (!button) continue;
    button.dataset.protocol = protocol;
    button.querySelector('[data-proto-icon]').innerHTML = deviceProtocolIcon(protocol);
    button.querySelector('[data-proto-label]').textContent = tr(labelKey);
    button.querySelector('[data-proto-meta]').textContent = tr(metaKey, { port });
  }
}

function openQuickProtoDialog(request, outcome) {
  quickChoice = { request, outcome };
  const dialog = $('quickProtoDialog');
  if (!dialog) {
    quickChoice = null;
    launchQuickDetected(request, 'rdp');
    return;
  }
  renderQuickProtoDialog();
  if (!dialog.open) dialog.showModal();
  setModalOpenFlag(true);
  selectQuickProtoOption('rdp', true);
}

function chooseQuickProtocol(protocol) {
  const choice = quickChoice;
  if (!choice || !quickRequestIsCurrent(choice.request)) return;
  quickChoice = null;
  closeQuickProtoDialog();
  cancelQuickDetection();
  launchQuickDetected(choice.request, protocol);
  $('quickAddr')?.focus();
}

function doQuickConnect() {
  const input = $('quickAddr').value.trim();
  const parsed = parseQuickAddress(input);
  const saved = matchQuickSavedHost(input, parsed);
  if (!parsed && !saved) { cancelQuickDetection(); notify(tr('invalidConnectAddress'), true); return; }
  pulseHomeElement($('quickField'));
  if (saved) {
    cancelQuickDetection();
    initiateHostConnect(saved.host, saved.protocol);
    return;
  }
  if (parsed.detect) {
    const request = quickDetectionRequest(parsed);
    if (!request) { cancelQuickDetection(); notify(tr('invalidConnectAddress'), true); return; }
    quickChoice = null;
    closeQuickProtoDialog();
    getQuickDetector().run(request);
    return;
  }
  cancelQuickDetection();
  const { protocol, address, port } = parsed;
  const preset = RESOLUTION_PRESETS.find((item) => item.value === $('quickRes')?.value);
  initiateHostConnect({
    id: 'quick', protocol, name: formatDeviceAddress(address, protocol), address,
    port: port || selectedRdpPort('quickPort'), width: preset?.w || 0, height: preset?.h || 0,
  });
}

function syncHostPwdToggle(host = null) {
  setSwitchState($('toggleHostSavePwd'), state.hostSavePwd);
  for (const [id, protocol] of [['hostPwd', 'rdp'], ['hostMistPassword', 'mist_stream']]) {
    const field = $(id);
    field.disabled = !state.hostSavePwd;
    const saved = host ? hostHasPassword(host, protocol) : field.dataset.saved === 'true';
    field.dataset.saved = String(saved);
    field.placeholder = !state.hostSavePwd
      ? tr('askOnConnect')
      : (saved ? tr('keepPassword') : '');
  }
}

function openGroupDialog(action) {
  const vault = getVault(state.activeVault);
  const group = vault?.data?.groups.find(g => g.id === state.activeGroup);
  if (!vault?.data || (action !== 'create' && !group)) return;
  const dialog = $('groupDialog');
  const deleting = action === 'delete';
  dialog.dataset.vault = vault.id;
  dialog.dataset.id = action === 'create' ? '' : group.id;
  dialog.dataset.action = action;
  $('groupDialogTitle').textContent = { create: tr('newGroup'), rename: tr('rename'), delete: tr('deleteGroup') }[action];
  $('groupNameField').classList.toggle('hidden', deleting);
  $('groupName').disabled = deleting;
  $('groupName').value = action === 'rename' ? group.name : '';
  $('groupDeleteInfo').classList.toggle('hidden', !deleting);
  $('groupDeleteInfo').textContent = deleting ? tr('deleteGroupInfo', { name: group.name }) : '';
  $('btnGroupSubmit').textContent = deleting ? tr('deleteGroup') : tr('save');
  $('groupError').classList.add('hidden');
  dialog.showModal();
  setModalOpenFlag(true);
  (deleting ? $('btnGroupCancel') : $('groupName')).focus();
}

let hostModalDrag = null;

function initDraggableModal(backdrop, card, handle) {
  if (!backdrop || !card || !handle) return { reset() {} };
  const MARGIN = 12;
  const INTERACTIVE = 'button, input, select, textarea, a';
  let dx = 0;
  let dy = 0;
  let drag = null;

  function clamp(x, y) {
    const maxX = Math.max(0, (window.innerWidth - card.offsetWidth) / 2 - MARGIN);
    const maxY = Math.max(0, (window.innerHeight - card.offsetHeight) / 2 - MARGIN);
    return [
      Math.min(maxX, Math.max(-maxX, x)),
      Math.min(maxY, Math.max(-maxY, y))
    ];
  }

  function apply() {
    [dx, dy] = clamp(dx, dy);
    card.style.transform = dx || dy ? `translate3d(${dx}px, ${dy}px, 0)` : '';
  }

  function endDrag() {
    if (!drag) return;
    const pointerId = drag.pointerId;
    drag = null;
    card.classList.remove('dragging');
    if (handle.hasPointerCapture?.(pointerId)) {
      try { handle.releasePointerCapture(pointerId); } catch (_) {}
    }
  }

  function reset() {
    endDrag();
    dx = 0;
    dy = 0;
    card.style.transform = '';
  }

  handle.addEventListener('pointerdown', (e) => {
    if (drag || e.button !== 0 || !e.isPrimary) return;
    if (e.target.closest(INTERACTIVE)) return;
    drag = { pointerId: e.pointerId, startX: e.clientX, startY: e.clientY, originX: dx, originY: dy };
    card.classList.add('dragging');
    try { handle.setPointerCapture(e.pointerId); } catch (_) {}
  });

  handle.addEventListener('pointermove', (e) => {
    if (!drag || e.pointerId !== drag.pointerId) return;
    dx = drag.originX + (e.clientX - drag.startX);
    dy = drag.originY + (e.clientY - drag.startY);
    apply();
  });

  handle.addEventListener('pointerup', (e) => {
    if (drag && e.pointerId === drag.pointerId) endDrag();
  });
  handle.addEventListener('pointercancel', (e) => {
    if (drag && e.pointerId === drag.pointerId) endDrag();
  });
  handle.addEventListener('lostpointercapture', () => endDrag());

  handle.addEventListener('dblclick', (e) => {
    if (e.target.closest(INTERACTIVE)) return;
    reset();
  });

  window.addEventListener('resize', () => {
    if (backdrop.classList.contains('open')) apply();
  });

  return { reset, apply };
}

function openHostModal(host, draft = null) {
  $('hostModalTitle').textContent = host ? tr('editHost') : tr('newHost');
  $('hostId').value = host ? host.id : '';
  const proto = (host || draft)?.protocol || 'rdp';
  const addresses = hostAddresses(host || draft || {});
  $('hostProtocol').value = proto;
  $('hostName').value = (host || draft)?.name || '';
  $('hostAddr').value = addresses.rdp;
  $('hostMistId').value = formatDeviceAddress(addresses.mist_stream, 'mist_stream');
  $('hostMistPassword').value = '';
  $('hostMistUnlock').value = '';
  $('hostMistUnlock').placeholder = tr(host?.has_mist_unlock_secret ? 'passwordSavedKeep' : 'mistUnlockPlaceholder');
  $('hostClearMistUnlock').checked = false;
  $('hostClearMistUnlockWrap').classList.toggle('hidden', !host?.has_mist_unlock_secret);
  const port = (host || draft)?.port;
  $('hostPort').value = port && port !== 3389 ? port : '';
  const vaults = unlockedVaults();
  const picker = $('hostVault');
  const current = host?.vault_id || (getVault(state.activeVault)?.data ? state.activeVault : vaults[0]?.id);
  picker.replaceChildren(...vaults.map(v => new Option(v.name,v.id)));
  picker.value = current || '';
  picker.disabled = Boolean(host);
  updateHostGroupOptions(picker.value,host ? host.group_id : state.activeGroup);
  $('hostUser').value = host
    ? (host.domain && host.username ? `${host.domain}\\${host.username}` : host.username)
    : '';
  $('hostPwd').value = '';

  const preset = host ? presetForSize(host.width, host.height) : 'auto';
  $('hostResPreset').value = preset;
  $('hostCustomResRow').classList.toggle('hidden', preset !== 'custom');
  if (preset === 'custom') {
    $('hostCustomW').value = host.width;
    $('hostCustomH').value = host.height;
  }

  const shareFolder = host?.shared_folder || '';
  const matchPreset = state.sharePresets.find((p) => p.path === shareFolder);
  if (!shareFolder) {
    $('hostSharePreset').value = '';
    $('hostSharePath').value = '';
    $('hostSharePathWrap').classList.add('hidden');
  } else if (matchPreset) {
    $('hostSharePreset').value = matchPreset.path;
    $('hostSharePath').value = shareFolder;
    $('hostSharePathWrap').classList.add('hidden');
  } else {
    $('hostSharePreset').value = '__custom__';
    $('hostSharePath').value = shareFolder;
    $('hostSharePathWrap').classList.remove('hidden');
  }

  state.hostSavePwd = host ? host.save_password : true;
  state.hostClip = host ? host.clipboard_enabled : true;
  state.hostHook = host ? host.keyboard_hook_enabled : true;
  state.hostAudio = host ? (host.audio_enabled ?? true) : true;
  syncHostPwdToggle(host || {});
  setSwitchState($('toggleHostClip'), state.hostClip);
  setSwitchState($('toggleHostHook'), state.hostHook);
  setSwitchState($('toggleHostAudio'), state.hostAudio);

  $('hostModal').classList.add('open');
  setModalOpenFlag(true);
  hostModalDrag?.reset();
  const hostBody = $('hostModalCard')?.querySelector('.host-modal-body');
  if (hostBody) hostBody.scrollTop = 0;
  $(proto === 'mist_stream' ? 'hostMistId' : 'hostAddr').focus();
}

async function saveHostModal() {
  const rdpInput = $('hostAddr').value.trim();
  const mistInput = $('hostMistId').value.trim();
  if (!rdpInput && !mistInput) { notify(tr('enterAddress'), true); return; }

  const rdp = rdpInput ? parseQuickAddress('rdp://' + rdpInput.replace(/^rdp:\/\//i, '')) : null;
  const mist = mistInput ? parseQuickAddress('ms://' + mistInput.replace(/^(?:ms|mist):\/\//i, '')) : null;
  if ((rdpInput && !rdp) || (mistInput && !mist)) { notify(tr('invalidConnectAddress'), true); return; }

  const protocol = $('hostProtocol').value === 'mist_stream'
    ? (mist ? 'mist_stream' : 'rdp')
    : (rdp ? 'rdp' : 'mist_stream');
  const address = protocol === 'rdp' ? rdp?.address : mist?.address;
  const alternate_address = (protocol === 'rdp' ? mist?.address : rdp?.address) || '';
  const rdpPassword = state.hostSavePwd && rdp ? $('hostPwd').value : null;
  const mistPassword = state.hostSavePwd && mist ? $('hostMistPassword').value : null;
  const port = rdp?.port || selectedRdpPort('hostPort');

  const presetVal = $('hostResPreset').value;
  let width = 0;
  let height = 0;
  if (presetVal === 'custom') {
    width = Math.max(640, Math.min(4096, parseInt($('hostCustomW').value, 10) || 1920)) & ~1;
    height = Math.max(480, Math.min(2160, parseInt($('hostCustomH').value, 10) || 1080)) & ~1;
  } else {
    const p = RESOLUTION_PRESETS.find((x) => x.value === presetVal);
    if (p) { width = p.w; height = p.h; }
  }

  const sharePresetVal = $('hostSharePreset').value;
  const sharedFolder = sharePresetVal === '__custom__'
    ? $('hostSharePath').value.trim()
    : sharePresetVal;

  try {
    const vaultId = $('hostVault').value;
    if (!getVault(vaultId)?.data) throw new Error(tr('unlockTargetFirst'));
    const existingHostIds = new Set(getVault(vaultId).data.hosts.map((host) => host.id));
    const data = await invoke('vault_save_host', {
      ...vaultArgs(vaultId),
      input: {
        id: $('hostId').value || null,
        name: $('hostName').value.trim(),
        address,
        alternate_address,
        port,
        group_id: $('hostGroup').value || null,
        username: $('hostUser').value.trim(),
        domain: '',
        save_password: state.hostSavePwd,
        password: protocol === 'rdp' ? rdpPassword : mistPassword,
        alternate_password: protocol === 'rdp' ? mistPassword : rdpPassword,
        width,
        height,
        clipboard_enabled: state.hostClip,
        keyboard_hook_enabled: state.hostHook,
        audio_enabled: state.hostAudio,
        shared_folder: sharedFolder,
        protocol,
        mist_unlock_secret: $('hostMistUnlock')?.value || null,
        clear_mist_unlock_secret: Boolean($('hostClearMistUnlock')?.checked)
      }
    });
    applyVaultData(data,vaultId);
    if (mist && typeof linkRecentSessionToHost === 'function') {
      const savedHost = data?.hosts.find((candidate) => $('hostId').value
        ? candidate.id === $('hostId').value
        : hostAddresses(candidate).mist_stream === mist.address && !existingHostIds.has(candidate.id));
      if (savedHost) linkRecentSessionToHost(mist.address, savedHost.id, vaultId);
    }
    $('hostModal').classList.remove('open');
    setModalOpenFlag(false);
    notify(tr('saved'));
  } catch (e) { notify(String(e), true); }
}

function openPromptModal(cfg) {
  state.pendingPrompt = cfg;
  $('promptTitle').textContent = cfg.title;
  const errEl = $('promptErr');
  errEl.textContent = cfg.errorMsg || '';
  errEl.classList.toggle('hidden', !cfg.errorMsg);
  $('promptUserWrap').classList.toggle('hidden', !cfg.needUser);
  $('promptUser').value = cfg.defaultUser || '';
  $('promptPwd').value = '';
  state.promptUpdatePwd = true;
  setSwitchState($('togglePromptUpdate'), true);
  $('promptUpdateWrap').classList.toggle('hidden', !cfg.canUpdateSaved);
  $('promptModal').classList.add('open');
  setModalOpenFlag(true);
  setTimeout(() => (cfg.needUser && !cfg.defaultUser ? $('promptUser') : $('promptPwd')).focus(), 30);
}

function submitPromptModal() {
  if (!state.pendingPrompt) return;
  const cfg = state.pendingPrompt;
  const username = $('promptUser').value.trim();
  const password = $('promptPwd').value;
  if (cfg.needUser && !username) { notify(tr('enterUsername'), true); return; }
  $('promptModal').classList.remove('open');
  setModalOpenFlag(false);
  state.pendingPrompt = null;
  cfg.onSubmit({ username, password, updateSaved: cfg.canUpdateSaved && state.promptUpdatePwd });
}

async function exportVault() {
  try {
    const json = await invoke('vault_export_json',vaultArgs(settingsOwner()?.id || LOCAL_VAULT));
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'mist-rdp.vault.json';
    a.click();
    URL.revokeObjectURL(url);
    notify(tr('exported'));
  } catch (e) { notify(String(e), true); }
}

async function confirmImportVault() {
  const file = $('importFile').files?.[0];
  const pwd = $('importPwd').value;
  if (!file || !pwd) { notify(tr('chooseFileAndPassword'), true); return; }
  try {
    const jsonStr = await file.text();
    const data = await invoke('vault_import_json', { jsonStr, masterPassword: pwd });
    state.gateVisible = false;
    applyVaultData(data);
    $('importModal').classList.remove('open');
    setModalOpenFlag(false);
    $('importPwd').value = '';
    notify(tr('imported'));
  } catch (e) { notify(String(e), true); }
}

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}


window.addEventListener('i18n-changed', () => {
  const keep = ['quickRes', 'hudResSelect', 'hostResPreset', 'hostSharePreset'].flatMap((id) => $(id) ? [[id, $(id).value]] : []);
  state.tabs[0].title = tr('home');
  const localVault = state.vaults.get(LOCAL_VAULT);
  if (localVault) localVault.name = tr('local');
  populateResolutionSelects();
  populateSharePresets();
  keep.forEach(([id, v]) => { $(id).value = v; });
  renderTabs();
  updateBiometricStatus({});
  updateAppSecurity({});
  renderVaultWorkspace();
  updateQuickKind();
  if (quickChoice) renderQuickProtoDialog();
  if (state.automationStatus) renderAutomationStatus(state.automationStatus);
  if (typeof renderMistHostCard === 'function') renderMistHostCard();
  if (typeof renderMistRelayList === 'function') renderMistRelayList();
  const sess = state.sessions.get(state.activeTabId);
  if (sess) renderActiveRdpChrome(sess);
  hudLayout?.refresh();
});

bootstrap().catch(error => notify(String(error),true));

// ---- Autostart & tray (Settings → General & Startup) ----
function renderAutostartStatus(status) {
  const card = $('autostartCard');
  if (!card || !status) return;
  card.classList.toggle('hidden', !status.supported);
  setSwitchState($('toggleAutostart'), Boolean(status.enabled));
  setSwitchState($('toggleAutostartMinimized'), Boolean(status.start_minimized));
  setSwitchState($('toggleCloseToTray'), Boolean(status.close_to_tray));
  $('autostartNetWarn').classList.toggle('hidden', !status.network_drive_warning);
}
function autostartDraftFromUi() {
  const base = state.autostartStatus || {};
  return {
    supported: base.supported ?? true,
    enabled: $('toggleAutostart').classList.contains('on'),
    start_minimized: $('toggleAutostartMinimized').classList.contains('on'),
    close_to_tray: $('toggleCloseToTray').classList.contains('on'),
    network_drive_warning: Boolean(base.network_drive_warning),
    launch_path: base.launch_path || ''
  };
}
async function loadAutostartStatus() {
  if (!invoke || !$('autostartCard')) return;
  try {
    const status = await invoke('autostart_status');
    state.autostartStatus = status;
    renderAutostartStatus(status);
  } catch (err) {
    console.error('autostart_status failed', err);
  }
}
async function saveAutostartSettings(next) {
  if (!invoke || !$('autostartCard')) return;
  const previous = state.autostartStatus || autostartDraftFromUi();
  const draft = { ...autostartDraftFromUi(), ...(next || {}) };
  renderAutostartStatus(draft);
  try {
    const status = await invoke('autostart_set', {
      enabled: Boolean(draft.enabled),
      startMinimized: Boolean(draft.start_minimized),
      closeToTray: Boolean(draft.close_to_tray)
    });
    state.autostartStatus = status;
    renderAutostartStatus(status);
  } catch (err) {
    renderAutostartStatus(previous);
    notify(String(err), true);
  }
}

// ---- Local AI Automation API (Settings → Advanced & Updates) ----
function renderAutomationStatus(status) {
  const card = $('automationCard');
  if (!card || !status) return;
  setSwitchState($('toggleAutomationApi'), Boolean(status.enabled));
  const info = $('automationEndpointInfo');
  const row = $('automationActionsRow');
  if (status.running && status.url) {
    info.textContent = tr('automationRunningInfo', {
      url: status.url,
      sessions: status.active_sessions ?? 0,
      file: status.token_file || ''
    });
    info.classList.remove('hidden');
    row.classList.remove('hidden');
  } else {
    info.textContent = '';
    info.classList.add('hidden');
    row.classList.add('hidden');
  }
}
async function loadAutomationStatus() {
  if (!invoke || !$('automationCard')) return;
  try {
    const status = await invoke('automation_status');
    state.automationStatus = status;
    renderAutomationStatus(status);
  } catch (err) {
    console.error('automation_status failed', err);
  }
}
async function toggleAutomationApi() {
  if (!invoke || !$('toggleAutomationApi')) return;
  const previous = state.automationStatus;
  const nextEnabled = !$('toggleAutomationApi').classList.contains('on');
  setSwitchState($('toggleAutomationApi'), nextEnabled);
  try {
    const status = await invoke('automation_set_enabled', { enabled: nextEnabled });
    state.automationStatus = status;
    renderAutomationStatus(status);
  } catch (err) {
    if (previous) renderAutomationStatus(previous);
    else setSwitchState($('toggleAutomationApi'), !nextEnabled);
    notify(String(err), true);
  }
}
async function rotateAutomationToken() {
  if (!invoke) return;
  try {
    const status = await invoke('automation_rotate_token');
    state.automationStatus = status;
    renderAutomationStatus(status);
    notify(tr('automationTokenRotated'));
  } catch (err) {
    notify(String(err), true);
  }
}

// ---- Self-update (GitHub Releases) ----
const AUTO_UPDATE_KEY = 'mistrdp.autoUpdateCheck';
let updateBusy = false;
function setUpdateStatus(text, danger = false) {
  const el = $('updateStatus');
  el.textContent = text;
  el.classList.toggle('danger', danger);
}
async function checkForUpdate(silent) {
  if (!invoke || updateBusy) return;
  state.updateConfirmed = false;
  if (!silent) setUpdateStatus(tr('updateChecking'));
  try {
    const info = await invoke('update_check');
    state.updateInfo = info;
    $('btnInstallUpdate').classList.toggle('hidden', !(info.available && info.installable));
    if (!info.available) {
      setUpdateStatus(tr('updateLatest', { current: info.current }));
    } else if (!info.installable) {
      setUpdateStatus(tr('updateNotInstallable', { latest: info.latest }));
    } else {
      setUpdateStatus(tr('updateAvailable', { latest: info.latest, current: info.current }));
    }
    if (silent && info.available) notify(tr('updateToast', { latest: info.latest }));
  } catch (err) {
    if (!silent) setUpdateStatus(tr('updateCheckFailed', { error: err }), true);
  }
}
async function installUpdate() {
  if (!invoke || updateBusy || !state.updateInfo?.available) return;
  const hasActiveSessions = state.sessions.size > 0 || (typeof mistState !== 'undefined' && mistState.sessions?.size > 0);
  if (hasActiveSessions && !state.updateConfirmed) {
    state.updateConfirmed = true;
    setUpdateStatus(tr('updateConfirmSessions'), true);
    return;
  }
  updateBusy = true;
  $('btnInstallUpdate').disabled = true;
  $('btnCheckUpdate').disabled = true;
  $('updateBar').classList.remove('hidden');
  $('updateBarFill').style.width = '0%';
  setUpdateStatus(tr('updateDownloading', { percent: 0 }));
  try {
    await invoke('update_install');
  } catch (err) {
    updateBusy = false;
    state.updateConfirmed = false;
    $('btnInstallUpdate').disabled = false;
    $('btnCheckUpdate').disabled = false;
    $('updateBar').classList.add('hidden');
    setUpdateStatus(tr('updateFailed', { error: err }), true);
  }
}
function initUpdateUi() {
  const auto = $('chkAutoUpdateCheck');
  auto.checked = localStorage.getItem(AUTO_UPDATE_KEY) !== '0';
  auto.addEventListener('change', () => localStorage.setItem(AUTO_UPDATE_KEY, auto.checked ? '1' : '0'));
  $('btnCheckUpdate').addEventListener('click', () => checkForUpdate(false));
  $('btnInstallUpdate').addEventListener('click', installUpdate);
  if (window.__TAURI__?.event?.listen) {
    window.__TAURI__.event.listen('update-progress', (ev) => {
      const p = ev.payload || {};
      if (p.stage === 'upgrading_service') {
        $('updateBarFill').style.width = '100%';
        setUpdateStatus(tr('updateUpgradingService'));
      } else if (p.stage === 'applying') {
        $('updateBarFill').style.width = '100%';
        setUpdateStatus(tr('updateApplying'));
      } else if (p.total) {
        const percent = Math.min(100, Math.floor((p.done / p.total) * 100));
        $('updateBarFill').style.width = percent + '%';
        setUpdateStatus(tr('updateDownloading', { percent }));
      }
    });
  }
  if (auto.checked) setTimeout(() => checkForUpdate(true), 3000);
}
