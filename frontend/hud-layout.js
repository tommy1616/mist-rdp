// RDP HUD move/resize geometry and browser wiring.
// Pure browser/Node module (no dependencies) so it can be unit-tested with `node --test`.
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.MistHudLayout = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const LAYOUT_STORAGE_KEY = 'mistrdp.hudLayout';
  const DEFAULT_CENTER = 0.5;
  const HUD_MARGIN = 8;
  const HUD_EDGE = 6;
  const DRAG_THRESHOLD = 5;
  const MAX_STORED_WIDTH = 16384;
  const CLICK_SUPPRESS_MS = 100;
  const FIT_EPSILON = 0.01;

  // Progressive compact levels 1..8. The separators go away with the last level.
  const COMPACT_LEVELS = 8;
  const COMPACT_CLASSES = Object.freeze([
    'hud-hide-telemetry',
    'hud-hide-share',
    'hud-hide-screenshot',
    'hud-hide-cad',
    'hud-icon-only',
    'hud-hide-lossless',
    'hud-hide-audio',
    'hud-hide-resolution',
    'hud-hide-separators',
  ]);
  const MANAGED_BAR_CLASSES = new Set(COMPACT_CLASSES.concat(['hud-edge-left', 'hud-edge-right']));

  function defaultLayout() {
    return { center: DEFAULT_CENTER, width: null };
  }

  function hasOwn(object, key) {
    return Object.prototype.hasOwnProperty.call(object, key);
  }

  /** Parse and validate persisted layout. Anything missing, malformed or out of range is default. */
  function parseLayout(raw) {
    let value = raw;
    if (typeof raw === 'string') {
      try { value = JSON.parse(raw); } catch (_) { return defaultLayout(); }
    }
    if (!value || typeof value !== 'object' || Array.isArray(value)) return defaultLayout();
    if (!hasOwn(value, 'center') || !hasOwn(value, 'width')) return defaultLayout();
    const { center, width } = value;
    if (typeof center !== 'number' || !Number.isFinite(center) || center < 0 || center > 1) {
      return defaultLayout();
    }
    const validWidth = width === null || (
      typeof width === 'number' &&
      Number.isFinite(width) &&
      width > 0 &&
      width <= MAX_STORED_WIDTH
    );
    if (!validWidth) return defaultLayout();
    return { center, width };
  }

  function loadLayout(storage) {
    try {
      if (!storage || typeof storage.getItem !== 'function') return defaultLayout();
      const raw = storage.getItem(LAYOUT_STORAGE_KEY);
      return raw == null ? defaultLayout() : parseLayout(raw);
    } catch (_) {
      return defaultLayout();
    }
  }

  function saveLayout(storage, layout) {
    try {
      if (!storage || typeof storage.setItem !== 'function') return false;
      const clean = parseLayout(layout);
      storage.setItem(LAYOUT_STORAGE_KEY, JSON.stringify({ center: clean.center, width: clean.width }));
      return true;
    } catch (_) {
      return false;
    }
  }

  function clamp(value, min, max) {
    return Math.min(Math.max(value, min), max);
  }

  function compactLevelFor(naturalWidths, availableWidth) {
    if (!Array.isArray(naturalWidths) || !naturalWidths.length) return COMPACT_LEVELS;
    const last = Math.min(COMPACT_LEVELS, naturalWidths.length - 1);
    if (!Number.isFinite(availableWidth)) return last;
    for (let level = 0; level <= last; level++) {
      if (naturalWidths[level] <= availableWidth + FIT_EPSILON) return level;
    }
    return last;
  }

  /**
   * Resolve display geometry from the persisted layout and measured natural widths.
   * The persisted center/width are not modified by viewport clamping.
   */
  function geometryFor(stageWidth, naturalWidths, layout) {
    if (!Number.isFinite(stageWidth) || stageWidth <= 0) return null;
    if (!Array.isArray(naturalWidths) || naturalWidths.length !== COMPACT_LEVELS + 1) return null;
    if (!naturalWidths.every((width) => Number.isFinite(width) && width > 0)) return null;

    const prefs = parseLayout(layout);
    const minWidth = naturalWidths[COMPACT_LEVELS];
    // The real window is much wider than the minimum bar; keep the bar usable if
    // a synthetic/test stage is smaller than the four always-visible buttons.
    const maxWidth = Math.max(minWidth, stageWidth - HUD_MARGIN * 2);
    let width;
    let compact;
    if (prefs.width === null) {
      compact = compactLevelFor(naturalWidths, maxWidth);
      width = naturalWidths[compact];
    } else {
      width = clamp(prefs.width, minWidth, maxWidth);
      compact = compactLevelFor(naturalWidths, width);
    }

    const leftMin = HUD_MARGIN;
    const leftMax = Math.max(leftMin, stageWidth - HUD_MARGIN - width);
    const rawLeft = prefs.center * stageWidth - width / 2;
    const left = clamp(rawLeft, leftMin, leftMax);
    return {
      left,
      width,
      center: (left + width / 2) / stageWidth,
      compact,
      minWidth,
      maxWidth,
    };
  }

  /** A press only becomes a drag after moving more than the threshold on either axis. */
  function exceedsDragThreshold(dx, dy, threshold = DRAG_THRESHOLD) {
    if (!Number.isFinite(dx) || !Number.isFinite(dy)) return false;
    const limit = Number.isFinite(threshold) && threshold >= 0 ? threshold : DRAG_THRESHOLD;
    return Math.abs(dx) > limit || Math.abs(dy) > limit;
  }

  /** Which 6px resize strip (if any) contains a border-box X coordinate. */
  function edgeForLocalX(localX, width) {
    if (!Number.isFinite(localX) || !Number.isFinite(width) || width <= 0) return null;
    if (localX < 0 || localX > width) return null;
    if (localX < HUD_EDGE) return 'left';
    if (localX >= width - HUD_EDGE) return 'right';
    return null;
  }

  /**
   * Horizontal move drag. `pointerX` is stage-relative and `grabOffsetX` is the
   * pointer offset from the bar's left edge when pressed. Width preference is kept.
   */
  function moveLayout(stageWidth, displayedWidth, layout, pointerX, grabOffsetX) {
    const prefs = parseLayout(layout);
    if (!Number.isFinite(stageWidth) || stageWidth <= 0 ||
        !Number.isFinite(displayedWidth) || displayedWidth <= 0 ||
        !Number.isFinite(pointerX) || !Number.isFinite(grabOffsetX)) return prefs;
    const width = Math.min(displayedWidth, stageWidth);
    const leftMax = Math.max(HUD_MARGIN, stageWidth - HUD_MARGIN - width);
    const left = clamp(pointerX - grabOffsetX, HUD_MARGIN, leftMax);
    return {
      center: clamp((left + width / 2) / stageWidth, 0, 1),
      width: prefs.width,
    };
  }

  /**
   * Edge resize drag. `displayedLeft`/`edge` describe the bar before the drag,
   * `pointerX` is stage-relative, and `grabOffsetX` is pointer minus the dragged
   * edge (so the edge does not jump on the first pixel). The opposite edge stays
   * fixed. Returns null for invalid input.
   */
  function resizeLayout(stageWidth, displayedLeft, displayedWidth, edge, pointerX, grabOffsetX, minWidth) {
    if (!Number.isFinite(stageWidth) || stageWidth <= 0 ||
        !Number.isFinite(displayedLeft) || !Number.isFinite(displayedWidth) || displayedWidth <= 0 ||
        !Number.isFinite(pointerX) || !Number.isFinite(grabOffsetX) ||
        !Number.isFinite(minWidth) || minWidth <= 0 ||
        (edge !== 'left' && edge !== 'right')) return null;
    const maxWidth = Math.max(minWidth, stageWidth - HUD_MARGIN * 2);
    const fixedLeft = displayedLeft;
    const fixedRight = displayedLeft + displayedWidth;
    if (edge === 'left') {
      const upper = Math.max(minWidth, Math.min(maxWidth, fixedRight - HUD_MARGIN));
      const rawLeft = pointerX - grabOffsetX;
      const width = clamp(fixedRight - rawLeft, minWidth, upper);
      const left = fixedRight - width;
      return { center: clamp((left + width / 2) / stageWidth, 0, 1), width };
    }
    const upper = Math.max(minWidth, Math.min(maxWidth, stageWidth - HUD_MARGIN - fixedLeft));
    const rawRight = pointerX - grabOffsetX;
    const width = clamp(rawRight - fixedLeft, minWidth, upper);
    return { center: clamp((fixedLeft + width / 2) / stageWidth, 0, 1), width };
  }

  function compactClassesFor(level) {
    const active = COMPACT_CLASSES.slice(0, clamp(level, 0, COMPACT_LEVELS));
    if (level >= COMPACT_LEVELS) active.push('hud-hide-separators');
    return active;
  }

  function setCompactLevel(bar, level) {
    const active = new Set(compactClassesFor(level));
    for (const name of COMPACT_CLASSES) bar.classList.toggle(name, active.has(name));
  }

  function stripManagedClasses(value) {
    return String(value || '').split(/\s+/).filter((name) => name && !MANAGED_BAR_CLASSES.has(name)).join(' ');
  }

  /** Mount the shared RDP HUD controller. Returns null when its elements are absent. */
  function mount(options = {}) {
    const win = options.window || (typeof window !== 'undefined' ? window : null);
    if (!win || !win.document) return null;
    const doc = win.document;
    const stage = options.stage || doc.getElementById('viewRdp');
    const zone = options.zone || doc.getElementById('rdpHudZone');
    const bar = options.bar || doc.getElementById('rdpHud');
    if (!stage || !zone || !bar) return null;

    const onDragStart = typeof options.onDragStart === 'function' ? options.onDragStart : null;
    const onDragEnd = typeof options.onDragEnd === 'function' ? options.onDragEnd : null;

    let storage = null;
    try { storage = win.localStorage; } catch (_) { storage = null; }

    let prefs = loadLayout(storage);
    let naturalWidths = null;
    let needsMeasure = true;
    let geom = null;
    let compactApplied = -1;
    let layoutRaf = 0;
    let dragRaf = 0;
    let pendingClientX = null;
    let press = null;
    let suppressClick = false;
    let suppressTimer = 0;
    let guardMouse = false;
    let guardTimer = 0;
    let resizeObserver = null;
    let mutationObserver = null;
    let disposed = false;
    let dragVisual = null;

    function callHook(fn, arg) {
      if (typeof fn !== 'function') return;
      try { fn(arg); } catch (error) {
        try { win.console?.error?.(error); } catch (_) {}
      }
    }

    function nativeTarget(target) {
      if (!target) return null;
      if (target.nodeType === 1) return target;
      return target.parentElement || null;
    }

    function isDragExcludedTarget(target) {
      const el = nativeTarget(target);
      return Boolean(el && typeof el.closest === 'function' && el.closest('select, option'));
    }

    function isInteractiveTarget(target) {
      const el = nativeTarget(target);
      return Boolean(el && typeof el.closest === 'function' &&
        el.closest('button, select, option, input, textarea, a'));
    }

    function readStageWidth() {
      const width = stage.getBoundingClientRect().width;
      return Number.isFinite(width) && width > 0 ? width : 0;
    }

    function measureNaturalWidths() {
      const previousWidth = bar.style.width;
      const previousClass = bar.className;
      const widths = new Array(COMPACT_LEVELS + 1);
      bar.style.width = 'max-content';
      try {
        for (let level = 0; level <= COMPACT_LEVELS; level++) {
          setCompactLevel(bar, level);
          widths[level] = bar.getBoundingClientRect().width;
        }
      } finally {
        bar.className = previousClass;
        bar.style.width = previousWidth;
      }
      if (!widths.every((width) => Number.isFinite(width) && width > 0)) return false;
      naturalWidths = widths;
      needsMeasure = false;
      return true;
    }

    function renderGeometry(next) {
      if (!next) return;
      geom = next;
      if (compactApplied !== next.compact) {
        setCompactLevel(bar, next.compact);
        compactApplied = next.compact;
      }
      bar.style.width = `${next.width}px`;
      zone.style.left = `${next.left + next.width / 2}px`;
    }

    function applyLayoutFrame() {
      if (disposed || (press && press.dragging)) return;
      const stageWidth = readStageWidth();
      if (!stageWidth) return; // #viewRdp is hidden; never calculate from a zero-width stage.
      if (needsMeasure || !naturalWidths) {
        if (!measureNaturalWidths()) return;
      }
      renderGeometry(geometryFor(stageWidth, naturalWidths, prefs));
    }

    function scheduleLayoutFrame() {
      if (disposed || layoutRaf) return;
      layoutRaf = win.requestAnimationFrame(() => {
        layoutRaf = 0;
        applyLayoutFrame();
      });
    }

    function cancelDragFrame() {
      if (!dragRaf) return;
      win.cancelAnimationFrame(dragRaf);
      dragRaf = 0;
    }

    function scheduleDragFrame() {
      if (disposed || dragRaf) return;
      dragRaf = win.requestAnimationFrame(() => {
        dragRaf = 0;
        applyDragFrame();
      });
    }

    function applyDragFrame() {
      if (disposed || !press || !press.dragging || pendingClientX === null) return;
      const stageRect = stage.getBoundingClientRect();
      const stageWidth = stageRect.width;
      if (!Number.isFinite(stageWidth) || stageWidth <= 0 || !naturalWidths) return;
      const pointerX = pendingClientX - stageRect.left;
      const next = press.kind === 'move'
        ? moveLayout(stageWidth, press.displayedWidth, press.baseLayout, pointerX, press.grabOffsetX)
        : resizeLayout(
          stageWidth,
          press.displayedLeft,
          press.displayedWidth,
          press.edge,
          pointerX,
          press.grabOffsetX,
          naturalWidths[COMPACT_LEVELS],
        );
      if (!next) return;
      prefs = next;
      renderGeometry(geometryFor(stageWidth, naturalWidths, prefs));
    }

    function setEdgeCursor(edge) {
      bar.classList.toggle('hud-edge-left', edge === 'left');
      bar.classList.toggle('hud-edge-right', edge === 'right');
    }

    function clearClickSuppression() {
      suppressClick = false;
      if (suppressTimer) {
        win.clearTimeout(suppressTimer);
        suppressTimer = 0;
      }
    }

    function armClickSuppression() {
      clearClickSuppression();
      suppressClick = true;
      suppressTimer = win.setTimeout(clearClickSuppression, CLICK_SUPPRESS_MS);
    }

    function onWindowPointerDown() {
      if (!press) clearClickSuppression();
    }

    function onWindowClick(event) {
      if (!suppressClick) return;
      clearClickSuppression();
      if (event.cancelable) event.preventDefault();
      event.stopPropagation();
      if (typeof event.stopImmediatePropagation === 'function') event.stopImmediatePropagation();
    }

    function releaseMouseGuardSoon() {
      if (guardTimer) win.clearTimeout(guardTimer);
      guardTimer = win.setTimeout(() => {
        guardTimer = 0;
        if (!press) guardMouse = false;
      }, 0);
    }

    // Canvas input uses compatibility mouse events. Stop those from reaching it
    // while a HUD press/drag is active, including the mouseup/click right after
    // the pointerup that ends the drag.
    function onWindowMouseGuard(event) {
      if (press || guardMouse) event.stopPropagation();
    }

    function onBarPointerDown(event) {
      if (disposed || press) return;
      if (event.button !== 0 || event.isPrimary === false) return;
      if (zone.classList.contains('collapsed')) return;
      if (isDragExcludedTarget(event.target)) return;
      const stageRect = stage.getBoundingClientRect();
      const barRect = bar.getBoundingClientRect();
      if (!(stageRect.width > 0) || !(barRect.width > 0)) return;
      const localX = event.clientX - barRect.left;
      const edge = edgeForLocalX(localX, barRect.width);
      const kind = edge ? 'resize' : 'move';
      const grabOffsetX = edge === 'right'
        ? event.clientX - (barRect.left + barRect.width)
        : event.clientX - barRect.left;
      press = {
        pointerId: event.pointerId,
        kind,
        edge,
        startClientX: event.clientX,
        startClientY: event.clientY,
        grabOffsetX,
        displayedLeft: barRect.left - stageRect.left,
        displayedWidth: barRect.width,
        baseLayout: { center: prefs.center, width: prefs.width },
        dragging: false,
        capture: false,
        lastClientX: event.clientX,
        lastClientY: event.clientY,
      };
      guardMouse = true;
      if (guardTimer) {
        win.clearTimeout(guardTimer);
        guardTimer = 0;
      }
      setEdgeCursor(null);
    }

    function onBarPointerMove(event) {
      if (disposed || press) return;
      if (event.pointerType === 'touch') return;
      const rect = bar.getBoundingClientRect();
      if (!(rect.width > 0)) return;
      setEdgeCursor(edgeForLocalX(event.clientX - rect.left, rect.width));
    }

    function onBarPointerLeave() {
      if (!press) setEdgeCursor(null);
    }

    function beginDrag(event) {
      press.dragging = true;
      try {
        if (typeof bar.setPointerCapture === 'function') {
          bar.setPointerCapture(press.pointerId);
          press.capture = true;
        }
      } catch (_) {
        press.capture = false;
      }
      setEdgeCursor(null);
      dragVisual = press.kind === 'resize' ? 'hud-layout-resizing' : 'hud-layout-moving';
      if (doc.body) {
        doc.body.classList.add('hud-layout-dragging');
        doc.body.classList.add(dragVisual);
      }
      callHook(onDragStart, { kind: press.kind });
    }

    function onWindowPointerMove(event) {
      if (disposed || !press || event.pointerId !== press.pointerId) return;
      // Keep a pending press/drag from reaching the remote canvas or other handlers.
      event.stopPropagation();
      press.lastClientX = event.clientX;
      press.lastClientY = event.clientY;
      if (!press.dragging) {
        const dx = event.clientX - press.startClientX;
        const dy = event.clientY - press.startClientY;
        if (!exceedsDragThreshold(dx, dy, DRAG_THRESHOLD)) return;
        beginDrag(event);
      }
      if (event.cancelable) event.preventDefault();
      pendingClientX = event.clientX;
      scheduleDragFrame();
    }

    function endDragVisual() {
      if (dragVisual && doc.body) doc.body.classList.remove(dragVisual);
      dragVisual = null;
      if (doc.body) doc.body.classList.remove('hud-layout-dragging');
    }

    function pointInZone(clientX, clientY) {
      if (!Number.isFinite(clientX) || !Number.isFinite(clientY)) return false;
      const rect = zone.getBoundingClientRect();
      return clientX >= rect.left && clientX <= rect.right &&
        clientY >= rect.top && clientY <= rect.bottom;
    }

    function finishDrag(event, cancelled) {
      if (!press) return;
      if (event && event.pointerId !== undefined && event.pointerId !== press.pointerId) return;
      const current = press;
      const isPointerUp = Boolean(event && event.type === 'pointerup' && !cancelled);
      if (current.dragging) {
        if (isPointerUp && Number.isFinite(event.clientX)) pendingClientX = event.clientX;
        if (pendingClientX !== null) {
          cancelDragFrame();
          applyDragFrame();
        }
      }
      press = null;
      cancelDragFrame();
      releaseMouseGuardSoon();
      if (current.capture) {
        try {
          if (typeof bar.hasPointerCapture !== 'function' || bar.hasPointerCapture(current.pointerId)) {
            bar.releasePointerCapture(current.pointerId);
          }
        } catch (_) {}
      }
      if (!current.dragging) {
        pendingClientX = null;
        return;
      }
      pendingClientX = null;
      endDragVisual();
      saveLayout(storage, prefs);
      if (isPointerUp) armClickSuppression();
      const hovered = isPointerUp && pointInZone(event.clientX, event.clientY);
      callHook(onDragEnd, { cancelled: Boolean(cancelled), hovered, kind: current.kind });
      scheduleLayoutFrame();
    }

    function onWindowPointerUp(event) {
      if (!press || event.pointerId !== press.pointerId) return;
      if (press.dragging) {
        event.stopPropagation();
        if (event.cancelable) event.preventDefault();
      } else if (!bar.contains(event.target)) {
        event.stopPropagation();
      }
      finishDrag(event, false);
    }

    function onWindowPointerCancel(event) {
      if (!press || event.pointerId !== press.pointerId) return;
      event.stopPropagation();
      finishDrag(event, true);
    }

    function onLostPointerCapture(event) {
      if (!press || event.pointerId !== press.pointerId) return;
      finishDrag(event, true);
    }

    function onWindowBlur() {
      clearClickSuppression();
      if (press) finishDrag(null, true);
    }

    function onDocumentVisibility() {
      if (doc.hidden && press) finishDrag(null, true);
    }

    function onDoubleClick(event) {
      if (disposed || isInteractiveTarget(event.target)) return;
      reset();
    }

    function handleMutations(records) {
      if (disposed) return;
      let relevant = false;
      for (const record of records) {
        if (record.type === 'attributes' && record.target === bar) {
          if (record.attributeName === 'class' &&
              stripManagedClasses(record.oldValue) === stripManagedClasses(bar.className)) continue;
          relevant = true;
          break;
        }
        relevant = true;
        break;
      }
      if (!relevant) return;
      needsMeasure = true;
      scheduleLayoutFrame();
    }

    function refresh() {
      if (disposed) return;
      needsMeasure = true;
      scheduleLayoutFrame();
    }

    function reset() {
      if (disposed) return;
      prefs = defaultLayout();
      saveLayout(storage, prefs);
      applyLayoutFrame();
    }

    win.addEventListener('pointerdown', onWindowPointerDown, true);
    win.addEventListener('pointermove', onWindowPointerMove, true);
    win.addEventListener('pointerup', onWindowPointerUp, true);
    win.addEventListener('pointercancel', onWindowPointerCancel, true);
    win.addEventListener('click', onWindowClick, true);
    win.addEventListener('mousemove', onWindowMouseGuard, true);
    win.addEventListener('mousedown', onWindowMouseGuard, true);
    win.addEventListener('mouseup', onWindowMouseGuard, true);
    win.addEventListener('blur', onWindowBlur);
    doc.addEventListener('visibilitychange', onDocumentVisibility);
    bar.addEventListener('pointerdown', onBarPointerDown);
    bar.addEventListener('pointermove', onBarPointerMove);
    bar.addEventListener('pointerleave', onBarPointerLeave);
    bar.addEventListener('lostpointercapture', onLostPointerCapture);
    bar.addEventListener('dblclick', onDoubleClick);

    if (typeof win.ResizeObserver === 'function') {
      resizeObserver = new win.ResizeObserver(() => scheduleLayoutFrame());
      resizeObserver.observe(stage);
    }
    if (typeof win.MutationObserver === 'function') {
      mutationObserver = new win.MutationObserver(handleMutations);
      mutationObserver.observe(bar, {
        subtree: true,
        childList: true,
        characterData: true,
        attributes: true,
        attributeFilter: ['class', 'hidden'],
        attributeOldValue: true,
      });
    }

    applyLayoutFrame();
    if (doc.fonts && doc.fonts.ready && typeof doc.fonts.ready.then === 'function') {
      doc.fonts.ready.then(() => {
        if (disposed) return;
        needsMeasure = true;
        scheduleLayoutFrame();
      }).catch(() => {});
    }

    function destroy() {
      if (disposed) return;
      if (press) finishDrag(null, true);
      disposed = true;
      clearClickSuppression();
      if (guardTimer) {
        win.clearTimeout(guardTimer);
        guardTimer = 0;
      }
      guardMouse = false;
      if (layoutRaf) win.cancelAnimationFrame(layoutRaf);
      if (dragRaf) win.cancelAnimationFrame(dragRaf);
      layoutRaf = 0;
      dragRaf = 0;
      resizeObserver?.disconnect();
      mutationObserver?.disconnect();
      resizeObserver = null;
      mutationObserver = null;
      endDragVisual();
      win.removeEventListener('pointerdown', onWindowPointerDown, true);
      win.removeEventListener('pointermove', onWindowPointerMove, true);
      win.removeEventListener('pointerup', onWindowPointerUp, true);
      win.removeEventListener('pointercancel', onWindowPointerCancel, true);
      win.removeEventListener('click', onWindowClick, true);
      win.removeEventListener('mousemove', onWindowMouseGuard, true);
      win.removeEventListener('mousedown', onWindowMouseGuard, true);
      win.removeEventListener('mouseup', onWindowMouseGuard, true);
      win.removeEventListener('blur', onWindowBlur);
      doc.removeEventListener('visibilitychange', onDocumentVisibility);
      bar.removeEventListener('pointerdown', onBarPointerDown);
      bar.removeEventListener('pointermove', onBarPointerMove);
      bar.removeEventListener('pointerleave', onBarPointerLeave);
      bar.removeEventListener('lostpointercapture', onLostPointerCapture);
      bar.removeEventListener('dblclick', onDoubleClick);
    }

    return {
      refresh,
      reset,
      destroy,
      isDragging: () => Boolean(press && press.dragging),
      getLayout: () => ({ center: prefs.center, width: prefs.width }),
      getGeometry: () => (geom ? { ...geom } : null),
    };
  }

  return {
    LAYOUT_STORAGE_KEY,
    DEFAULT_CENTER,
    HUD_MARGIN,
    HUD_EDGE,
    DRAG_THRESHOLD,
    MAX_STORED_WIDTH,
    CLICK_SUPPRESS_MS,
    COMPACT_LEVELS,
    COMPACT_CLASSES,
    defaultLayout,
    parseLayout,
    loadLayout,
    saveLayout,
    clamp,
    compactLevelFor,
    geometryFor,
    exceedsDragThreshold,
    edgeForLocalX,
    moveLayout,
    resizeLayout,
    mount,
  };
});
