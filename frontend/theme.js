(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    const api = factory();
    root.MistTheme = api;
    if (typeof document !== 'undefined' && document.documentElement) {
      const controller = api.createThemeController({
        storage: root.localStorage,
        matchMedia: typeof root.matchMedia === 'function' ? root.matchMedia.bind(root) : null,
        document,
        getInvoke: () => root.__TAURI__?.core?.invoke,
      });
      root.MistThemeController = controller;
      // Apply synchronously in <head> before first paint to prevent a white flash.
      controller.apply({ syncNative: false });
      const onReady = () => controller.bindDom();
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', onReady, { once: true });
      } else {
        onReady();
      }
    }
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const STORAGE_KEY = 'mistrdp.theme';
  const MEDIA_QUERY = '(prefers-color-scheme: dark)';
  const VALID_PREFS = Object.freeze(['system', 'light', 'dark']);
  const ICON_LIGHT = 'brand-icon-light.svg';
  const ICON_DARK = 'brand-icon-dark.svg';

  function normalizePreference(value) {
    if (typeof value !== 'string') return 'system';
    const trimmed = value.trim().toLowerCase();
    return VALID_PREFS.includes(trimmed) ? trimmed : 'system';
  }

  function resolveTheme(preference, systemPrefersDark) {
    const pref = normalizePreference(preference);
    if (pref === 'dark') return 'dark';
    if (pref === 'light') return 'light';
    return systemPrefersDark ? 'dark' : 'light';
  }

  function brandIconForTheme(resolvedTheme) {
    return resolvedTheme === 'dark' ? ICON_DARK : ICON_LIGHT;
  }

  function createThemeController(options = {}) {
    const storage = options.storage ?? null;
    const matchMediaFn = options.matchMedia ?? null;
    const doc = options.document ?? null;
    const getInvoke =
      typeof options.getInvoke === 'function'
        ? options.getInvoke
        : () => options.invoke ?? null;

    const mediaQueryList =
      typeof matchMediaFn === 'function' ? matchMediaFn(MEDIA_QUERY) : null;

    let lastNotifiedTheme = null;
    let boundSelect = null;
    let mediaBound = false;

    function readSystemDark() {
      return Boolean(mediaQueryList && mediaQueryList.matches);
    }

    function getPreference() {
      try {
        return normalizePreference(storage?.getItem?.(STORAGE_KEY));
      } catch {
        return 'system';
      }
    }

    function notifyNative(resolved, force = false) {
      const invoke = getInvoke();
      if (typeof invoke !== 'function') return;
      if (!force && resolved === lastNotifiedTheme) return;
      lastNotifiedTheme = resolved;
      try {
        const result = invoke('set_app_theme', { theme: resolved });
        if (result && typeof result.catch === 'function') {
          result.catch(() => {});
        }
      } catch {
        // Ignore when running outside Tauri (e.g. headless browser previews or tests).
      }
    }

    function syncDom(pref, resolved) {
      if (!doc) return;
      const rootEl = doc.documentElement;
      if (rootEl) {
        if (rootEl.dataset) rootEl.dataset.theme = resolved;
        else if (typeof rootEl.setAttribute === 'function') {
          rootEl.setAttribute('data-theme', resolved);
        }
        if (rootEl.style) rootEl.style.colorScheme = resolved;
      }

      const iconSrc = brandIconForTheme(resolved);
      if (typeof doc.querySelectorAll === 'function') {
        for (const img of doc.querySelectorAll('.brand-icon-img')) {
          if (img.getAttribute?.('src') !== iconSrc) {
            if (typeof img.setAttribute === 'function') img.setAttribute('src', iconSrc);
            else img.src = iconSrc;
          }
        }
      }

      const select =
        boundSelect ||
        (typeof doc.getElementById === 'function' ? doc.getElementById('themeSelect') : null);
      if (select && select.value !== pref) {
        select.value = pref;
      }
    }

    function apply({ syncNative = true, forceNative = false } = {}) {
      const pref = getPreference();
      const resolved = resolveTheme(pref, readSystemDark());
      syncDom(pref, resolved);
      if (syncNative) {
        notifyNative(resolved, forceNative);
      }
      return { preference: pref, theme: resolved, icon: brandIconForTheme(resolved) };
    }

    function setPreference(nextPreference) {
      const pref = normalizePreference(nextPreference);
      try {
        storage?.setItem?.(STORAGE_KEY, pref);
      } catch {
        // Storage may be unavailable in restricted contexts.
      }
      return apply({ syncNative: true });
    }

    function onSelectChange() {
      if (!boundSelect) return;
      setPreference(boundSelect.value);
    }

    function onSystemThemeChange() {
      if (getPreference() !== 'system') return;
      apply({ syncNative: true });
    }

    function bindDom() {
      if (doc && typeof doc.getElementById === 'function') {
        const select = doc.getElementById('themeSelect');
        if (select && select !== boundSelect) {
          if (boundSelect && typeof boundSelect.removeEventListener === 'function') {
            boundSelect.removeEventListener('change', onSelectChange);
          }
          boundSelect = select;
          if (typeof boundSelect.addEventListener === 'function') {
            boundSelect.addEventListener('change', onSelectChange);
          }
        }
      }

      if (mediaQueryList && !mediaBound) {
        if (typeof mediaQueryList.addEventListener === 'function') {
          mediaQueryList.addEventListener('change', onSystemThemeChange);
          mediaBound = true;
        } else if (typeof mediaQueryList.addListener === 'function') {
          mediaQueryList.addListener(onSystemThemeChange);
          mediaBound = true;
        }
      }

      return apply({ syncNative: true });
    }

    function dispose() {
      if (boundSelect && typeof boundSelect.removeEventListener === 'function') {
        boundSelect.removeEventListener('change', onSelectChange);
      }
      boundSelect = null;
      if (mediaQueryList && mediaBound) {
        if (typeof mediaQueryList.removeEventListener === 'function') {
          mediaQueryList.removeEventListener('change', onSystemThemeChange);
        } else if (typeof mediaQueryList.removeListener === 'function') {
          mediaQueryList.removeListener(onSystemThemeChange);
        }
        mediaBound = false;
      }
    }

    return {
      getPreference,
      setPreference,
      getResolvedTheme: () => resolveTheme(getPreference(), readSystemDark()),
      apply,
      bindDom,
      dispose,
    };
  }

  return {
    STORAGE_KEY,
    MEDIA_QUERY,
    VALID_PREFS,
    ICON_LIGHT,
    ICON_DARK,
    normalizePreference,
    resolveTheme,
    brandIconForTheme,
    createThemeController,
  };
});
