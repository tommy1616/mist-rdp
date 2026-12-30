// MistStream LAN discovery state controller, vault matcher, and search filter.
// Pure browser/Node UMD module so it can be unit-tested with `node --test`.
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  } else {
    root.MistLanDiscovery = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const DEFAULT_MIST_PORT = 7700;

  function normalizeDeviceId(raw) {
    return String(raw ?? '').replace(/[\s\-_]/g, '').trim();
  }

  function isDeviceId(raw) {
    const digits = normalizeDeviceId(raw);
    return /^\d{8}$/.test(digits) || /^\d{6}$/.test(digits);
  }

  function formatDeviceId(raw) {
    const digits = normalizeDeviceId(raw);
    if (/^\d{8}$/.test(digits)) return `${digits.slice(0, 4)} ${digits.slice(4)}`;
    if (/^\d{6}$/.test(digits)) return `${digits.slice(0, 3)} ${digits.slice(3)}`;
    return String(raw ?? '').trim();
  }

  function stripScheme(raw) {
    return String(raw ?? '').trim().replace(/^(?:mist|ms|rdp):\/\//i, '').trim();
  }

  function parseHostPort(raw) {
    const cleaned = stripScheme(raw);
    if (!cleaned) return null;

    const bracketed = cleaned.match(/^\[([^\]]+)\](?::(\d+))?$/);
    if (bracketed) {
      const port = bracketed[2] ? Number(bracketed[2]) : null;
      if (bracketed[2] && (!Number.isInteger(port) || port < 1 || port > 65535)) return null;
      return { host: bracketed[1].toLowerCase(), port };
    }

    const colonCount = (cleaned.match(/:/g) || []).length;
    if (colonCount === 1) {
      const idx = cleaned.lastIndexOf(':');
      const host = cleaned.slice(0, idx).trim();
      const portText = cleaned.slice(idx + 1).trim();
      const port = Number(portText);
      if (!host || !portText || !Number.isInteger(port) || port < 1 || port > 65535) return null;
      return { host: host.toLowerCase(), port };
    }

    return { host: cleaned.toLowerCase(), port: null };
  }

  function parseMistEndpoint(raw) {
    const cleaned = stripScheme(raw);
    if (!cleaned) return null;
    if (isDeviceId(cleaned)) {
      return { kind: 'id', id: normalizeDeviceId(cleaned) };
    }
    const parsed = parseHostPort(cleaned);
    if (!parsed || !parsed.host) return null;
    return { kind: 'addr', host: parsed.host, port: parsed.port };
  }

  function extractMistAddress(vaultHost) {
    if (!vaultHost || typeof vaultHost !== 'object') return '';
    const protocol = vaultHost.protocol || 'rdp';
    return String(protocol === 'mist_stream' ? (vaultHost.address || '') : (vaultHost.alternate_address || '')).trim();
  }

  function normalizeLanHost(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const device_id = normalizeDeviceId(raw.device_id);
    const formatted_device_id = String(raw.formatted_device_id || '').trim() || formatDeviceId(device_id);
    const ip = String(raw.ip || '').trim();
    const rawPort = Number(raw.port);
    const port = Number.isInteger(rawPort) && rawPort > 0 && rawPort <= 65535 ? rawPort : DEFAULT_MIST_PORT;
    let addr = String(raw.addr || '').trim();
    if (!addr && ip) {
      addr = ip.includes(':') && !ip.startsWith('[') ? `[${ip}]:${port}` : `${ip}:${port}`;
    }
    const name = String(raw.name || '').trim() || formatted_device_id || device_id || addr || ip;
    if (!device_id && !addr && !ip) return null;
    return {
      device_id,
      formatted_device_id,
      name,
      addr,
      ip: ip || parseHostPort(addr)?.host || '',
      port,
    };
  }

  function lanHostEndpoint(lanHost) {
    if (!lanHost || typeof lanHost !== 'object') return { id: '', host: '', port: DEFAULT_MIST_PORT };
    const id = normalizeDeviceId(lanHost.device_id);
    const parsedAddr = parseHostPort(lanHost.addr || '');
    const host = (String(lanHost.ip || '').trim().replace(/^\[|\]$/g, '') || parsedAddr?.host || '').toLowerCase();
    const rawPort = Number(lanHost.port);
    const port = Number.isInteger(rawPort) && rawPort > 0 && rawPort <= 65535
      ? rawPort
      : (parsedAddr?.port || DEFAULT_MIST_PORT);
    return { id, host, port };
  }

  /**
   * Returns match specificity: 2 = exact normalized device ID match, 1 = ip:port or ip match, 0 = no match.
   */
  function lanHostMatchScore(lanHost, vaultHost) {
    const mistAddr = extractMistAddress(vaultHost);
    if (!mistAddr) return 0;
    const stored = parseMistEndpoint(mistAddr);
    if (!stored) return 0;

    const lan = lanHostEndpoint(lanHost);
    if (stored.kind === 'id') {
      return lan.id && stored.id === lan.id ? 2 : 0;
    }
    if (!lan.host || stored.host !== lan.host) return 0;
    if (stored.port !== null && stored.port !== lan.port) return 0;
    return 1;
  }

  function lanHostMatchesVaultHost(lanHost, vaultHost) {
    return lanHostMatchScore(lanHost, vaultHost) > 0;
  }

  function findSavedVaultHost(lanHost, vaults) {
    if (!lanHost || !vaults) return null;
    let best = null;
    let bestScore = 0;
    for (const vault of vaults) {
      const hosts = vault?.data?.hosts;
      if (!Array.isArray(hosts)) continue;
      for (const host of hosts) {
        const score = lanHostMatchScore(lanHost, host);
        if (score > bestScore) {
          bestScore = score;
          best = {
            host,
            vaultId: vault.id,
            vaultName: vault.name || '',
          };
          if (bestScore === 2) return best;
        }
      }
    }
    return best;
  }

  function filterLanHosts(hosts, query) {
    const list = Array.isArray(hosts) ? hosts : [];
    const trimmed = String(query ?? '').trim();
    if (!trimmed) return list;

    const raw = stripScheme(trimmed).toLocaleLowerCase();
    const digitsQuery = normalizeDeviceId(raw).toLowerCase();

    return list.filter((host) => {
      if (!host || typeof host !== 'object') return false;
      const haystack = [
        host.name || '',
        host.formatted_device_id || '',
        host.device_id || '',
        host.addr || '',
        host.ip || '',
        host.port != null ? String(host.port) : '',
      ].join(' ').toLocaleLowerCase();
      if (haystack.includes(raw)) return true;

      if (digitsQuery) {
        const hostId = normalizeDeviceId(host.device_id || host.formatted_device_id || '').toLowerCase();
        if (hostId && hostId.includes(digitsQuery)) return true;
      }
      return false;
    });
  }

  function buildHostModalDraft(lanHost) {
    const norm = normalizeLanHost(lanHost) || {};
    return {
      name: norm.name || '',
      protocol: 'mist_stream',
      address: norm.device_id || norm.addr || '',
    };
  }

  function buildLanConnectTarget(lanHost, savedMatch) {
    if (savedMatch && savedMatch.host) {
      return {
        mode: 'vault',
        host: { ...savedMatch.host, vault_id: savedMatch.vaultId },
        protocol: 'mist_stream',
      };
    }
    const norm = normalizeLanHost(lanHost) || {};
    return {
      mode: 'direct',
      req: {
        target: norm.addr || norm.device_id || '',
        label: norm.name || norm.formatted_device_id || norm.addr || 'MistStream',
      },
    };
  }

  function formatDiscoveryAge(scannedAtMs, nowMs, trFn) {
    const t = typeof trFn === 'function' ? trFn : (k) => k;
    if (!Number.isFinite(scannedAtMs) || scannedAtMs <= 0) {
      return t('lanJustFound');
    }
    const diffSec = Math.max(0, Math.floor(((Number.isFinite(nowMs) ? nowMs : Date.now()) - scannedAtMs) / 1000));
    if (diffSec < 3) return t('lanJustFound');
    if (diffSec < 60) return t('lanSecsAgo', { n: diffSec });
    const mins = Math.floor(diffSec / 60);
    if (mins < 60) return t('minsAgo', { n: mins });
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return t('hoursAgo', { n: hrs });
    return t('daysAgo', { n: Math.floor(hrs / 24) });
  }

  /**
   * Stateful LAN discovery scanner with in-flight deduplication and generation guard.
   */
  function createLanScanner(options = {}) {
    const getInvoke = typeof options.getInvoke === 'function'
      ? options.getInvoke
      : () => options.invoke ?? null;
    const now = typeof options.now === 'function' ? options.now : () => Date.now();
    const onStateChange = typeof options.onStateChange === 'function' ? options.onStateChange : null;

    let hosts = [];
    let scanning = false;
    let hasScanned = false;
    let lastScannedAt = null;
    let error = null;
    let generation = 0;
    let inFlight = null;
    let inFlightSilent = true;

    function getState() {
      return {
        hosts: hosts.slice(),
        scanning,
        hasScanned,
        lastScannedAt,
        error,
      };
    }

    function emit() {
      if (!onStateChange) return;
      try { onStateChange(getState()); } catch (_) {}
    }

    function scan({ silent = false, force = false } = {}) {
      const invokeFn = getInvoke();
      if (typeof invokeFn !== 'function') {
        return Promise.resolve({ ok: false, hosts: hosts.slice(), error: null, skipped: true, silent });
      }
      if (inFlight && !force) {
        if (!silent) inFlightSilent = false;
        return inFlight;
      }

      const mine = ++generation;
      scanning = true;
      error = null;
      inFlightSilent = Boolean(silent);
      emit();

      let rawPromise;
      try {
        rawPromise = Promise.resolve(invokeFn('mist_lan_discover'));
      } catch (err) {
        rawPromise = Promise.reject(err);
      }

      const promise = rawPromise
        .then((rawList) => {
          if (mine !== generation) {
            return { ok: false, hosts: hosts.slice(), error: null, stale: true, silent: inFlightSilent };
          }
          const normalized = Array.isArray(rawList)
            ? rawList.map(normalizeLanHost).filter(Boolean)
            : [];
          hosts = normalized;
          hasScanned = true;
          lastScannedAt = now();
          error = null;
          scanning = false;
          inFlight = null;
          emit();
          return { ok: true, hosts: hosts.slice(), error: null, silent: inFlightSilent };
        })
        .catch((err) => {
          const msg = err instanceof Error ? err.message : String(err || 'LAN scan failed');
          if (mine !== generation) {
            return { ok: false, hosts: hosts.slice(), error: msg, stale: true, silent: inFlightSilent };
          }
          const wasSilent = inFlightSilent;
          error = msg;
          scanning = false;
          inFlight = null;
          emit();
          return { ok: false, hosts: hosts.slice(), error: msg, silent: wasSilent };
        });

      inFlight = promise;
      return promise;
    }

    function reset() {
      generation += 1;
      inFlight = null;
      scanning = false;
      error = null;
      emit();
    }

    return {
      scan,
      reset,
      getState,
    };
  }

  return {
    DEFAULT_MIST_PORT,
    normalizeDeviceId,
    isDeviceId,
    formatDeviceId,
    parseHostPort,
    parseMistEndpoint,
    extractMistAddress,
    normalizeLanHost,
    lanHostMatchScore,
    lanHostMatchesVaultHost,
    findSavedVaultHost,
    filterLanHosts,
    buildHostModalDraft,
    buildLanConnectTarget,
    formatDiscoveryAge,
    createLanScanner,
  };
});
