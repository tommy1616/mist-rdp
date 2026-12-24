// Quick Connect protocol parsing and RDP/MistStream auto-detection controller.
// Pure browser/Node module (no dependencies) so it can be unit-tested with `node --test`.
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.MistQuickProtocol = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  const DEFAULT_RDP_PORT = 3389;
  const DEFAULT_MIST_PORT = 7700;

  function parseQuickAddress(raw) {
    let input = String(raw ?? '').trim();
    const prefix = input.match(/^(rdp|ms|mist):\/\//i);
    const forcedMist = prefix && prefix[1].toLowerCase() !== 'rdp';
    if (prefix) input = input.slice(prefix[0].length).trim();

    const digits = input.replace(/[\s-]/g, '');
    if ((!prefix || forcedMist) && /^(?:\d{6}|\d{8})$/.test(digits)) {
      return { protocol: 'mist_stream', address: digits };
    }

    const bracketed = input.match(/^\[([^\]]+)\](?::(\d+))?$/);
    const hostPort = input.match(/^([^:]+):(\d+)$/);
    const host = bracketed?.[1] || hostPort?.[1] || input;
    const portText = bracketed?.[2] || hostPort?.[2];
    const port = portText ? Number(portText) : null;
    if (portText && (!Number.isInteger(port) || port < 1 || port > 65535)) return null;
    const ipv4 = /^\d+(?:\.\d+){3}$/.test(host) && host.split('.').every((part) => Number(part) <= 255);
    let ipv6 = false;
    if (host.includes(':')) {
      try { new URL('http://[' + host + ']/'); ipv6 = true; } catch (_) {}
    }
    if (forcedMist) {
      if (!ipv4 && !ipv6) return null;
      return {
        protocol: 'mist_stream',
        address: port ? (ipv6 ? '[' + host + ']:' + port : host + ':' + port) : host,
      };
    }
    const hostname = /^(?=.{1,253}$)[a-z\d_](?:[a-z\d_-]*[a-z\d_])?(?:\.[a-z\d_](?:[a-z\d_-]*[a-z\d_])?)*\.?$/i.test(host);
    if (!ipv6 && (!hostname || (bracketed && !ipv6) || (/^[\d.]+$/.test(host) && host.includes('.') && !ipv4))) return null;
    // Plain literal IP without a scheme prefix: let the backend probe RDP and
    // MistStream. Saved-host lookup still matches the RDP interpretation first.
    if (!prefix && (ipv4 || ipv6)) {
      return { protocol: 'rdp', address: host, port, detect: true };
    }
    return { protocol: 'rdp', address: host, port };
  }

  function validPort(port) {
    return Number.isInteger(port) && port > 0 && port <= 65535;
  }

  /** Ports the backend should probe for an auto-detected literal IP. */
  function detectionTargets(parsed, configuredRdpPort) {
    if (!parsed?.detect) return null;
    const rdpFallback = validPort(configuredRdpPort) ? configuredRdpPort : DEFAULT_RDP_PORT;
    return {
      host: parsed.address,
      rdpPort: parsed.port || rdpFallback,
      mistPort: parsed.port || DEFAULT_MIST_PORT,
    };
  }

  /** Turn both probe booleans into a UI action. */
  function classifyDetection(result) {
    const rdp = Boolean(result?.rdp);
    const mist = Boolean(result?.mist_stream);
    if (rdp !== mist) return { action: 'connect', protocol: rdp ? 'rdp' : 'mist_stream' };
    return { action: 'choose', both: rdp, none: !rdp };
  }

  /** Address passed to the chosen connector (MistStream direct targets need the port). */
  function addressForProtocol(parsed, protocol) {
    const host = parsed?.address || '';
    if (protocol === 'mist_stream' && parsed?.port) {
      return host.includes(':') && !host.startsWith('[') ? `[${host}]:${parsed.port}` : `${host}:${parsed.port}`;
    }
    return host;
  }

  /**
   * Generation-counted detection controller. Every run/cancel invalidates older
   * in-flight runs, so only the newest detection can call `onResolved`.
   */
  function createQuickDetector(deps = {}) {
    const invoke = deps.invoke;
    const onStart = deps.onStart;
    const onResolved = deps.onResolved;
    const onIdle = deps.onIdle;
    let generation = 0;
    let busy = false;
    let currentRequest = null;

    function safe(fn, ...args) {
      if (typeof fn !== 'function') return;
      try { fn(...args); } catch (_) {}
    }

    async function run(request) {
      const mine = ++generation;
      busy = true;
      currentRequest = request;
      safe(onStart, request, mine);
      let result;
      try {
        result = await invoke('detect_remote_protocols', {
          host: request.host,
          rdpPort: request.rdpPort,
          mistPort: request.mistPort,
        });
      } catch (_) {
        result = { rdp: false, mist_stream: false };
      }
      if (mine !== generation) return null; // stale: input changed, cancelled, or re-submitted
      busy = false;
      currentRequest = null;
      const outcome = classifyDetection(result);
      safe(onResolved, request, outcome, mine);
      return outcome;
    }

    function cancel() {
      const wasBusy = busy;
      generation += 1;
      busy = false;
      currentRequest = null;
      if (wasBusy) safe(onIdle);
      return wasBusy;
    }

    return {
      run,
      cancel,
      isBusy: () => busy,
      current: () => currentRequest,
      generation: () => generation,
    };
  }

  return {
    DEFAULT_RDP_PORT,
    DEFAULT_MIST_PORT,
    parseQuickAddress,
    detectionTargets,
    classifyDetection,
    addressForProtocol,
    createQuickDetector,
  };
});
