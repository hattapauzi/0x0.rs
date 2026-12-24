(function () {
  'use strict';

  var MAX_DIAGRAM_BYTES = 65536;
  var DEADLINE_MS = 2000;
  var MIN_HEIGHT = 120;
  var MAX_HEIGHT = 4096;
  var FRAME_PATH = '/assets/diagram-frame';

  function hasStrictSandboxSupport() {
    var probe = document.createElement('iframe');
    if (!('sandbox' in probe) || !probe.sandbox || typeof probe.sandbox.add !== 'function') {
      return false;
    }
    return true;
  }

  function hasDirective(source) {
    var trimmed = source.replace(/^\uFEFF/, '').trimStart();
    var firstLineEnd = trimmed.indexOf('\n');
    var firstLine = (firstLineEnd === -1 ? trimmed : trimmed.slice(0, firstLineEnd)).trimEnd();
    if (firstLine === '---') {
      return true;
    }
    return /%%[ \t]*\{/.test(source);
  }

  function utf8Length(text) {
    if (typeof TextEncoder === 'function') {
      return new TextEncoder().encode(text).length;
    }
    // Conservative fallback if TextEncoder is unavailable.
    return text.length * 4;
  }

  function isPlainObject(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
  }

  function hasOnlyKeys(obj, allowed) {
    var keys = Object.keys(obj);
    if (keys.length !== allowed.length) {
      return false;
    }
    for (var i = 0; i < keys.length; i += 1) {
      if (allowed.indexOf(keys[i]) === -1) {
        return false;
      }
    }
    return true;
  }

  function mountDiagram(host) {
    var sourceEl = host.querySelector('[data-diagram-source]');
    if (!sourceEl) {
      return;
    }
    var source = sourceEl.textContent || '';
    if (!source.trim() || utf8Length(source) > MAX_DIAGRAM_BYTES || hasDirective(source)) {
      host.setAttribute('data-diagram-state', 'fallback');
      return;
    }
    if (!hasStrictSandboxSupport() || window.originAgentCluster !== true) {
      host.setAttribute('data-diagram-state', 'fallback');
      return;
    }

    var iframe = document.createElement('iframe');
    iframe.className = 'diagram-frame';
    iframe.title = 'Diagram preview';
    iframe.setAttribute('sandbox', 'allow-scripts');
    iframe.setAttribute('referrerpolicy', 'no-referrer');
    iframe.setAttribute('loading', 'eager');
    iframe.setAttribute('height', String(MIN_HEIGHT));
    iframe.hidden = true;

    // Defense-in-depth: refuse to mount unless the browser preserves exact allow-scripts isolation.
    if (
      iframe.getAttribute('sandbox') !== 'allow-scripts' ||
      !iframe.sandbox ||
      typeof iframe.sandbox.contains !== 'function' ||
      !iframe.sandbox.contains('allow-scripts') ||
      iframe.sandbox.contains('allow-same-origin') ||
      iframe.sandbox.contains('allow-top-navigation') ||
      iframe.sandbox.contains('allow-popups') ||
      iframe.sandbox.contains('allow-forms') ||
      iframe.sandbox.contains('allow-downloads')
    ) {
      host.setAttribute('data-diagram-state', 'fallback');
      return;
    }

    var finished = false;
    var sentSource = false;

    function cleanup() {
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
      window.removeEventListener('message', onMessage);
    }

    function fallback() {
      if (finished) {
        return;
      }
      finished = true;
      cleanup();
      if (iframe.parentNode) {
        iframe.parentNode.removeChild(iframe);
      }
      host.setAttribute('data-diagram-state', 'fallback');
    }

    function succeed(height) {
      if (finished) {
        return;
      }
      finished = true;
      cleanup();
      var clamped = Math.max(MIN_HEIGHT, Math.min(MAX_HEIGHT, Math.ceil(height)));
      iframe.setAttribute('height', String(clamped));
      iframe.hidden = false;
      host.setAttribute('data-diagram-state', 'rendered');
    }

    function onMessage(event) {
      if (
        finished ||
        !iframe.contentWindow ||
        event.source !== iframe.contentWindow ||
        event.origin !== 'null'
      ) {
        return;
      }
      var data = event.data;
      if (!isPlainObject(data)) {
        fallback();
        return;
      }
      if (data.type === 'diagram-ready') {
        if (!hasOnlyKeys(data, ['type', 'isolated']) || data.isolated !== true || sentSource) {
          fallback();
          return;
        }
        sentSource = true;
        try {
          iframe.contentWindow.postMessage({ type: 'diagram-render', source: source }, '*');
        } catch (_err) {
          fallback();
        }
        return;
      }
      if (data.type === 'diagram-status') {
        if (data.status === 'error' && hasOnlyKeys(data, ['type', 'status'])) {
          fallback();
          return;
        }
        if (
          data.status === 'ok' &&
          hasOnlyKeys(data, ['type', 'status', 'height']) &&
          typeof data.height === 'number' &&
          Number.isFinite(data.height) &&
          data.height >= 0 &&
          data.height <= 100000
        ) {
          succeed(data.height);
          return;
        }
        fallback();
        return;
      }
      fallback();
    }

    var timer = window.setTimeout(fallback, DEADLINE_MS);
    window.addEventListener('message', onMessage);
    host.setAttribute('data-diagram-state', 'loading');
    iframe.src = FRAME_PATH;
    host.appendChild(iframe);
  }

  var hosts = document.querySelectorAll('[data-diagram-host]');
  for (var i = 0; i < hosts.length; i += 1) {
    mountDiagram(hosts[i]);
  }
})();
