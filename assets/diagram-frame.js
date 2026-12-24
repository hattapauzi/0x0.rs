(function () {
  'use strict';

  var MAX_DIAGRAM_BYTES = 65536;
  var BLOCKED_TAGS = new Set([
    'script',
    'foreignobject',
    'image',
    'img',
    'iframe',
    'object',
    'embed',
    'link',
    'meta',
    'base',
    'form',
    'input',
    'button',
    'textarea',
    'select',
    'audio',
    'video',
  ]);
  var BLOCKED_ATTRS = new Set([
    'href',
    'xlink:href',
    'src',
    'srcset',
    'action',
    'formaction',
    'poster',
    'data',
    'background',
  ]);
  var handled = false;

  function post(msg) {
    if (window.parent && window.parent !== window) {
      window.parent.postMessage(msg, '*');
    }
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
    return new TextEncoder().encode(text).length;
  }

  function stripUnsafeCss(text) {
    if (!text) {
      return '';
    }
    // Remove @import rules and any url(...) that is not a local fragment (#...).
    return text
      .replace(/@import[^;]*;?/gi, '')
      .replace(/url\(\s*(['"]?)(?!#)[^)]*\1\s*\)/gi, 'none');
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

  function sanitizeElementAttrs(el) {
    var attrs = Array.prototype.slice.call(el.attributes || []);
    for (var j = 0; j < attrs.length; j += 1) {
      var attr = attrs[j];
      var name = attr.name.toLowerCase();
      var localName = (attr.localName || name).toLowerCase();
      var value = attr.value || '';
      if (
        name.indexOf('on') === 0 ||
        localName.indexOf('on') === 0 ||
        BLOCKED_ATTRS.has(name) ||
        BLOCKED_ATTRS.has(localName)
      ) {
        el.removeAttribute(attr.name);
        continue;
      }
      if (name === 'style' || localName === 'style') {
        el.setAttribute(attr.name, stripUnsafeCss(value));
        continue;
      }
      if (/url\(\s*['"]?(?!#)/i.test(value)) {
        el.setAttribute(attr.name, stripUnsafeCss(value));
      }
    }
  }

  function sanitizeSvgTree(node) {
    var children = Array.prototype.slice.call(node.childNodes);
    for (var i = 0; i < children.length; i += 1) {
      var child = children[i];
      if (child.nodeType !== 1) {
        if (
          (child.nodeType === 3 || child.nodeType === 4) &&
          node.localName &&
          node.localName.toLowerCase() === 'style'
        ) {
          child.nodeValue = stripUnsafeCss(child.nodeValue || '');
        }
        continue;
      }
      var tag = (child.localName || child.tagName || '').toLowerCase();
      if (BLOCKED_TAGS.has(tag)) {
        child.parentNode.removeChild(child);
        continue;
      }
      if (tag === 'a') {
        // Strip links by unwrapping children into the parent node.
        sanitizeSvgTree(child);
        while (child.firstChild) {
          child.parentNode.insertBefore(child.firstChild, child);
        }
        child.parentNode.removeChild(child);
        continue;
      }
      sanitizeElementAttrs(child);
      sanitizeSvgTree(child);
    }
  }

  function sanitizeAndRender(svgString) {
    var parser = new DOMParser();
    var doc = parser.parseFromString(svgString, 'image/svg+xml');
    if (doc.querySelector('parsererror')) {
      throw new Error('SVG parse error');
    }
    var svg = doc.documentElement;
    if (!svg || (svg.localName || svg.tagName || '').toLowerCase() !== 'svg') {
      throw new Error('Root is not SVG');
    }
    // Sanitize root attributes as well.
    sanitizeElementAttrs(svg);
    sanitizeSvgTree(svg);

    var container = document.getElementById('diagram-root');
    if (!container) {
      throw new Error('Missing diagram container');
    }
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
    container.appendChild(document.importNode(svg, true));
    var rect = container.getBoundingClientRect();
    return Math.ceil(rect.height || 0);
  }

  async function renderDiagram(source) {
    if (
      typeof source !== 'string' ||
      !source.trim() ||
      utf8Length(source) > MAX_DIAGRAM_BYTES ||
      hasDirective(source)
    ) {
      post({ type: 'diagram-status', status: 'error' });
      return;
    }

    var mermaid = globalThis.mermaid;
    if (!mermaid || typeof mermaid.initialize !== 'function' || typeof mermaid.render !== 'function') {
      post({ type: 'diagram-status', status: 'error' });
      return;
    }

    try {
      mermaid.initialize({
        startOnLoad: false,
        securityLevel: 'stricter',
        htmlLabels: false,
        imageLabels: false,
        linkSchemes: [],
        suppressErrorRendering: true,
        maxTextSize: MAX_DIAGRAM_BYTES,
        maxEdges: 500,
        flowchart: {
          htmlLabels: false,
        },
      });
      var result = await mermaid.render('d0', source);
      if (!result || typeof result.svg !== 'string') {
        post({ type: 'diagram-status', status: 'error' });
        return;
      }
      var height = sanitizeAndRender(result.svg);
      post({ type: 'diagram-status', status: 'ok', height: height });
    } catch (_err) {
      post({ type: 'diagram-status', status: 'error' });
    }
  }

  var isolated = window.originAgentCluster === true;

  window.addEventListener('message', function (event) {
    if (handled || !isolated || event.source !== window.parent) {
      return;
    }
    var data = event.data;
    if (
      typeof data !== 'object' ||
      data === null ||
      Array.isArray(data) ||
      !hasOnlyKeys(data, ['type', 'source']) ||
      data.type !== 'diagram-render' ||
      typeof data.source !== 'string'
    ) {
      return;
    }
    handled = true;
    void renderDiagram(data.source);
  });

  post({ type: 'diagram-ready', isolated: isolated });
})();
