import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { longLink, spawnServer, type SpawnedServer } from './server';

let server: SpawnedServer;

test.beforeAll(async () => {
  server = await spawnServer();
});

test.afterAll(async () => {
  await server.stop();
});

async function uploadFile(
  request: APIRequestContext,
  baseURL: string,
  name: string,
  content: Buffer | string,
  contentType = 'text/plain',
): Promise<string> {
  const response = await request.post(`${baseURL}/`, {
    multipart: {
      file: {
        name,
        mimeType: contentType,
        buffer: Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8'),
      },
    },
  });
  expect(response.status(), `upload ${name} failed`).toBe(200);
  const url = await longLink((await response.text()).trim());
  expect(url.startsWith(`${baseURL}/`)).toBe(true);
  return url;
}

async function installNetworkFence(
  page: Page,
  allowedOrigin: string,
): Promise<{ external: string[]; requests: string[] }> {
  const external: string[] = [];
  const requests: string[] = [];
  await page.context().route('**/*', async (route) => {
    const reqUrl = route.request().url();
    requests.push(reqUrl);
    let parsed: URL;
    try {
      parsed = new URL(reqUrl);
    } catch {
      external.push(reqUrl);
      await route.abort();
      return;
    }
    if (parsed.origin !== allowedOrigin) {
      external.push(reqUrl);
      await route.abort();
      return;
    }
    await route.continue();
  });
  return { external, requests };
}

function makeSizedDiagram(targetBytes: number): string {
  const header = 'flowchart LR\n  A[Start] --> B[End]\n';
  const commentPrefix = '  %% ';
  const remaining = targetBytes - Buffer.byteLength(header, 'utf8') - Buffer.byteLength(commentPrefix, 'utf8');
  if (remaining < 0) {
    throw new Error(`targetBytes too small: ${targetBytes}`);
  }
  const source = header + commentPrefix + 'x'.repeat(remaining);
  if (Buffer.byteLength(source, 'utf8') !== targetBytes) {
    throw new Error(`size mismatch: got ${Buffer.byteLength(source, 'utf8')} expected ${targetBytes}`);
  }
  return source;
}

test('standalone .mmd renders inside opaque-origin sandbox="allow-scripts" iframe with strict CSP and no SVG in parent', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const diagram = 'flowchart LR\n  A[Client] --> B[0x0.rs]\n';
  const canonicalUrl = await uploadFile(request, origin, 'arch.mmd', diagram, 'text/plain');

  const { external } = await installNetworkFence(page, origin);
  const pageErrors: string[] = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));

  const frameResponses: Array<{ url: string; headers: Record<string, string> }> = [];
  page.on('response', (resp) => {
    if (new URL(resp.url()).pathname === '/assets/diagram-frame') {
      frameResponses.push({ url: resp.url(), headers: resp.headers() });
    }
  });

  const response = await page.goto(canonicalUrl, { waitUntil: 'load' });
  expect(response).not.toBeNull();
  expect(response!.status()).toBe(200);

  const headers = response!.headers();
  expect(headers['content-type']).toMatch(/^text\/html\b/i);
  expect(headers['etag']).toBeUndefined();
  expect(headers['x-content-type-options']).toBe('nosniff');
  expect(headers['referrer-policy']).toBe('no-referrer');
  expect(headers['x-robots-tag']).toBe('noindex');
  expect(headers['origin-agent-cluster']).toBe('?1');

  const csp = headers['content-security-policy'] ?? '';
  expect(csp.startsWith("default-src 'none'; ")).toBe(true);
  const nonceMatch = csp.match(/'nonce-([^']+)'/);
  expect(nonceMatch).not.toBeNull();
  const nonce = nonceMatch![1];
  expect(csp).toContain(`style-src 'self' 'nonce-${nonce}'`);
  expect(csp).toContain(`script-src 'self' 'nonce-${nonce}'`);
  expect(csp).toContain("connect-src 'none'");
  expect(csp).toContain("object-src 'none'");
  expect(csp).toContain("base-uri 'none'");
  expect(csp).toContain("form-action 'none'");
  expect(csp).toContain("frame-ancestors 'none'");

  const host = page.locator('[data-diagram-host]');
  await expect(host).toHaveAttribute('data-diagram-state', 'rendered', { timeout: 10_000 });

  const iframe = host.locator('iframe');
  await expect(iframe).toHaveCount(1);
  await expect(iframe).toHaveAttribute('sandbox', 'allow-scripts');

  // No SVG ever enters the parent DOM.
  await expect(page.locator('svg')).toHaveCount(0);

  // Verify dedicated frame response CSP and no ETag.
  expect(frameResponses.length).toBeGreaterThanOrEqual(1);
  const fHeaders = frameResponses[0].headers;
  expect(fHeaders['etag']).toBeUndefined();
  expect(fHeaders['origin-agent-cluster']).toBe('?1');
  const fCsp = fHeaders['content-security-policy'] ?? '';
  expect(fCsp).toContain("default-src 'none'");
  expect(fCsp).toContain("img-src 'none'");
  expect(fCsp).toContain("font-src 'none'");
  expect(fCsp).toContain("connect-src 'none'");
  expect(fCsp).toContain("object-src 'none'");
  expect(fCsp).toContain("form-action 'none'");
  expect(fCsp).toContain("base-uri 'none'");

  // Verify SVG actually rendered inside the isolated frame and origin is opaque.
  const childFrame = page.frames().find((f) => f !== page.mainFrame());
  expect(childFrame).toBeDefined();
  await expect(childFrame!.locator('svg')).toHaveCount(1);
  const isolation = await childFrame!.evaluate(() => {
    let parentBlocked = false;
    try {
      void window.parent.document.body;
    } catch (e) {
      parentBlocked = (e as Error).name === 'SecurityError';
    }
    let topNavBlocked = false;
    try {
      window.top!.location.href = 'https://external.invalid/';
    } catch {
      topNavBlocked = true;
    }
    return {
      origin: window.origin,
      parentBlocked,
      topNavBlocked,
    };
  });
  expect(isolation.origin).toBe('null');
  expect(isolation.parentBlocked).toBe(true);
  expect(isolation.topNavBlocked).toBe(true);
  expect(page.url()).toBe(canonicalUrl);

  expect(external).toEqual([]);
  expect(pageErrors).toEqual([]);
});

test('fenced mermaid block in markdown renders inside isolated iframe without polluting parent DOM', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const md = [
    '# System',
    '',
    '```mermaid',
    'flowchart LR',
    '  A[In] --> B[Out]',
    '```',
    '',
    'After diagram.',
    '',
  ].join('\n');
  const canonicalUrl = await uploadFile(request, origin, 'doc.md', md, 'text/markdown');
  const { external } = await installNetworkFence(page, origin);
  const pageErrors: string[] = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));

  await page.goto(canonicalUrl, { waitUntil: 'load' });
  await expect(page.locator('article.preview-markdown h1')).toHaveText('System');
  await expect(page.locator('article.preview-markdown')).toContainText('After diagram.');

  const host = page.locator('[data-diagram-host]');
  await expect(host).toHaveAttribute('data-diagram-state', 'rendered', { timeout: 10_000 });
  await expect(host.locator('iframe')).toHaveAttribute('sandbox', 'allow-scripts');
  await expect(page.locator('svg')).toHaveCount(0);

  expect(external).toEqual([]);
  expect(pageErrors).toEqual([]);
});

test('exact 64 KiB diagram is eligible; 64 KiB + 1 byte falls back to escaped source without iframe', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const { external } = await installNetworkFence(page, origin);

  const exact64k = makeSizedDiagram(65_536);
  const okUrl = await uploadFile(request, origin, 'exact.mmd', exact64k, 'text/plain');
  await page.goto(okUrl, { waitUntil: 'load' });
  await expect(page.locator('[data-diagram-host]')).toHaveAttribute('data-diagram-state', 'rendered', {
    timeout: 10_000,
  });
  await expect(page.locator('[data-diagram-host] iframe')).toHaveAttribute('sandbox', 'allow-scripts');
  await expect(page.locator('svg')).toHaveCount(0);

  const exactOver =
    makeSizedDiagram(65_537).slice(0, 65_537 - '<script>window.__pwned=2</script>'.length) +
    '<script>window.__pwned=2</script>';
  expect(Buffer.byteLength(exactOver, 'utf8')).toBe(65_537);

  const overUrl = await uploadFile(request, origin, 'over.mmd', exactOver, 'text/plain');
  await page.goto(overUrl, { waitUntil: 'load' });
  await expect(page.locator('[data-diagram-host]')).toHaveCount(0);
  await expect(page.locator('iframe')).toHaveCount(0);
  await expect(page.locator('pre.diagram-source')).toContainText('<script>window.__pwned=2</script>');
  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
  expect(pwned).toBeUndefined();
  expect(external).toEqual([]);
});

test('2 s timeout destroys iframe and shows escaped source fallback', async ({ page, request }) => {
  const origin = server.origin;
  const diagram = 'flowchart LR\n  A[Slow] --> B[<img src=x onerror=window.__pwned=3>]\n';
  const canonicalUrl = await uploadFile(request, origin, 'slow.mmd', diagram, 'text/plain');

  const { external } = await installNetworkFence(page, origin);
  await page.route(`${origin}/assets/vendor/mermaid/mermaid.min.js`, async (route) => {
    await new Promise((r) => setTimeout(r, 6_000));
    await route.abort().catch(() => {});
  });

  const startedAt = Date.now();
  await page.goto(canonicalUrl, { waitUntil: 'domcontentloaded' });
  const host = page.locator('[data-diagram-host]');
  await expect(host).toHaveAttribute('data-diagram-state', 'fallback', { timeout: 5_000 });
  const elapsedMs = Date.now() - startedAt;
  expect(elapsedMs).toBeGreaterThanOrEqual(1_800);
  expect(elapsedMs).toBeLessThan(3_500);
  await expect(page.locator('iframe')).toHaveCount(0);
  await expect(page.locator('pre.diagram-source')).toBeVisible();
  await expect(page.locator('pre.diagram-source')).toContainText(
    '<img src=x onerror=window.__pwned=3>',
  );
  await expect(page.locator('svg')).toHaveCount(0);
  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
  expect(pwned).toBeUndefined();
  expect(external).toEqual([]);
});

test('disabled sandbox isolation skips iframe and shows escaped source fallback', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const diagram = 'flowchart LR\n  A[NoSandbox] --> B[<script>window.__pwned=4</script>]\n';
  const canonicalUrl = await uploadFile(request, origin, 'nosandbox.mmd', diagram, 'text/plain');

  await page.addInitScript(() => {
    Object.defineProperty(HTMLIFrameElement.prototype, 'sandbox', {
      configurable: true,
      get() {
        return undefined;
      },
    });
  });

  const { external } = await installNetworkFence(page, origin);
  await page.goto(canonicalUrl, { waitUntil: 'load' });
  await expect(page.locator('iframe')).toHaveCount(0);
  await expect(page.locator('pre.diagram-source')).toBeVisible();
  await expect(page.locator('pre.diagram-source')).toContainText('<script>window.__pwned=4</script>');
  await expect(page.locator('svg')).toHaveCount(0);
  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
  expect(pwned).toBeUndefined();
  expect(external).toEqual([]);
});

test('injected init directives and YAML frontmatter fall back to escaped source', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const { external } = await installNetworkFence(page, origin);

  const payloads = [
    '%%{init:{"securityLevel":"loose","themeCSS":"body{background:red}"}}%%\nflowchart LR\n  A --> B\n',
    '---\nconfig:\n  securityLevel: loose\n---\nflowchart LR\n  A --> B\n',
  ];

  for (let i = 0; i < payloads.length; i++) {
    const url = await uploadFile(request, origin, `dir-${i}.mmd`, payloads[i], 'text/plain');
    await page.goto(url, { waitUntil: 'load' });
    await expect(page.locator('iframe'), `payload ${i}`).toHaveCount(0);
    await expect(page.locator('[data-diagram-host]'), `payload ${i}`).toHaveCount(0);
    await expect(page.locator('pre.diagram-source'), `payload ${i}`).toBeVisible();
    await expect(page.locator('pre.diagram-source'), `payload ${i}`).toContainText('securityLevel');
    await expect(page.locator('svg'), `payload ${i}`).toHaveCount(0);
  }
  expect(external).toEqual([]);
});

test('clickable links, javascript URLs, external images and fonts are neutralized with zero external requests', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const diagram = [
    'flowchart LR',
    '  A["<img src=https://external.invalid/tracker.png onerror=window.parent.__pwned=5>"] --> B["Node"]',
    '  click A "javascript:window.parent.__pwned=6"',
    '  click B href "https://external.invalid/nav"',
    '  style A font-family:RemoteFont',
    '',
  ].join('\n');
  const canonicalUrl = await uploadFile(request, origin, 'attacks.mmd', diagram, 'text/plain');

  const { external } = await installNetworkFence(page, origin);
  const pageErrors: string[] = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));

  await page.goto(canonicalUrl, { waitUntil: 'load' });
  const host = page.locator('[data-diagram-host]');
  await expect(host).toHaveAttribute('data-diagram-state', 'rendered', { timeout: 10_000 });
  await expect(page.locator('svg')).toHaveCount(0);

  const childFrame = page.frames().find((f) => f !== page.mainFrame());
  expect(childFrame).toBeDefined();
  const audit = await childFrame!.evaluate((allowedOrigin) => {
    const anchors = Array.from(document.querySelectorAll('a'));
    const badHrefs = anchors
      .map((a) => a.getAttribute('href') || a.getAttribute('xlink:href') || '')
      .filter((h) => h.length > 0);
    const badMedia = document.querySelectorAll('img, image, foreignObject, iframe, object, embed').length;
    const externalScripts = Array.from(document.querySelectorAll('script[src]'))
      .map((s) => s.getAttribute('src') || '')
      .filter((src) => !src.startsWith(`${allowedOrigin}/assets/`));
    return { badHrefs, badMedia, externalScripts };
  }, origin);
  expect(audit.badHrefs).toEqual([]);
  expect(audit.badMedia).toBe(0);
  expect(audit.externalScripts).toEqual([]);

  // External CSS url(...) style is rejected by parser and falls back cleanly to escaped source.
  const urlStyleDiagram = [
    'flowchart LR',
    '  A[One] --> B[Two]',
    '  style A fill:url(https://external.invalid/bg.png)',
    '',
  ].join('\n');
  const urlStylePage = await uploadFile(request, origin, 'url-style.mmd', urlStyleDiagram, 'text/plain');
  await page.goto(urlStylePage, { waitUntil: 'load' });
  await expect(page.locator('[data-diagram-host]')).toHaveAttribute('data-diagram-state', 'fallback', {
    timeout: 5_000,
  });
  await expect(page.locator('iframe')).toHaveCount(0);
  await expect(page.locator('pre.diagram-source')).toContainText('url(https://external.invalid/bg.png)');
  await expect(page.locator('svg')).toHaveCount(0);

  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
  expect(pwned).toBeUndefined();
  expect(external).toEqual([]);
  expect(pageErrors).toEqual([]);
});

test('forged postMessage events are ignored while loading and cannot inject SVG or flip state', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const diagram = 'flowchart LR\n  A[Safe] --> B[Diagram]\n';
  const canonicalUrl = await uploadFile(request, origin, 'forged.mmd', diagram, 'text/plain');

  const { external } = await installNetworkFence(page, origin);
  let releaseMermaid: () => void = () => {};
  const mermaidGate = new Promise<void>((resolve) => {
    releaseMermaid = resolve;
  });
  await page.route(`${origin}/assets/vendor/mermaid/mermaid.min.js`, async (route) => {
    await mermaidGate;
    await route.continue();
  });

  await page.goto(canonicalUrl, { waitUntil: 'domcontentloaded' });
  const host = page.locator('[data-diagram-host]');
  await expect(host).toHaveAttribute('data-diagram-state', 'loading', { timeout: 5_000 });

  await page.evaluate(() => {
    window.postMessage(
      {
        type: 'diagram-status',
        status: 'error',
        html: '<svg onload="window.__pwned=9"></svg>',
      },
      '*',
    );
    window.postMessage(
      {
        type: 'diagram-status',
        status: 'ok',
        height: 999999,
        svg: '<svg onload="window.__pwned=10"></svg>',
      },
      '*',
    );
  });

  // Give event loop a tick to process any active listener while still loading.
  await page.waitForTimeout(150);

  await expect(host).toHaveAttribute('data-diagram-state', 'loading');
  await expect(host.locator('iframe')).toHaveCount(1);
  await expect(page.locator('svg')).toHaveCount(0);
  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
  expect(pwned).toBeUndefined();

  // Release the real script and verify the legitimate frame still completes rendering.
  releaseMermaid();
  await expect(host).toHaveAttribute('data-diagram-state', 'rendered', { timeout: 10_000 });
  await expect(host.locator('iframe')).toHaveCount(1);
  await expect(page.locator('svg')).toHaveCount(0);
  expect(external).toEqual([]);
});

test('synchronous 5 s CPU spin inside diagram frame is interrupted by 2 s parent timer', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const diagram = 'flowchart LR\n  A[Spin] --> B[<script>window.__pwned=11</script>]\n';
  const canonicalUrl = await uploadFile(request, origin, 'spin.mmd', diagram, 'text/plain');

  const { external } = await installNetworkFence(page, origin);
  await page.route(`${origin}/assets/diagram-frame.js`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'text/javascript; charset=utf-8',
      body: `
        window.parent.postMessage({ type: 'diagram-ready', isolated: window.originAgentCluster === true }, '*');
        window.addEventListener('message', function () {
          const end = Date.now() + 5000;
          while (Date.now() < end) {}
          window.parent.postMessage({ type: 'diagram-status', status: 'ok', height: 200 }, '*');
        });
      `,
    });
  });

  const startedAt = Date.now();
  await page.goto(canonicalUrl, { waitUntil: 'domcontentloaded' });
  const host = page.locator('[data-diagram-host]');
  await expect(host).toHaveAttribute('data-diagram-state', 'fallback', { timeout: 5_000 });
  const elapsedMs = Date.now() - startedAt;
  expect(elapsedMs).toBeGreaterThanOrEqual(1_800);
  expect(elapsedMs).toBeLessThan(3_500);
  await expect(page.locator('iframe')).toHaveCount(0);
  await expect(page.locator('pre.diagram-source')).toBeVisible();
  await expect(page.locator('pre.diagram-source')).toContainText('<script>window.__pwned=11</script>');
  await expect(page.locator('svg')).toHaveCount(0);
  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
  expect(pwned).toBeUndefined();
  expect(external).toEqual([]);
});

test('missing agent-cluster isolation falls back immediately to escaped source without mounting iframe', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const diagram = 'flowchart LR\n  A[NoOAC] --> B[<script>window.__pwned=12</script>]\n';
  const canonicalUrl = await uploadFile(request, origin, 'nooac.mmd', diagram, 'text/plain');

  await page.addInitScript(() => {
    Object.defineProperty(window, 'originAgentCluster', {
      configurable: true,
      get() {
        return false;
      },
    });
  });

  const { external } = await installNetworkFence(page, origin);
  await page.goto(canonicalUrl, { waitUntil: 'load' });
  await expect(page.locator('[data-diagram-host]')).toHaveAttribute('data-diagram-state', 'fallback');
  await expect(page.locator('iframe')).toHaveCount(0);
  await expect(page.locator('pre.diagram-source')).toBeVisible();
  await expect(page.locator('pre.diagram-source')).toContainText('<script>window.__pwned=12</script>');
  await expect(page.locator('svg')).toHaveCount(0);
  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
  expect(pwned).toBeUndefined();
  expect(external).toEqual([]);
});

test('frame reporting isolated: false falls back immediately to escaped source', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const diagram = 'flowchart LR\n  A[FrameNoOAC] --> B[End]\n';
  const canonicalUrl = await uploadFile(request, origin, 'frame-nooac.mmd', diagram, 'text/plain');

  const { external } = await installNetworkFence(page, origin);
  await page.route(`${origin}/assets/diagram-frame.js`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'text/javascript; charset=utf-8',
      body: "window.parent.postMessage({ type: 'diagram-ready', isolated: false }, '*');",
    });
  });

  await page.goto(canonicalUrl, { waitUntil: 'load' });
  await expect(page.locator('[data-diagram-host]')).toHaveAttribute('data-diagram-state', 'fallback', {
    timeout: 5_000,
  });
  await expect(page.locator('iframe')).toHaveCount(0);
  await expect(page.locator('pre.diagram-source')).toBeVisible();
  await expect(page.locator('svg')).toHaveCount(0);
  expect(external).toEqual([]);
});

test('diagram-frame sanitizer strips CDATA CSS url(), root SVG url(), and namespaced href', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const diagram = 'flowchart LR\n  A[Sanitize] --> B[Done]\n';
  const canonicalUrl = await uploadFile(request, origin, 'sanitize.mmd', diagram, 'text/plain');

  const { external } = await installNetworkFence(page, origin);
  await page.route(`${origin}/assets/vendor/mermaid/mermaid.min.js`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'text/javascript; charset=utf-8',
      body: `
        globalThis.mermaid = {
          initialize() {},
          async render() {
            return {
              svg: '<svg xmlns="http://www.w3.org/2000/svg" xmlns:svg="http://www.w3.org/2000/svg" fill="url(https://external.invalid/root.png)">' +
                   '<style><![CDATA[@import url(https://external.invalid/c.css); .a { fill: url(https://external.invalid/bg.png); }]]></style>' +
                   '<rect width="10" height="10" svg:href="https://external.invalid/ns" />' +
                   '</svg>',
            };
          },
        };
      `,
    });
  });

  await page.goto(canonicalUrl, { waitUntil: 'load' });
  await expect(page.locator('[data-diagram-host]')).toHaveAttribute('data-diagram-state', 'rendered', {
    timeout: 5_000,
  });
  const childFrame = page.frames().find((f) => f !== page.mainFrame());
  expect(childFrame).toBeDefined();
  const audit = await childFrame!.evaluate(() => {
    const svg = document.querySelector('svg')!;
    const style = svg.querySelector('style')!;
    const rect = svg.querySelector('rect')!;
    return {
      rootFill: svg.getAttribute('fill') || '',
      styleText: style.textContent || '',
      rectNsHref: rect.getAttribute('svg:href') || '',
    };
  });
  expect(audit.rootFill).not.toContain('external.invalid');
  expect(audit.styleText).not.toContain('external.invalid');
  expect(audit.styleText.toLowerCase()).not.toContain('@import');
  expect(audit.rectNsHref).toBe('');
  expect(external).toEqual([]);
});

test('diagram-frame rejects diagram-render messages with unexpected extra keys', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const diagram = 'flowchart LR\n  A[ExtraKey] --> B[End]\n';
  const canonicalUrl = await uploadFile(request, origin, 'extrakey.mmd', diagram, 'text/plain');

  const { external } = await installNetworkFence(page, origin);
  await page.route(`${origin}/assets/diagram.js`, async (route) => {
    const resp = await route.fetch();
    const body = (await resp.text()).replace(
      "{ type: 'diagram-render', source: source }",
      "{ type: 'diagram-render', source: source, extra: 1 }",
    );
    await route.fulfill({ response: resp, body });
  });

  await page.goto(canonicalUrl, { waitUntil: 'domcontentloaded' });
  await expect(page.locator('[data-diagram-host]')).toHaveAttribute('data-diagram-state', 'fallback', {
    timeout: 5_000,
  });
  await expect(page.locator('iframe')).toHaveCount(0);
  await expect(page.locator('pre.diagram-source')).toBeVisible();
  expect(external).toEqual([]);
});
