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
  contentType = 'application/octet-stream',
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

test('plain text preview isolates filename and body with strict CSP and no external requests', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const evilName = '<img src=x onerror=window.__pwned=1>.txt';
  const evilBody =
    'plain line\n<script>window.__pwned=2</script>\n<img src="https://external.invalid/t.png" onerror="window.__pwned=3">';
  const canonicalUrl = await uploadFile(request, origin, evilName, evilBody, 'text/plain');
  const path = new URL(canonicalUrl).pathname;

  const { external } = await installNetworkFence(page, origin);
  const pageErrors: string[] = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));

  const response = await page.goto(canonicalUrl, { waitUntil: 'networkidle' });
  expect(response).not.toBeNull();
  expect(response!.status()).toBe(200);

  const headers = response!.headers();
  expect(headers['content-type']).toMatch(/^text\/html\b/i);
  expect(headers['etag']).toBeUndefined();
  expect(headers['x-content-type-options']).toBe('nosniff');
  expect(headers['referrer-policy']).toBe('no-referrer');
  expect(headers['x-robots-tag']).toBe('noindex');

  const csp = headers['content-security-policy'] ?? '';
  expect(csp.startsWith("default-src 'none'; ")).toBe(true);
  const nonceMatch = csp.match(/'nonce-([^']+)'/);
  expect(nonceMatch).not.toBeNull();
  const nonce = nonceMatch![1];
  expect(csp).toContain(`style-src 'self' 'nonce-${nonce}'`);
  expect(csp).toContain(`script-src 'self' 'nonce-${nonce}'`);
  expect(csp).toContain("object-src 'none'");
  expect(csp).toContain("base-uri 'none'");
  expect(csp).toContain("form-action 'none'");
  expect(csp).toContain("connect-src 'none'");
  expect(csp).toContain("frame-ancestors 'none'");

  // Verify name and body are rendered strictly as text and cannot escape the template.
  await expect(page.locator('h1.preview-name')).toHaveText(evilName);
  await expect(page.locator('pre.preview-text')).toHaveText(evilBody);
  await expect(page.locator(`a.preview-download[href="/download${path}"]`)).toBeVisible();
  await expect(page.locator('main script, main img, main iframe, main object, main embed')).toHaveCount(0);
  await expect(page.locator('header img, header script')).toHaveCount(0);

  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
  expect(pwned).toBeUndefined();
  expect(external).toEqual([]);
  expect(pageErrors).toEqual([]);
});

test('markdown preview renders tables and strips raw HTML, remote images, embeds, and dangerous URLs', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const md = [
    '# Report',
    '',
    '| Key | Value |',
    '| --- | ----- |',
    '| ok  | yes   |',
    '',
    '<script>window.__pwned=10</script>',
    '',
    'Inline <iframe src="https://external.invalid/frame"></iframe>',
    '<object data="https://external.invalid/obj"></object>',
    '<embed src="https://external.invalid/emb">',
    '<form action="https://external.invalid/submit"><input name="x"></form>',
    '<style>body{background:red}</style>',
    '',
    '![tracker alt](https://external.invalid/tracker.png)',
    '',
    '[bad-js](javascript:window.__pwned=11)',
    '[bad-vbs](vbscript:msgbox(1))',
    '[bad-data](data:text/html,<script>window.__pwned=12</script>)',
    '[safe-link](https://example.com/docs)',
    '',
  ].join('\n');
  const canonicalUrl = await uploadFile(request, origin, 'report.md', md, 'text/markdown');

  const { external } = await installNetworkFence(page, origin);
  const pageErrors: string[] = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));

  const response = await page.goto(canonicalUrl, { waitUntil: 'networkidle' });
  expect(response).not.toBeNull();
  expect(response!.status()).toBe(200);
  expect(response!.headers()['content-type']).toMatch(/^text\/html\b/i);
  expect(response!.headers()['etag']).toBeUndefined();

  await expect(page.locator('article.preview-markdown h1')).toHaveText('Report');
  await expect(page.locator('article.preview-markdown table th')).toHaveText(['Key', 'Value']);
  await expect(page.locator('article.preview-markdown table td')).toHaveText(['ok', 'yes']);
  await expect(page.locator('article.preview-markdown')).toContainText('tracker alt');

  await expect(
    page.locator(
      'main script, main style, main iframe, main object, main embed, main form, main input, main img',
    ),
  ).toHaveCount(0);

  const hrefs = await page
    .locator('article.preview-markdown a[href]')
    .evaluateAll((els) => els.map((el) => el.getAttribute('href') ?? ''));
  for (const href of hrefs) {
    expect(href).not.toMatch(/^(javascript|vbscript|data):/i);
  }
  await expect(
    page.locator('article.preview-markdown a[href="https://example.com/docs"]'),
  ).toHaveAttribute('rel', /nofollow/);

  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
  expect(pwned).toBeUndefined();
  expect(external).toEqual([]);
  expect(pageErrors).toEqual([]);
});

test('pdf, html, svg, svgz, xml, and script-like uploads remain sandboxed attachments', async ({
  request,
}) => {
  const origin = server.origin;
  const fixtures: Array<{ name: string; bytes: Buffer; mime: string }> = [
    { name: 'doc.pdf', bytes: Buffer.from('%PDF-1.7\n1 0 obj<<>>endobj\n'), mime: 'application/pdf' },
    { name: 'page.html', bytes: Buffer.from('<html><script>alert(1)</script></html>'), mime: 'text/html' },
    { name: 'disguised.txt', bytes: Buffer.from('<html><script>alert(1)</script></html>'), mime: 'text/plain' },
    { name: 'icon.svg', bytes: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'), mime: 'image/svg+xml' },
    { name: 'disguised.md', bytes: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'), mime: 'text/markdown' },
    { name: 'icon.svgz', bytes: Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]), mime: 'image/svg+xml' },
    { name: 'data.xml', bytes: Buffer.from('<?xml version="1.0"?><root/>'), mime: 'application/xml' },
    { name: 'app.js', bytes: Buffer.from('console.log("hi");\n'), mime: 'application/javascript' },
    { name: 'site.css', bytes: Buffer.from('body { color: red; }\n'), mime: 'text/css' },
    { name: 'feed.rss', bytes: Buffer.from('<?xml version="1.0"?><rss/>'), mime: 'application/rss+xml' },
  ];

  for (const fixture of fixtures) {
    const canonicalUrl = await uploadFile(request, origin, fixture.name, fixture.bytes, fixture.mime);
    const path = new URL(canonicalUrl).pathname;
    for (const target of [canonicalUrl, `${origin}/download${path}`]) {
      const resp = await request.get(target);
      expect(resp.status(), `${fixture.name} @ ${target}`).toBe(200);
      const headers = resp.headers();
      expect(headers['content-type'], `${fixture.name} @ ${target}`).toBe('application/octet-stream');
      expect(headers['content-disposition'], `${fixture.name} @ ${target}`).toMatch(/^attachment;/i);
      expect(headers['content-security-policy'], `${fixture.name} @ ${target}`).toBe(
        "sandbox; default-src 'none'",
      );
      expect(headers['x-content-type-options'], `${fixture.name} @ ${target}`).toBe('nosniff');
    }
  }
});
