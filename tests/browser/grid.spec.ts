import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { longLink, spawnServer, type SpawnedServer } from './server';

let server: SpawnedServer;

test.beforeAll(async () => {
  server = await spawnServer();
});

test.afterAll(async () => {
  await server.stop();
});

async function uploadCsv(
  request: APIRequestContext,
  baseURL: string,
  name: string,
  content: string,
): Promise<string> {
  const response = await request.post(`${baseURL}/`, {
    multipart: {
      file: {
        name,
        mimeType: 'text/csv',
        buffer: Buffer.from(content, 'utf8'),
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

test('csv virtual grid renders literal text, bounds DOM size, supports keyboard jump, and blocks external requests', async ({
  page,
  request,
}) => {
  const origin = server.origin;
  const xssCell = '<script>window.__pwned=42</script>';
  const imgCell = '<img src=x onerror="window.__pwned=43">';
  const lines: string[] = [];
  // 260 rows x 65 columns (> 1 row tile and > 1 col tile)
  for (let r = 0; r < 260; r += 1) {
    const cols: string[] = [];
    for (let c = 0; c < 65; c += 1) {
      if (r === 0 && c === 0) {
        cols.push(`"${xssCell}"`);
      } else if (r === 0 && c === 1) {
        cols.push(`"${imgCell.replace(/"/g, '""')}"`);
      } else {
        cols.push(`R${r}C${c}`);
      }
    }
    lines.push(cols.join(','));
  }
  const canonicalUrl = await uploadCsv(request, origin, 'grid.csv', `${lines.join('\n')}\n`);
  const path = new URL(canonicalUrl).pathname;

  const { external, requests } = await installNetworkFence(page, origin);
  const pageErrors: string[] = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));

  const response = await page.goto(canonicalUrl, { waitUntil: 'networkidle' });
  expect(response).not.toBeNull();
  expect(response!.status()).toBe(200);

  const headers = response!.headers();
  expect(headers['content-type']).toMatch(/^text\/html\b/i);
  expect(headers['etag']).toBeUndefined();
  const csp = headers['content-security-policy'] ?? '';
  expect(csp).toContain("connect-src 'self'");
  expect(csp).toContain("object-src 'none'");
  expect(csp).toContain("base-uri 'none'");
  expect(csp).toContain("frame-ancestors 'none'");

  // Wait for first tile to load and verify literal text rendering (never executed as HTML).
  await expect(page.locator('#grid-body tr').first().locator('td').nth(0)).toHaveText(xssCell);
  await expect(page.locator('#grid-body tr').first().locator('td').nth(1)).toHaveText(imgCell);
  await expect(page.locator('#grid-body script, #grid-body img')).toHaveCount(0);
  await expect(page.locator(`a.preview-download[href="/download${path}"]`)).toBeVisible();

  // Verify bounded DOM size: only the viewport window (<= 40 rows x <= 16 cols = 640 cells) is rendered.
  const rowDomCount = await page.locator('#grid-body tr').count();
  const cellDomCount = await page.locator('#grid-body td').count();
  expect(rowDomCount).toBeLessThanOrEqual(40);
  expect(cellDomCount).toBeLessThanOrEqual(40 * 16);

  // Verify unaligned paging across tile boundaries does not skip rows or columns.
  // At row 180, col 48 the tile (rb=0, cb=0) clamps at row 200 and col 50.
  await page.locator('#grid-jump-row').fill('180');
  await page.locator('#grid-jump-col').fill('48');
  await page.locator('#grid-jump-col').press('Enter');
  await expect(page.locator('#grid-body tr').first().locator('td').first()).toHaveText('R180C48');
  await expect(page.locator('#grid-head th[scope="col"]')).toHaveText(['r \\ c', '48', '49']);
  await expect(page.locator('#grid-next-cols')).toBeEnabled();
  await expect(page.locator('#grid-next-rows')).toBeEnabled();

  // Clicking Next cols must land exactly on col 50 (no skipped columns) and disable Next after col 64.
  await page.locator('#grid-next-cols').click();
  await expect(page.locator('#grid-body tr').first().locator('td').first()).toHaveText('R180C50');
  await expect(page.locator('#grid-head th[scope="col"]').nth(1)).toHaveText('50');
  await expect(page.locator('#grid-head th[scope="col"]').last()).toHaveText('64');
  await expect(page.locator('#grid-next-cols')).toBeDisabled();

  // Clicking Next rows from unaligned row 180 must land exactly on row 200 (not row 220).
  await page.locator('#grid-next-rows').click();
  await expect(page.locator('#grid-body tr').first().locator('td').first()).toHaveText('R200C50');

  // Verify keyboard jump to row 245, col 55 fetches the far tile and updates the grid.
  await page.locator('#grid-jump-row').fill('245');
  await page.locator('#grid-jump-col').fill('55');
  await page.locator('#grid-jump-col').press('Enter');
  await expect(page.locator('#grid-body tr').first().locator('td').first()).toHaveText('R245C55');

  // Inspecting the cell via keyboard Enter loads /csv/...?r=245&c=55 literally.
  await page.locator('#grid-body tr').first().locator('td').first().focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#grid-cell-detail-value')).toHaveText('R245C55');

  // Verify same-origin /csv/ data requests were used and zero external requests occurred.
  expect(requests.some((u) => u.includes(`/csv${path}?rb=0&cb=0`))).toBe(true);
  expect(requests.some((u) => u.includes(`/csv${path}?rb=1&cb=1`))).toBe(true);
  expect(requests.some((u) => u.includes(`/csv${path}?r=245&c=55`))).toBe(true);
  expect(external).toEqual([]);
  expect(pageErrors).toEqual([]);

  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
  expect(pwned).toBeUndefined();
});
