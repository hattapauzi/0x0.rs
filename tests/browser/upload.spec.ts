import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { expect, test, type Browser, type BrowserContext, type Page } from '@playwright/test';

interface SpawnedServer {
  origin: string;
  adminOrigin: string;
  stop: () => Promise<void>;
}

function findBinary(): string {
  const candidates = [
    process.env.ZERO_HOST_BIN,
    process.env.CARGO_TARGET_DIR
      ? path.join(process.env.CARGO_TARGET_DIR, 'debug', '0x0')
      : undefined,
    path.resolve(__dirname, '../../target/debug/0x0'),
    path.resolve(__dirname, '../../target/release/0x0'),
  ].filter((v): v is string => Boolean(v));

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `Could not find 0x0 binary. Checked: ${candidates.join(', ')}. Set ZERO_HOST_BIN or build with cargo build --bin 0x0.`,
  );
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        server.close();
        reject(new Error('Failed to obtain ephemeral port'));
        return;
      }
      const { port } = addr;
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
    server.on('error', reject);
  });
}

async function waitForReady(url: string, child: ChildProcess): Promise<void> {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`0x0 serve exited early with code ${child.exitCode}`);
    }
    try {
      const res = await fetch(url);
      if (res.status === 200) {
        return;
      }
    } catch {
      // Retry until ready.
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function spawnServer(extraEnv: Record<string, string> = {}): Promise<SpawnedServer> {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error('DATABASE_URL must be set to run browser tests');
  }

  const bin = findBinary();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), '0x0-browser-'));
  const dataDir = path.join(tmpDir, 'data');
  const scratchDir = path.join(tmpDir, 'scratch');
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(scratchDir, { recursive: true, mode: 0o700 });

  const publicPort = await freePort();
  const adminPort = await freePort();
  const origin = `http://127.0.0.1:${publicPort}`;
  const adminOrigin = `http://127.0.0.1:${adminPort}`;

  const env: NodeJS.ProcessEnv = {
    DATABASE_URL: databaseUrl,
    ...extraEnv,
  };

  const migrate = spawnSync(
    bin,
    [
      'migrate',
      '--storage-backend',
      'local',
      '--storage-root',
      dataDir,
      '--storage-scratch',
      scratchDir,
    ],
    { env, stdio: 'pipe' },
  );
  if (migrate.status !== 0) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    throw new Error(`0x0 migrate failed with status ${migrate.status}`);
  }

  const child = spawn(
    bin,
    [
      'serve',
      '--public-bind',
      `127.0.0.1:${publicPort}`,
      '--admin-bind',
      `127.0.0.1:${adminPort}`,
      '--public-origin',
      origin,
      '--storage-backend',
      'local',
      '--storage-root',
      dataDir,
      '--storage-scratch',
      scratchDir,
    ],
    { env, stdio: 'ignore' },
  );

  try {
    await waitForReady(`${adminOrigin}/readyz`, child);
  } catch (err) {
    child.kill('SIGTERM');
    fs.rmSync(tmpDir, { recursive: true, force: true });
    throw err;
  }

  return {
    origin,
    adminOrigin,
    stop: async () => {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        await new Promise<void>((resolve) => {
          const timer = setTimeout(() => {
            child.kill('SIGKILL');
            resolve();
          }, 5_000);
          child.once('exit', () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

function trackPrivacyAndOrigin(page: Page, allowedOrigin: string) {
  const externalRequests: string[] = [];
  page.on('request', (req) => {
    const url = req.url();
    if (url.startsWith('http://') || url.startsWith('https://')) {
      if (!url.startsWith(allowedOrigin)) {
        externalRequests.push(url);
      }
    }
  });
  return externalRequests;
}

async function assertNoClientState(
  context: BrowserContext,
  page: Page,
  expectedHistoryLen: number,
  expectedOrigin: string,
) {
  const cookies = await context.cookies();
  expect(cookies).toEqual([]);
  const storage = await page.evaluate(() => ({
    localLen: window.localStorage.length,
    sessionLen: window.sessionStorage.length,
    historyLen: window.history.length,
    historyState: window.history.state,
    href: window.location.href,
  }));
  expect(storage.localLen).toBe(0);
  expect(storage.sessionLen).toBe(0);
  expect(storage.historyLen).toBe(expectedHistoryLen);
  expect(storage.historyState).toBeNull();
  expect(storage.href).toBe(`${expectedOrigin}/`);
}

async function createCleanContext(
  browser: Browser,
  options: { colorScheme?: 'light' | 'dark'; javaScriptEnabled?: boolean } = {},
) {
  return browser.newContext({
    colorScheme: options.colorScheme ?? 'light',
    javaScriptEnabled: options.javaScriptEnabled ?? true,
    serviceWorkers: 'block',
  });
}

test('keyboard-only upload, finite expiry, copy on click only, and privacy in light and dark modes', async ({
  browser,
}) => {
  const server = await spawnServer({
    PUBLIC_RETENTION: 'fixed',
    PUBLIC_FIXED_DAYS: '7',
  });
  try {
    const bgByScheme: Record<string, string> = {};
    for (const colorScheme of ['light', 'dark'] as const) {
      const context = await createCleanContext(browser, { colorScheme });
      const page = await context.newPage();
      const external = trackPrivacyAndOrigin(page, server.origin);

      // Instrument clipboard writes so we can prove copying ONLY happens on explicit click.
      await page.addInitScript(() => {
        (window as unknown as Record<string, unknown>).__copiedValues = [];
        Object.defineProperty(navigator, 'clipboard', {
          configurable: true,
          value: {
            writeText: async (text: string) => {
              ((window as unknown as Record<string, unknown>).__copiedValues as string[]).push(
                text,
              );
            },
          },
        });
      });

      const response = await page.goto(server.origin + '/');
      expect(response?.status()).toBe(200);
      expect(response?.headers()['content-type']).toContain('text/html');
      expect(response?.headers()['vary']).toContain('Accept');
      const initialHistoryLen = await page.evaluate(() => window.history.length);

      // Keyboard navigation reaches file input and submit button with visible focus.
      const fileInput = page.locator('#file-input');
      const uploadBtn = page.locator('#upload-btn');
      await page.keyboard.press('Tab');
      await expect(fileInput).toBeFocused();
      const focusOutline = await fileInput.evaluate((el) => getComputedStyle(el).outlineStyle);
      expect(focusOutline).not.toBe('none');

      const uniqueText = `keyboard-${colorScheme}-${crypto.randomUUID()}\n`;
      await fileInput.setInputFiles({
        name: 'note.txt',
        mimeType: 'text/plain',
        buffer: Buffer.from(uniqueText, 'utf8'),
      });

      await page.keyboard.press('Tab');
      await expect(uploadBtn).toBeFocused();
      await page.keyboard.press('Enter');

      const resultSection = page.locator('#result');
      await expect(resultSection).toBeVisible();
      const resultUrl = await page.locator('#result-url').inputValue();
      expect(resultUrl.startsWith(`${server.origin}/`)).toBe(true);
      expect(resultUrl.endsWith('.txt')).toBe(true);

      // Finite expiry is displayed from X-Expires.
      const expiryText = await page.locator('#result-expiry').textContent();
      expect(expiryText).toContain('Expires:');
      expect(expiryText).toContain('UTC');

      // Verify clipboard was NOT written automatically on upload completion.
      const copiedBefore = await page.evaluate(
        () => (window as unknown as Record<string, unknown>).__copiedValues as string[],
      );
      expect(copiedBefore).toEqual([]);

      // Clicking copy button writes the URL once.
      await page.locator('#copy-btn').click();
      await expect(page.locator('#copy-status')).toContainText('Copied');
      const copiedAfter = await page.evaluate(
        () => (window as unknown as Record<string, unknown>).__copiedValues as string[],
      );
      expect(copiedAfter).toEqual([resultUrl]);

      // Verify background differs between light and dark modes (color-scheme respected).
      const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
      expect(bg).toBeTruthy();
      bgByScheme[colorScheme] = bg;

      expect(external).toEqual([]);
      await assertNoClientState(context, page, initialHistoryLen, server.origin);
      await context.close();
    }
    expect(bgByScheme.dark).not.toBe(bgByScheme.light);
  } finally {
    await server.stop();
  }
});

test('copy button falls back to selectable URL when clipboard API is unavailable', async ({
  browser,
}) => {
  const server = await spawnServer();
  try {
    const context = await createCleanContext(browser);
    const page = await context.newPage();

    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: undefined,
      });
    });

    await page.goto(server.origin + '/');
    await page.locator('#file-input').setInputFiles({
      name: 'fallback.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from(`fallback-${crypto.randomUUID()}\n`, 'utf8'),
    });
    await page.locator('#upload-btn').click();

    await expect(page.locator('#result')).toBeVisible();
    const expectedUrl = await page.locator('#result-url').inputValue();
    await page.locator('#copy-btn').click();
    await expect(page.locator('#copy-status')).toContainText('selected');
    const selected = await page.evaluate(() => {
      const el = document.getElementById('result-url') as HTMLInputElement;
      return el.value.slice(el.selectionStart ?? 0, el.selectionEnd ?? 0);
    });
    expect(selected).toBe(expectedUrl);
    await context.close();
  } finally {
    await server.stop();
  }
});

test('paste upload works and shows permanent label when X-Expires is absent', async ({
  browser,
}) => {
  const server = await spawnServer({
    PUBLIC_RETENTION: 'permanent',
  });
  try {
    const context = await createCleanContext(browser);
    const page = await context.newPage();
    const external = trackPrivacyAndOrigin(page, server.origin);

    await page.goto(server.origin + '/');
    const initialHistoryLen = await page.evaluate(() => window.history.length);
    const payload = `pasted-${crypto.randomUUID()}\n`;
    await page.evaluate((text) => {
      const file = new File([text], 'pasted.txt', { type: 'text/plain' });
      const dt = new DataTransfer();
      dt.items.add(file);
      const evt = new ClipboardEvent('paste', {
        bubbles: true,
        cancelable: true,
        clipboardData: dt,
      });
      document.dispatchEvent(evt);
    }, payload);

    await expect(page.locator('#result')).toBeVisible();
    const resultUrl = await page.locator('#result-url').inputValue();
    expect(resultUrl.startsWith(`${server.origin}/`)).toBe(true);
    await expect(page.locator('#result-expiry')).toContainText(/permanent/i);

    expect(external).toEqual([]);
    await assertNoClientState(context, page, initialHistoryLen, server.origin);
    await context.close();
  } finally {
    await server.stop();
  }
});

test('drag-and-drop upload works', async ({ browser }) => {
  const server = await spawnServer();
  try {
    const context = await createCleanContext(browser);
    const page = await context.newPage();
    const external = trackPrivacyAndOrigin(page, server.origin);

    await page.goto(server.origin + '/');
    const initialHistoryLen = await page.evaluate(() => window.history.length);
    const payload = `dropped-${crypto.randomUUID()}\n`;
    await page.evaluate((text) => {
      const zone = document.getElementById('drop-zone') ?? document.body;
      const file = new File([text], 'dropped.txt', { type: 'text/plain' });
      const dt = new DataTransfer();
      dt.items.add(file);
      zone.dispatchEvent(new DragEvent('dragover', { bubbles: true, cancelable: true, dataTransfer: dt }));
      zone.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt }));
    }, payload);

    await expect(page.locator('#result')).toBeVisible();
    const resultUrl = await page.locator('#result-url').inputValue();
    expect(resultUrl.startsWith(`${server.origin}/`)).toBe(true);

    expect(external).toEqual([]);
    await assertNoClientState(context, page, initialHistoryLen, server.origin);
    await context.close();
  } finally {
    await server.stop();
  }
});

test('upload shows progress and supports canceling in flight', async ({ browser }) => {
  const server = await spawnServer();
  try {
    const context = await createCleanContext(browser);
    const page = await context.newPage();

    let abortObserved = false;
    let releaseUpload!: () => void;
    const holdUpload = new Promise<void>((resolve) => {
      releaseUpload = resolve;
    });

    // Delay POST / inside browser routing so progress & cancel controls are deterministically observable.
    let requestIntercepted = false;
    await page.route(server.origin + '/', async (route) => {
      if (route.request().method() === 'POST') {
        requestIntercepted = true;
        await holdUpload;
        try {
          await route.abort('aborted');
        } catch {
          // Request may already be aborted by xhr.abort().
        }
        return;
      }
      await route.continue();
    });

    const requestFailedPromise = page
      .waitForEvent('requestfailed', (req) => req.method() === 'POST', { timeout: 5_000 })
      .then(() => {
        abortObserved = true;
      })
      .catch(() => {});

    await page.goto(server.origin + '/');
    const largeBuffer = Buffer.alloc(128 * 1024, 'a');
    await page.locator('#file-input').setInputFiles({
      name: 'large.txt',
      mimeType: 'text/plain',
      buffer: largeBuffer,
    });
    await page.locator('#upload-btn').click();

    await expect(page.locator('#upload-progress')).toBeVisible();
    await expect(page.locator('#cancel-btn')).toBeVisible();
    await expect(page.locator('#status')).toContainText(/Uploading/i);
    await expect.poll(() => requestIntercepted).toBe(true);

    await page.locator('#cancel-btn').click();
    releaseUpload();
    await requestFailedPromise;

    await expect(page.locator('#status')).toContainText(/canceled/i);
    await expect(page.locator('#result')).toBeHidden();
    await expect(page.locator('#cancel-btn')).toBeHidden();
    await expect(page.locator('#upload-progress')).toBeHidden();
    await expect(page.locator('#upload-btn')).toBeEnabled();
    expect(abortObserved).toBe(true);

    await context.close();
  } finally {
    await server.stop();
  }
});

test('accessible error display for empty and prohibited uploads', async ({ browser }) => {
  const server = await spawnServer();
  try {
    const context = await createCleanContext(browser);
    const page = await context.newPage();

    await page.goto(server.origin + '/');

    // Prohibited extension (.exe -> 415)
    await page.locator('#file-input').setInputFiles({
      name: 'bad.exe',
      mimeType: 'application/octet-stream',
      buffer: Buffer.from('not-allowed-payload'),
    });
    await page.locator('#upload-btn').click();

    const errorBox = page.locator('#error');
    await expect(errorBox).toBeVisible();
    await expect(errorBox).toHaveAttribute('role', 'alert');
    await expect(errorBox).toContainText(/415|unsupported/i);

    // Empty file (0 bytes -> 422)
    await page.locator('#file-input').setInputFiles({
      name: 'empty.txt',
      mimeType: 'text/plain',
      buffer: Buffer.alloc(0),
    });
    await page.locator('#upload-btn').click();

    await expect(errorBox).toBeVisible();
    await expect(errorBox).toContainText(/422|empty/i);

    await context.close();
  } finally {
    await server.stop();
  }
});

test('native HTML multipart form submission works without JavaScript', async ({ browser }) => {
  const server = await spawnServer();
  try {
    const context = await createCleanContext(browser, { javaScriptEnabled: false });
    const page = await context.newPage();
    const external = trackPrivacyAndOrigin(page, server.origin);

    await page.goto(server.origin + '/');
    const payload = `nojs-${crypto.randomUUID()}\n`;
    await page.locator('#file-input').setInputFiles({
      name: 'nojs.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from(payload, 'utf8'),
    });
    await Promise.all([page.waitForNavigation(), page.locator('#upload-btn').click()]);

    const bodyText = (await page.textContent('body'))?.trim() ?? '';
    expect(bodyText.startsWith(`${server.origin}/`)).toBe(true);
    expect(bodyText.endsWith('.txt')).toBe(true);
    expect(external).toEqual([]);
    await context.close();
  } finally {
    await server.stop();
  }
});

test('malformed or out-of-range X-Expires shows unavailable instead of permanent', async ({
  browser,
}) => {
  const server = await spawnServer();
  try {
    const context = await createCleanContext(browser);
    const page = await context.newPage();

    for (const badExpiry of ['not-a-number', '99999999999999999999', '123abc']) {
      await page.unrouteAll({ behavior: 'ignoreErrors' });
      await page.route(server.origin + '/', async (route) => {
        if (route.request().method() === 'POST') {
          await route.fulfill({
            status: 200,
            contentType: 'text/plain; charset=utf-8',
            headers: { 'X-Expires': badExpiry },
            body: `${server.origin}/fake.txt\n`,
          });
          return;
        }
        await route.continue();
      });

      await page.goto(server.origin + '/');
      await page.locator('#file-input').setInputFiles({
        name: 'expiry.txt',
        mimeType: 'text/plain',
        buffer: Buffer.from(`expiry-${badExpiry}\n`, 'utf8'),
      });
      await page.locator('#upload-btn').click();
      await expect(page.locator('#result')).toBeVisible();
      await expect(page.locator('#result-expiry')).toHaveText('Expires: unavailable');
    }

    await context.close();
  } finally {
    await server.stop();
  }
});

test('UI disabled leaves plain-text GET instructions and POST uploads available', async ({
  browser,
}) => {
  const server = await spawnServer({
    PUBLIC_UI: 'false',
  });
  try {
    const context = await createCleanContext(browser);
    const page = await context.newPage();
    const resp = await page.goto(server.origin + '/');
    expect(resp?.status()).toBe(200);
    expect(resp?.headers()['content-type']).toContain('text/plain');
    expect(resp?.headers()['vary']).toContain('Accept');
    const text = (await page.textContent('body')) ?? '';
    expect(text).toContain(server.origin);
    expect(text).toContain(`curl -F 'file=@example.pdf' ${server.origin}/`);
    expect(text).toContain(`cmd | curl -F 'file=@-' ${server.origin}/`);

    const form = new FormData();
    form.set('file', new Blob([`ui-off-${crypto.randomUUID()}\n`], { type: 'text/plain' }), 'ok.txt');
    const uploadResp = await fetch(server.origin + '/', { method: 'POST', body: form });
    expect(uploadResp.status).toBe(200);
    const uploadedUrl = (await uploadResp.text()).trim();
    expect(uploadedUrl.startsWith(`${server.origin}/`)).toBe(true);

    await context.close();
  } finally {
    await server.stop();
  }
});
